import type { PipelineStageName } from './orchestrator.js';

export interface ParsedToolProgress {
  /** Normalized progress within the tool step: 0..1 */
  ratio: number;
  detail: string;
  current?: number;
  total?: number;
}

/**
 * Parses JADX 1.5.x stdout/stderr lines such as:
 * - `INFO  - loading ...`
 * - `INFO  - processing ...`
 * - `INFO  - progress: 120 of 500 (24%)`
 * - `INFO  - done`
 */
export function parseJadxProgressLine(line: string): ParsedToolProgress | null {
  const clean = line.trim();
  if (!clean) return null;

  const progressMatch = clean.match(/progress:\s*(\d+)\s+of\s+(\d+)\s*\((\d+(?:\.\d+)?)%\)/i);
  if (progressMatch) {
    const current = Number.parseInt(progressMatch[1], 10);
    const total = Number.parseInt(progressMatch[2], 10);
    const pct = Number.parseFloat(progressMatch[3]);
    const ratio = total > 0 ? Math.min(1, Math.max(0, current / total)) : Math.min(1, pct / 100);
    return {
      ratio,
      current,
      total,
      detail: `JADX decompiling ${current}/${total} (${Math.round(ratio * 100)}%)`,
    };
  }

  const ratioOnlyMatch = clean.match(/progress:\s*(\d+)\s+of\s+(\d+)/i);
  if (ratioOnlyMatch) {
    const current = Number.parseInt(ratioOnlyMatch[1], 10);
    const total = Number.parseInt(ratioOnlyMatch[2], 10);
    const ratio = total > 0 ? Math.min(1, Math.max(0, current / total)) : 0;
    return {
      ratio,
      current,
      total,
      detail: `JADX decompiling ${current}/${total} (${Math.round(ratio * 100)}%)`,
    };
  }

  if (/\bloading\s*\.\.\./i.test(clean)) {
    return { ratio: 0.04, detail: 'JADX loading DEX bytecode...' };
  }
  if (/\bprocessing\s*\.\.\./i.test(clean)) {
    return { ratio: 0.12, detail: 'JADX analyzing classes & resources...' };
  }
  if (/\b(?:INFO\s*-\s*)?done\b/i.test(clean)) {
    return { ratio: 1, detail: 'JADX decompilation complete' };
  }
  return null;
}

/**
 * Parses Apktool 3.x stdout lines into progressive 0..1 milestones.
 */
export function parseApktoolProgressLine(line: string): ParsedToolProgress | null {
  const clean = line.trim();
  if (!clean) return null;

  if (/Using Apktool/i.test(clean)) return { ratio: 0.1, detail: 'Apktool initializing...' };
  if (/Loading resource table/i.test(clean)) return { ratio: 0.25, detail: 'Apktool loading resource table...' };
  if (/Decoding AndroidManifest\.xml/i.test(clean)) return { ratio: 0.4, detail: 'Apktool decoding AndroidManifest.xml...' };
  if (/Decoding file-resources/i.test(clean)) return { ratio: 0.6, detail: 'Apktool decoding file resources...' };
  if (/Decoding values/i.test(clean)) return { ratio: 0.75, detail: 'Apktool decoding XML values...' };
  if (/Baksmaling/i.test(clean)) return { ratio: 0.82, detail: 'Apktool disassembling smali...' };
  if (/Copying assets and libs/i.test(clean)) return { ratio: 0.9, detail: 'Apktool copying assets & native libs...' };
  if (/Copying original files|Copying META-INF/i.test(clean)) return { ratio: 0.95, detail: 'Apktool finalizing decoded resources...' };

  return null;
}

export interface StageWeightFlags {
  hasNative: boolean;
  aiEnabled: boolean;
}

const ORDERED_STAGES: PipelineStageName[] = [
  'inspect',
  'decompile',
  'reconstruct',
  'native',
  'ai_deobf',
];

function getRawStageWeights(flags: StageWeightFlags): Record<PipelineStageName, number> {
  return {
    inspect: 5,
    decompile: 55,
    reconstruct: 15,
    native: flags.hasNative ? 15 : 0,
    ai_deobf: flags.aiEnabled ? 10 : 0,
    done: 0,
  };
}

/**
 * Computes normalized 0..100 overall pipeline percentage for any stage + sub-progress ratio (0..1),
 * automatically scaling weights when optional stages (native `.so` / optional AI) are enabled or skipped.
 */
export function computeStagePercent(
  stage: PipelineStageName,
  subRatio: number,
  flags: StageWeightFlags
): number {
  if (stage === 'done') return 100;
  const clamped = Math.min(1, Math.max(0, subRatio));
  const weights = getRawStageWeights(flags);
  const totalWeight = ORDERED_STAGES.reduce((acc, s) => acc + weights[s], 0);
  if (totalWeight <= 0) return 0;

  let startWeight = 0;
  for (const s of ORDERED_STAGES) {
    if (s === stage) break;
    startWeight += weights[s];
  }

  const stageWeight = weights[stage];
  const pct = ((startWeight + stageWeight * clamped) / totalWeight) * 100;
  return Math.min(100, Math.max(0, Math.round(pct)));
}
