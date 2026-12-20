import { execFileSync } from 'node:child_process';
import fsSync from 'node:fs';
import os from 'node:os';

export interface SafeMemoryLimits {
  totalRamMb: number;
  availableRamMb: number;
  jadxMaxHeapMb: number;
  jadxThreads: number;
  apktoolMaxHeapMb: number;
  ghidraMaxHeapMb: number;
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Parses macOS `vm_stat` output into reclaimable + free available RAM in MB
 * (`Pages free` + `Pages inactive` + `Pages speculative` + `Pages purgeable`).
 */
export function parseDarwinVmStatAvailableMb(output: string): number | undefined {
  const pageSizeMatch = output.match(/page size of (\d+) bytes/i);
  const pageSize = pageSizeMatch ? Number.parseInt(pageSizeMatch[1], 10) : 4096;
  if (!Number.isFinite(pageSize) || pageSize <= 0) return undefined;

  const readPages = (label: string): number => {
    const m = output.match(new RegExp(`^${label}:\\s+(\\d+)\\.?`, 'mi'));
    return m ? Number.parseInt(m[1], 10) : 0;
  };

  const free = readPages('Pages free');
  const inactive = readPages('Pages inactive');
  const speculative = readPages('Pages speculative');
  const purgeable = readPages('Pages purgeable');
  const totalPages = free + inactive + speculative + purgeable;
  if (totalPages <= 0) return undefined;

  return Math.max(256, Math.floor((totalPages * pageSize) / (1024 * 1024)));
}

/**
 * Reads real available RAM:
 * - Linux: `/proc/meminfo` (`MemAvailable`)
 * - macOS: `vm_stat` (free + inactive + speculative + purgeable pages)
 * - Other OSes / fallback: `os.freemem()`
 */
export function readAvailableRamMb(): { totalRamMb: number; availableRamMb: number } {
  const totalRamMb = Math.max(512, Math.floor(os.totalmem() / (1024 * 1024)));
  try {
    if (process.platform === 'linux' && fsSync.existsSync('/proc/meminfo')) {
      const content = fsSync.readFileSync('/proc/meminfo', 'utf8');
      const availKb = content.match(/^MemAvailable:\s+(\d+)\s+kB/m)?.[1];
      if (availKb) {
        const availableRamMb = Math.max(256, Math.floor(Number.parseInt(availKb, 10) / 1024));
        return { totalRamMb, availableRamMb };
      }
    } else if (process.platform === 'darwin') {
      const vmOut = execFileSync('vm_stat', [], {
        encoding: 'utf8',
        timeout: 1500,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const parsed = parseDarwinVmStatAvailableMb(vmOut);
      if (parsed !== undefined) {
        return { totalRamMb, availableRamMb: Math.min(totalRamMb, parsed) };
      }
    }
  } catch {
    // Fallback below
  }
  const availableRamMb = Math.max(256, Math.floor(os.freemem() / (1024 * 1024)));
  return { totalRamMb, availableRamMb };
}

/**
 * Computes conservative, OOM-safe JVM heap and concurrency budgets for JADX, Apktool, and Ghidra.
 * Prevents JADX's default `-XX:MaxRAMPercentage=70.0` + 8 threads from triggering Linux systemd-oomd kills.
 */
export function computeSafeMemoryLimits(override?: {
  availableRamMb?: number;
  totalRamMb?: number;
}): SafeMemoryLimits {
  const host = readAvailableRamMb();
  const totalRamMb = override?.totalRamMb ?? host.totalRamMb;
  const availableRamMb = override?.availableRamMb ?? host.availableRamMb;

  const jadxMaxHeapMb = clamp(Math.floor(availableRamMb * 0.40), 768, 4096);
  const jadxThreads = availableRamMb < 4096 ? 1 : availableRamMb < 8192 ? 2 : 3;
  const apktoolMaxHeapMb = clamp(Math.floor(availableRamMb * 0.20), 512, 1536);
  const ghidraMaxHeapMb = clamp(Math.floor(availableRamMb * 0.20), 512, 1536);

  return {
    totalRamMb,
    availableRamMb,
    jadxMaxHeapMb,
    jadxThreads,
    apktoolMaxHeapMb,
    ghidraMaxHeapMb,
  };
}
