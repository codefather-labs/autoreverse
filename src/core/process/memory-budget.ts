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
 * Reads real available Linux RAM from `/proc/meminfo` (`MemAvailable`),
 * falling back to `os.freemem()` on non-Linux systems.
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
