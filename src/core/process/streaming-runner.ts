import { spawn } from 'node:child_process';

export class CommandCancelledError extends Error {
  readonly cancelled = true;

  constructor(message = 'Operation cancelled by user') {
    super(message);
    this.name = 'CommandCancelledError';
  }
}

export function isCancelledError(err: unknown): boolean {
  return (
    err instanceof CommandCancelledError ||
    (err instanceof Error && err.name === 'CommandCancelledError')
  );
}

export interface StreamingCommandOptions {
  cwd?: string;
  timeoutMs?: number;
  env?: Record<string, string>;
  signal?: AbortSignal;
  onStdoutLine?: (line: string) => void;
  onStderrLine?: (line: string) => void;
  /** Maximum characters kept in returned stdout/stderr tail (streams everything live regardless). */
  maxCapturedChars?: number;
}

export interface StreamingCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

function appendBounded(current: string, chunk: string, maxChars: number): string {
  const combined = current + chunk;
  if (combined.length <= maxChars) return combined;
  return combined.slice(combined.length - maxChars);
}

function killProcessTree(pid: number | undefined, sig: NodeJS.Signals): void {
  if (!pid) return;
  try {
    if (process.platform !== 'win32') {
      process.kill(-pid, sig);
      return;
    }
  } catch {
    // Fallback to direct PID kill below
  }
  try {
    process.kill(pid, sig);
  } catch {
    // Process already exited
  }
}

/**
 * Spawns a child process with real-time line-by-line stdout/stderr streaming,
 * zero 16 MB maxBuffer crashes, custom env merging, and clean process-group cancellation via AbortSignal.
 */
export async function runStreamingCommand(
  cmd: string,
  args: string[],
  options: StreamingCommandOptions = {}
): Promise<StreamingCommandResult> {
  if (options.signal?.aborted) {
    throw new CommandCancelledError(`Command "${cmd}" cancelled before start`);
  }

  const maxChars = options.maxCapturedChars ?? 512 * 1024;
  const mergedEnv: NodeJS.ProcessEnv = options.env
    ? { ...process.env, ...options.env }
    : process.env;

  return new Promise<StreamingCommandResult>((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: options.cwd,
      env: mergedEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: process.platform !== 'win32',
    });

    let stdoutTail = '';
    let stderrTail = '';
    let stdoutPending = '';
    let stderrPending = '';
    let settled = false;
    let cancelled = false;
    let timedOut = false;
    let forceKillTimer: NodeJS.Timeout | undefined;
    let timeoutTimer: NodeJS.Timeout | undefined;

    const cleanup = () => {
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      if (options.signal) {
        options.signal.removeEventListener('abort', onAbort);
      }
    };

    const terminateChild = () => {
      killProcessTree(child.pid, 'SIGTERM');
      forceKillTimer = setTimeout(() => {
        killProcessTree(child.pid, 'SIGKILL');
      }, 1500);
      forceKillTimer.unref?.();
    };

    const onAbort = () => {
      if (settled) return;
      cancelled = true;
      terminateChild();
    };

    if (options.signal) {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    if (options.timeoutMs && options.timeoutMs > 0) {
      timeoutTimer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        terminateChild();
      }, options.timeoutMs);
      timeoutTimer.unref?.();
    }

    const flushLines = (
      pending: string,
      incoming: string,
      emit?: (line: string) => void
    ): string => {
      const combined = pending + incoming;
      const parts = combined.split(/\r\n|\n|\r/);
      const remainder = parts.pop() ?? '';
      if (emit) {
        for (const line of parts) {
          if (line.trim().length > 0) {
            emit(line);
          }
        }
      }
      return remainder;
    };

    child.stdout?.on('data', (chunk: Buffer | string) => {
      const text = chunk.toString();
      stdoutTail = appendBounded(stdoutTail, text, maxChars);
      stdoutPending = flushLines(stdoutPending, text, options.onStdoutLine);
    });

    child.stderr?.on('data', (chunk: Buffer | string) => {
      const text = chunk.toString();
      stderrTail = appendBounded(stderrTail, text, maxChars);
      stderrPending = flushLines(stderrPending, text, options.onStderrLine);
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });

    child.on('close', (code, sig) => {
      if (settled) return;
      settled = true;
      cleanup();

      if (stdoutPending.trim().length > 0) {
        options.onStdoutLine?.(stdoutPending);
      }
      if (stderrPending.trim().length > 0) {
        options.onStderrLine?.(stderrPending);
      }

      if (cancelled || options.signal?.aborted) {
        reject(new CommandCancelledError(`Command "${cmd}" cancelled`));
        return;
      }

      if (timedOut) {
        reject(new Error(`Command "${cmd}" timed out after ${options.timeoutMs}ms`));
        return;
      }

      const exitCode = code ?? (sig ? 1 : 0);
      if (exitCode !== 0) {
        const rawOut = (stderrTail.trim() || stdoutTail.trim()).trim();
        const snippet =
          rawOut.length > 2000
            ? `${rawOut.slice(0, 700)}\n... [truncated ${rawOut.length - 1900} chars] ...\n${rawOut.slice(-1200)}`
            : rawOut;
        const err = new Error(
          `Command failed (${exitCode}): ${cmd} ${args.join(' ')}${snippet ? `\n${snippet}` : ''}`
        ) as Error & { stdout?: string; stderr?: string; code?: number };
        err.stdout = stdoutTail;
        err.stderr = stderrTail;
        err.code = exitCode;
        reject(err);
        return;
      }

      resolve({
        stdout: stdoutTail,
        stderr: stderrTail,
        exitCode,
      });
    });
  });
}
