import { spawn } from 'node:child_process';

export interface ResolvedSpawnSpec {
  command: string;
  args: string[];
  windowsVerbatimArguments: boolean;
}

function quoteWindowsCmdToken(token: string): string {
  if (/[\r\n\0]/.test(token)) {
    throw new Error('Command argument contains forbidden control characters');
  }
  if (token.length === 0) return '""';
  const needsQuotes = /[\s"&|<>^()%]/.test(token);
  if (!needsQuotes) return token;
  // Double backslashes that immediately precede a quote or end of token (Win32 CommandLineToArgvW rules)
  const escaped = token
    .replace(/(\\*)"/g, '$1$1\\"')
    .replace(/(\\+)$/g, '$1$1');
  return `"${escaped}"`;
}

/**
 * Builds a single quoted command line for `cmd.exe /d /s /c` on Windows.
 * Wraps the entire command line in outer quotes per `cmd /S` rules so both
 * the executable path and arguments may safely contain spaces.
 */
export function buildWindowsCmdCommandLine(cmd: string, args: string[]): string {
  const parts = [quoteWindowsCmdToken(cmd), ...args.map(quoteWindowsCmdToken)];
  return `"${parts.join(' ')}"`;
}

/**
 * Resolves the child_process spawn specification across Linux, macOS, and Windows.
 * On Windows (Node 22+), `.bat` / `.cmd` scripts (such as Ghidra `analyzeHeadless.bat`
 * and JADX `jadx.bat`) cannot be spawned directly without `EINVAL`, so they are routed
 * safely through `cmd.exe /d /s /c` with `windowsVerbatimArguments: true`.
 */
export function resolveSpawnSpec(
  cmd: string,
  args: string[],
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): ResolvedSpawnSpec {
  if (platform === 'win32' && /\.(bat|cmd)$/i.test(cmd.trim())) {
    const comSpec = env.ComSpec || env.COMSPEC || 'cmd.exe';
    return {
      command: comSpec,
      args: ['/d', '/s', '/c', buildWindowsCmdCommandLine(cmd, args)],
      windowsVerbatimArguments: true,
    };
  }
  return {
    command: cmd,
    args,
    windowsVerbatimArguments: false,
  };
}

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
  if (process.platform === 'win32') {
    try {
      const killer = spawn('taskkill', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      killer.unref?.();
    } catch {
      // Fallback to direct PID kill below
    }
    try {
      process.kill(pid);
    } catch {
      // Process already exited
    }
    return;
  }
  try {
    process.kill(-pid, sig);
    return;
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
  const spec = resolveSpawnSpec(cmd, args, process.platform, mergedEnv);

  return new Promise<StreamingCommandResult>((resolve, reject) => {
    const child = spawn(spec.command, spec.args, {
      cwd: options.cwd,
      env: mergedEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: process.platform !== 'win32',
      windowsHide: true,
      windowsVerbatimArguments: spec.windowsVerbatimArguments,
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
