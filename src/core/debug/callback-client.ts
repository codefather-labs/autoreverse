import { randomUUID } from 'node:crypto';

export interface CallbackEmitOptions {
  callbackUrl?: string;
  force?: boolean;
}

export interface CallbackEmitResult {
  sent: boolean;
  status?: number;
  error?: string;
}

export function isDebugModeEnabled(): boolean {
  return process.env.MULTITOOL_DEBUG_MODE === '1';
}

export function isStepDebugEnabled(): boolean {
  return isDebugModeEnabled() && process.env.MULTITOOL_STEP_DEBUG === '1';
}

export function resolveCallbackUrl(explicitUrl?: string): string | undefined {
  if (explicitUrl && explicitUrl.trim().length > 0) {
    return explicitUrl.trim();
  }
  if (isDebugModeEnabled() && process.env.MULTITOOL_CALLBACK_URL) {
    return process.env.MULTITOOL_CALLBACK_URL.trim();
  }
  return undefined;
}

/**
 * Sends a structured harness notification callback when debug mode is active
 * or an explicit callback URL is provided (e.g., in integration tests).
 * Strictly no-op in production when neither is set.
 */
export async function emitPipelineCallback(
  label: string,
  payload: string | Record<string, unknown>,
  options: CallbackEmitOptions = {}
): Promise<CallbackEmitResult> {
  const url = options.force
    ? options.callbackUrl || process.env.MULTITOOL_CALLBACK_URL
    : resolveCallbackUrl(options.callbackUrl);

  if (!url) {
    return { sent: false };
  }

  const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const body = {
    uuid: randomUUID(),
    type: 'notification',
    label,
    text,
  };

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { sent: response.ok, status: response.status };
  } catch (err) {
    return {
      sent: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
