import { afterEach, describe, expect, it } from 'vitest';
import { PipelineDebugRouter } from '../../src/core/debug/debug-router.js';

const originalDebugMode = process.env.MULTITOOL_DEBUG_MODE;
const originalStepDebug = process.env.MULTITOOL_STEP_DEBUG;

afterEach(() => {
  if (originalDebugMode === undefined) delete process.env.MULTITOOL_DEBUG_MODE;
  else process.env.MULTITOOL_DEBUG_MODE = originalDebugMode;

  if (originalStepDebug === undefined) delete process.env.MULTITOOL_STEP_DEBUG;
  else process.env.MULTITOOL_STEP_DEBUG = originalStepDebug;
});

describe('PipelineDebugRouter unit tests (debug_contract)', () => {
  it('refuses to initialize when MULTITOOL_DEBUG_MODE is not 1', () => {
    delete process.env.MULTITOOL_DEBUG_MODE;
    expect(() => new PipelineDebugRouter()).toThrow(/MULTITOOL_DEBUG_MODE=1/);
  });

  it('enforces bearer auth, status 200, approve 409 when idle, and step-back 404', async () => {
    process.env.MULTITOOL_DEBUG_MODE = '1';
    const router = new PipelineDebugRouter({ token: 'secret-token-123', stepDebug: false });
    const baseUrl = await router.start();

    try {
      // 401 without auth
      const unauth = await fetch(`${baseUrl}/debug/status`);
      expect(unauth.status).toBe(401);

      // 200 GET /debug/status with bearer token
      const statusRes = await fetch(`${baseUrl}/debug/status`, {
        headers: { Authorization: 'Bearer secret-token-123' },
      });
      expect(statusRes.status).toBe(200);
      const statusBody = (await statusRes.json()) as {
        waiting: boolean;
        instance: string;
        node: number;
      };
      expect(statusBody.waiting).toBe(false);
      expect(typeof statusBody.instance).toBe('string');
      expect(statusBody.node).toBe(0);

      // 409 POST /debug/approve when nothing is waiting
      const approveIdle = await fetch(`${baseUrl}/debug/approve`, {
        method: 'POST',
        headers: { Authorization: 'Bearer secret-token-123' },
      });
      expect(approveIdle.status).toBe(409);

      // 404 POST /debug/step-back (intentionally unmounted per contract)
      const stepBack = await fetch(`${baseUrl}/debug/step-back`, {
        method: 'POST',
        headers: { Authorization: 'Bearer secret-token-123' },
      });
      expect(stepBack.status).toBe(404);
    } finally {
      await router.stop();
    }
  });
});
