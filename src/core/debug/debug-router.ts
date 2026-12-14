import { randomUUID } from 'node:crypto';
import http from 'node:http';
import {
  AutoReversePipeline,
  type PipelineStageName,
  type ReversePipelineOptions,
  type ReversePipelineResult,
} from '../pipeline/orchestrator.js';
import {
  emitPipelineCallback,
  isDebugModeEnabled,
  isStepDebugEnabled,
} from './callback-client.js';

export interface DebugStatusPayload {
  waiting: boolean;
  instance: string;
  node: number;
}

export interface DebugRouterOptions {
  token?: string;
  port?: number;
  host?: string;
  stepDebug?: boolean;
  callbackUrl?: string;
}

/**
 * Env-gated step-debug HTTP router conforming strictly to harness `debug_contract` (CON-25..29):
 * - Mounted ONLY when `MULTITOOL_DEBUG_MODE=1` (throws otherwise; never active in production).
 * - Bearer auth required on all debug routes (401 otherwise).
 * - `GET /debug/status` -> `{ waiting, instance, node }`
 * - `POST /debug/approve` -> releases waiting step (or 409 if nothing is waiting), no timeout.
 * - `POST /debug/step-back` -> intentionally not mounted (404, no stub).
 * - Zero duplicated business logic: imports and invokes real `AutoReversePipeline`.
 */
export class PipelineDebugRouter {
  private readonly token: string;
  private readonly host: string;
  private readonly port: number;
  private readonly stepDebug: boolean;
  private readonly callbackUrl?: string;
  private server?: http.Server;
  private actualPort?: number;

  private instanceId = randomUUID();
  private currentNode = 0;
  private waiting = false;
  private pendingApproveResolve?: () => void;

  constructor(options: DebugRouterOptions = {}) {
    if (!isDebugModeEnabled()) {
      throw new Error(
        'PipelineDebugRouter refused to initialize: MULTITOOL_DEBUG_MODE=1 is required (strictly disabled in production).'
      );
    }
    this.token = options.token ?? process.env.MULTITOOL_DEBUG_TOKEN ?? randomUUID();
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 0;
    this.stepDebug = options.stepDebug ?? isStepDebugEnabled();
    this.callbackUrl = options.callbackUrl;
  }

  getAuthToken(): string {
    return this.token;
  }

  getBaseUrl(): string {
    if (!this.actualPort) {
      throw new Error('Debug router server has not been started');
    }
    return `http://${this.host}:${this.actualPort}`;
  }

  getStatus(): DebugStatusPayload {
    return {
      waiting: this.waiting,
      instance: this.instanceId,
      node: this.currentNode,
    };
  }

  private checkBearerAuth(req: http.IncomingMessage): boolean {
    const header = req.headers.authorization;
    return header === `Bearer ${this.token}`;
  }

  async start(): Promise<string> {
    if (this.server) return this.getBaseUrl();

    this.server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];

      if (!this.checkBearerAuth(req)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      if (req.method === 'GET' && urlPath === '/debug/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(this.getStatus()));
        return;
      }

      if (req.method === 'POST' && urlPath === '/debug/approve') {
        if (!this.waiting || !this.pendingApproveResolve) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Nothing is waiting' }));
          return;
        }
        const release = this.pendingApproveResolve;
        this.pendingApproveResolve = undefined;
        this.waiting = false;
        release();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(this.getStatus()));
        return;
      }

      // `/debug/step-back` and all unknown routes return 404 (no stub per debug_contract)
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not Found' }));
    });

    await new Promise<void>((resolve) => {
      this.server!.listen(this.port, this.host, () => resolve());
    });

    const addr = this.server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind debug router HTTP server');
    }
    this.actualPort = addr.port;
    return this.getBaseUrl();
  }

  async stop(): Promise<void> {
    if (this.pendingApproveResolve) {
      const release = this.pendingApproveResolve;
      this.pendingApproveResolve = undefined;
      this.waiting = false;
      release();
    }
    if (!this.server) return;
    await new Promise<void>((resolve) => this.server!.close(() => resolve()));
    this.server = undefined;
    this.actualPort = undefined;
  }

  /**
   * Executes the real `AutoReversePipeline` with optional step-debug breakpoints.
   * Zero duplicated business logic.
   */
  async runPipeline(
    options: Omit<ReversePipelineOptions, 'stepGate'>
  ): Promise<ReversePipelineResult> {
    this.instanceId = randomUUID();
    this.currentNode = 0;
    this.waiting = false;

    const pipeline = new AutoReversePipeline();
    const callbackUrl = options.callbackUrl ?? this.callbackUrl;

    return pipeline.run({
      ...options,
      callbackUrl,
      stepGate: {
        afterStage: async (stage: PipelineStageName, nodeId: number) => {
          this.currentNode = nodeId;
          if (!this.stepDebug) return;

          this.waiting = true;
          await emitPipelineCallback(
            `debug:breakpoint:${stage}`,
            {
              waiting: true,
              instance: this.instanceId,
              node: nodeId,
              stage,
              approveEndpoint: this.actualPort ? `${this.getBaseUrl()}/debug/approve` : undefined,
            },
            { callbackUrl }
          );

          // Wait indefinitely for POST /debug/approve (no timeout, no default action per CON-29)
          await new Promise<void>((resolve) => {
            this.pendingApproveResolve = resolve;
          });
        },
      },
    });
  }
}
