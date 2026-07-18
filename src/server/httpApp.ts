import express, {
  type Express,
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import { randomUUID } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { createServer } from './createServer.js';
import { runWithContext } from '../security/context.js';

const MCP_ENDPOINT = '/mcp';
// Coarse M0 ceiling so the transport can parse bodies. TODO(M3, T04): replace with a
// structured 413 + per-tool arg byte cap; this is NOT the final body-limit control.
const MAX_BODY_BYTES = 1 * 1024 * 1024; // 1 MiB

export function createHttpApp(): Express {
  const app = express();
  app.disable('x-powered-by');

  // ===== Middleware chain — CLAUDE.md §4 order. This ordering is FIXED; do not reorder. =====

  // 1. requestId (IMPLEMENTED): assign id, bind ALS context, echo header.
  app.use((_req: Request, res: Response, next: NextFunction): void => {
    const requestId = randomUUID();
    res.setHeader('x-request-id', requestId);
    // principal stays null until auth (M2); never fabricate a default principal (§4).
    runWithContext({ requestId, principal: null }, () => {
      next();
    });
  });

  // 2. originCheck (STUB — TODO M2/M4, T07/T15): Origin/Host allow-list, DNS-rebinding defense.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 3. bodyLimit (parser + coarse cap): parse JSON so the transport receives req.body.
  app.use(express.json({ limit: MAX_BODY_BYTES }));

  // 4. auth (STUB — TODO M2, T01/T02): bearer -> Principal; reject pre-transport; 401 on failure.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 5. httpRateLimit (STUB — TODO M3, T11): per-principal request-volume token bucket; 429 + Retry-After.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 6. concurrencyCap (STUB — TODO M3): bound global in-flight requests; shed (503), never queue unbounded.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // ===== Streamable HTTP transport — stateful per-session (sets up the T15 session infra) =====
  const transports = new Map<string, StreamableHTTPServerTransport>();

  app.post(MCP_ENDPOINT, async (req: Request, res: Response): Promise<void> => {
    const sessionId = req.header('mcp-session-id');
    let transport = sessionId !== undefined ? transports.get(sessionId) : undefined;

    if (transport === undefined && sessionId === undefined && isInitializeRequest(req.body)) {
      const created = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid: string): void => {
          transports.set(sid, created);
        },
      });
      created.onclose = (): void => {
        const sid = created.sessionId;
        if (sid !== undefined) transports.delete(sid);
      };
      const mcp = createServer();
      // SDK type gap: `StreamableHTTPServerTransport` structurally `implements Transport`
      // in the SDK's own build, but its `onclose`/`onerror`/`onmessage` are get/set
      // accessor pairs typed `X | undefined`, which our `exactOptionalPropertyTypes: true`
      // (tsconfig.json) refuses to assign into `Transport`'s `prop?: X` (optional-but-
      // never-explicit-undefined) fields. The SDK was not compiled under that flag, so
      // this mismatch is only visible from our stricter consumer config, not a bug in
      // our usage. `Transport` (the real SDK interface, not an erased/inferred shape)
      // is the assertion target; runtime behavior is unaffected — `connect()` only calls
      // documented `Transport` members that `StreamableHTTPServerTransport` implements.
      await mcp.connect(created as Transport);
      transport = created;
    }

    if (transport === undefined) {
      res.status(400).json({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Bad Request: no valid session for non-initialize request' },
        id: null,
      });
      return;
    }

    await transport.handleRequest(req, res, req.body);
  });

  const handleSessionRequest = async (req: Request, res: Response): Promise<void> => {
    const sessionId = req.header('mcp-session-id');
    const transport = sessionId !== undefined ? transports.get(sessionId) : undefined;
    if (transport === undefined) {
      res.status(400).send('Invalid or missing session id');
      return;
    }
    await transport.handleRequest(req, res);
  };

  app.get(MCP_ENDPOINT, handleSessionRequest);   // SSE stream for server->client messages
  app.delete(MCP_ENDPOINT, handleSessionRequest); // session teardown

  // Liveness probe — NOT part of the MCP protocol. Used by Docker HEALTHCHECK + smoke test.
  app.get('/healthz', (_req: Request, res: Response): void => {
    res.status(200).json({ status: 'ok' });
  });

  return app;
}
