import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { z } from 'zod';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { createHttpApp } from '../../src/server/httpApp.js';

const echoOutputSchema = z.object({ message: z.string() }).strict();

describe('M0 smoke: echo over Streamable HTTP via a real MCP SDK client', () => {
  let httpServer: Server;
  let baseUrl: string;

  beforeAll(async () => {
    const app = createHttpApp();
    await new Promise<void>((resolve) => {
      httpServer = app.listen(0, '127.0.0.1', () => {
        resolve();
      });
    });
    const address = httpServer.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      httpServer.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  });

  it('serves a healthz liveness probe (supertest against the running app)', async () => {
    await request(baseUrl).get('/healthz').expect(200, { status: 'ok' });
  });

  it('lists tools and calls echo, and the structured output validates', async () => {
    const client = new Client({ name: 'm0-smoke-test', version: '0.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`));
    // SDK type gap (same root cause as src/server/httpApp.ts): `StreamableHTTPClientTransport`
    // structurally `implements Transport`, but its `sessionId` is a getter typed
    // `string | undefined`, which our `exactOptionalPropertyTypes: true` (tsconfig.json)
    // refuses to assign into `Transport`'s `sessionId?: string` (optional-but-never-
    // explicit-undefined) field. The SDK was not compiled under that flag, so this is only
    // visible from our stricter consumer config, not a bug in our usage. `Transport` (the
    // real SDK interface, not an erased/inferred shape) is the assertion target; runtime
    // behavior is unaffected — `connect()` only calls documented `Transport` members that
    // `StreamableHTTPClientTransport` implements.
    await client.connect(transport as Transport);

    try {
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name)).toContain('echo');

      const result = await client.callTool({
        name: 'echo',
        arguments: { message: 'hello, mcp' },
      });

      // The SDK already validates structuredContent against the advertised outputSchema;
      // we re-validate with our own strict Zod object to make the assertion explicit.
      const parsed = echoOutputSchema.parse(result.structuredContent);
      expect(parsed).toEqual({ message: 'hello, mcp' });
      expect(result.isError ?? false).toBe(false);
    } finally {
      await transport.close();
    }
  });
});
