import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { createHttpApp } from '../../src/server/httpApp.js';

// Markers that would betray an internal leak in an error surfaced to the client.
const LEAK_MARKERS = [/\bat\s+\w/, /\.ts:\d/, /\.js:\d/, /node_modules/, /[A-Za-z]:\\/, /\/(Users|home|root|app)\//];

function firstText(result: CallToolResult): string {
  const block = result.content?.[0];
  return block && block.type === 'text' ? block.text : '';
}

// A schema nested deeper than MAX_SCHEMA_DEPTH (32) but shallower than the JS stack limit, so
// WITHOUT the complexity guard the recursive validator would happily accept it (the basis for
// the delete-the-control drill in Task 8).
function nestedSchema(depth: number): unknown {
  let node: Record<string, unknown> = { type: 'string' };
  for (let i = 0; i < depth; i += 1) node = { type: 'object', properties: { child: node } };
  return node;
}

describe('T05: strict schema rejection over Streamable HTTP with a real MCP client', () => {
  let httpServer: Server;
  let client: Client;
  let transport: StreamableHTTPClientTransport;

  beforeAll(async () => {
    const app = createHttpApp();
    await new Promise<void>((resolve) => {
      httpServer = app.listen(0, '127.0.0.1', () => resolve());
    });
    const { port } = httpServer.address() as AddressInfo;
    client = new Client({ name: 'T05-adversarial', version: '0.0.0' });
    transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`));
    // SDK type gap (same root cause as src/server/httpApp.ts and tests/integration/smoke.test.ts):
    // `StreamableHTTPClientTransport` structurally `implements Transport`, but its `sessionId` is
    // a getter typed `string | undefined`, which our `exactOptionalPropertyTypes: true`
    // (tsconfig.json) refuses to assign into `Transport`'s `sessionId?: string` field. The SDK was
    // not compiled under that flag, so this is only visible from our stricter consumer config, not
    // a bug in our usage. `Transport` (the real SDK interface) is the assertion target; runtime
    // behavior is unaffected — `connect()` only calls documented `Transport` members.
    await client.connect(transport as Transport);
  });

  afterAll(async () => {
    await transport.close();
    await new Promise<void>((resolve, reject) => {
      httpServer.close((err) => (err ? reject(err) : resolve()));
    });
  });

  const call = (name: string, args: Record<string, unknown>): Promise<CallToolResult> =>
    client.callTool({ name, arguments: args }) as Promise<CallToolResult>;

  it('rejects an unknown/extra top-level key instead of stripping it', async () => {
    const result = await call('echo', { message: 'hi', evil: 'DROP TABLE users' });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toBeUndefined();
    expect(firstText(result)).toMatch(/unrecognized key/i);
  });

  it('rejects a call missing a required field', async () => {
    const result = await call('hash_text', { algorithm: 'sha256' });
    expect(result.isError).toBe(true);
  });

  it('rejects a wrong-typed field', async () => {
    const result = await call('echo', { message: 42 });
    expect(result.isError).toBe(true);
  });

  it('rejects an out-of-range numeric argument', async () => {
    const result = await call('uuid_generate', { count: 10_000 });
    expect(result.isError).toBe(true);
  });

  it('rejects a deeply-nested payload where a scalar is expected', async () => {
    const result = await call('echo', { message: { a: { b: { c: { d: 1 } } } } });
    expect(result.isError).toBe(true);
  });

  it('caps a deeply-nested hostile JSON Schema (schema-of-death) with a safe error', async () => {
    const result = await call('json_validate', { schema: nestedSchema(50), data: 'x' });
    expect(result.isError).toBe(true);
    expect(JSON.parse(firstText(result)).error.code).toBe('input_too_complex');
  });

  it('caps args nested far past MAX_ARGS_DEPTH (500) with input_too_complex, not a crash', async () => {
    // Regression test for the final-review finding: before withGuards step 4 gained
    // assertBoundedArgsDepth, a payload this deep reached enforceInputByteCap's native
    // JSON.stringify BEFORE json_validate's handler ever ran assertWithinComplexityBudget,
    // crashing with an uncaught RangeError that surfaced as a generic internal_error instead
    // of the correctly-labeled input_too_complex.
    //
    // This deliberately bypasses client.callTool(): the reference SDK client's own transport
    // calls JSON.stringify(message) to serialize every outgoing request, and that call crashes
    // client-side on a payload this deep — BEFORE the request ever leaves the client (verified
    // empirically against this exact harness: depth 3000+ throws "Maximum call stack size
    // exceeded" inside client.callTool itself, so depth 5000 as a client.callTool() argument is
    // not a usable test). A hostile custom client is under no such constraint — it can build the
    // raw JSON-RPC request bytes by string concatenation, never calling JSON.stringify on the
    // full structure. That is what this test does, POSTing directly to the same session
    // established above. The server's express.json() body parser (an iterative parser, unlike
    // JSON.stringify) accepts it without crashing, proving the underlying server-side
    // vulnerability is real and reachable even though the reference client can't reproduce it.
    const depth = 4000; // safely past MAX_ARGS_DEPTH (500) and the ~3000 JSON.stringify wall
    let schemaJson = '';
    for (let i = 0; i < depth; i += 1) schemaJson += '{"type":"object","properties":{"child":';
    schemaJson += '{"type":"string"}';
    for (let i = 0; i < depth; i += 1) schemaJson += '}}';
    const body =
      '{"jsonrpc":"2.0","id":"depth-guard-probe","method":"tools/call","params":' +
      `{"name":"json_validate","arguments":{"schema":${schemaJson},"data":"x"}}}`;

    const sessionId = transport.sessionId;
    expect(sessionId).toBeDefined();
    const { port } = httpServer.address() as AddressInfo;
    const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-session-id': sessionId as string,
      },
      body,
    });
    expect(response.status).toBe(200);
    const raw = await response.text();
    const dataLine = raw.split('\n').find((line) => line.startsWith('data: '));
    expect(dataLine).toBeDefined();
    const rpcResponse = JSON.parse((dataLine as string).slice('data: '.length)) as {
      result: CallToolResult;
    };
    const result = rpcResponse.result;
    expect(result.isError).toBe(true);
    const text = firstText(result);
    const parsed = JSON.parse(text);
    expect(parsed.error.code).toBe('input_too_complex');
    expect(parsed.error.code).not.toBe('internal_error');
    for (const marker of LEAK_MARKERS) expect(text).not.toMatch(marker);
  });

  it('accepts a control-character string where the field allows it and hashes it safely', async () => {
    // NUL (\x00) and BEL (\x07) are legal in `hash_text`'s `text` field (T05 per-field decision,
    // see src/tools/hashText.ts) — it is hashed as UTF-8 bytes, not interpreted, so control chars
    // carry no injection risk here. Matches the repo's existing convention for control-char
    // fixtures (tests/integration/withGuards.test.ts).
    const raw = 'a\x00b\x07c';
    const result = await call('hash_text', { text: raw, algorithm: 'sha256' });
    expect(result.isError ?? false).toBe(false);
    const expected = createHash('sha256').update(raw, 'utf8').digest('hex');
    expect((result.structuredContent as { hexDigest: string }).hexDigest).toBe(expected);
  });

  it('accepts a well-formed unicode string in echo unchanged', async () => {
    const result = await call('echo', { message: 'héllo 🌍 café' });
    expect(result.isError ?? false).toBe(false);
    expect((result.structuredContent as { message: string }).message).toBe('héllo 🌍 café');
  });

  it('surfaces structured errors with no stack trace or file path', async () => {
    const results = [
      await call('echo', { message: 'hi', evil: 'x' }),
      await call('json_validate', { schema: nestedSchema(50), data: 'x' }),
    ];
    for (const result of results) {
      const text = firstText(result);
      for (const marker of LEAK_MARKERS) expect(text).not.toMatch(marker);
    }
  });
});
