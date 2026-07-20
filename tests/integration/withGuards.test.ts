import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { register } from '../../src/tools/registry.js';
import {
  ToolError,
  enforceInputByteCap,
  sanitizeOutput,
  MAX_ARGS_DEPTH,
  MAX_OUTPUT_STRING_CHARS,
} from '../../src/tools/lib/guardHelpers.js';
import type { ToolDef } from '../../src/types.js';

const FIXTURE_TINY_CAP_BYTES = 8;
const LARGE_CAP_BYTES = 64 * 1024;

/** Builds a test-only ToolDef; `requiredScope: 'echo:call'` is unused (authz is TODO until M2). */
function makeFixture<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  def: Pick<ToolDef<I, O>, 'name' | 'inputSchema' | 'outputSchema' | 'maxInputBytes' | 'handler'>,
): ToolDef<I, O> {
  return {
    title: def.name,
    description: `M1 Task 1 fixture: ${def.name} (test-only; never registered in createServer)`,
    requiredScope: 'echo:call',
    costClass: 'cheap',
    timeoutMs: 5_000,
    ...def,
  };
}

const fixtureGood = makeFixture({
  name: 'fixture_good',
  inputSchema: { message: z.string() },
  outputSchema: { message: z.string() },
  maxInputBytes: LARGE_CAP_BYTES,
  handler: async ({ message }) => ({ message }),
});

const fixtureTinyCap = makeFixture({
  name: 'fixture_tiny_cap',
  inputSchema: { message: z.string() },
  outputSchema: { message: z.string() },
  maxInputBytes: FIXTURE_TINY_CAP_BYTES,
  handler: async ({ message }) => ({ message }),
});

const fixtureBadOutput = makeFixture({
  name: 'fixture_bad_output',
  inputSchema: {},
  outputSchema: { message: z.string() },
  maxInputBytes: LARGE_CAP_BYTES,
  // Deliberately violates outputSchema (extra key). step 6 (.strict) must catch it server-side.
  handler: async () => ({ message: 'ok', leaked: 'must-not-ship' } as unknown as { message: string }),
});

const fixtureThrow = makeFixture({
  name: 'fixture_throw',
  inputSchema: {},
  outputSchema: { ok: z.boolean() },
  maxInputBytes: LARGE_CAP_BYTES,
  // The thrown message is packed with "internal detail" the client must NEVER see.
  handler: async () => {
    throw new Error('db secret at C:\\Users\\app\\src\\secret.ts:42 in node_modules/pg');
  },
});

const fixtureSanitize = makeFixture({
  name: 'fixture_sanitize',
  inputSchema: { raw: z.string() },
  outputSchema: { clean: z.string() },
  maxInputBytes: LARGE_CAP_BYTES,
  handler: async ({ raw }) => ({ clean: raw }),
});

async function callTool(
  client: Client,
  name: string,
  args: Record<string, unknown>,
): Promise<CallToolResult> {
  return (await client.callTool({ name, arguments: args })) as CallToolResult;
}

function firstText(res: CallToolResult): string {
  const block = res.content[0];
  return block !== undefined && block.type === 'text' ? block.text : '';
}

describe('M1 Task 1: withGuards steps 4/6/7/9 via a real MCP SDK client', () => {
  let client: Client;

  beforeAll(async () => {
    const server = new McpServer({ name: 'm1-withguards-fixtures', version: '0.0.0' });
    register(server, fixtureGood);
    register(server, fixtureTinyCap);
    register(server, fixtureBadOutput);
    register(server, fixtureThrow);
    register(server, fixtureSanitize);

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    client = new Client({ name: 'm1-withguards-client', version: '0.0.0' });
    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
  });

  afterAll(async () => {
    await client.close();
  });

  it('happy path returns validated, sanitized structured output', async () => {
    const res = await callTool(client, 'fixture_good', { message: 'hello' });
    expect(res.isError ?? false).toBe(false);
    expect(res.structuredContent).toEqual({ message: 'hello' });
  });

  it('strict input: an unknown key is REJECTED by the SDK before withGuards (T05 seam)', async () => {
    const res = await callTool(client, 'fixture_good', { message: 'hello', evil: 1 });
    expect(res.isError).toBe(true);
    expect(firstText(res)).toMatch(/unrecognized key/i);
    expect(res.structuredContent).toBeUndefined();
  });

  it('step 4: serialized args over the byte cap yield arguments_too_large', async () => {
    const res = await callTool(client, 'fixture_tiny_cap', { message: 'far more than eight bytes' });
    expect(res.isError).toBe(true);
    expect(JSON.parse(firstText(res)).error.code).toBe('arguments_too_large');
  });

  it('step 6: a wrong output shape is caught server-side, never shipped to the client', async () => {
    const res = await callTool(client, 'fixture_bad_output', {});
    expect(res.isError).toBe(true);
    expect(res.structuredContent).toBeUndefined();
    const parsed = JSON.parse(firstText(res));
    expect(parsed.error.code).toBe('internal_error');
    expect(parsed.error.message).toBe('Internal tool error.');
  });

  it('step 7: control characters are stripped from output strings (whitespace preserved)', async () => {
    // NUL (\x00), BEL (\x07) and Unit Separator (\x1F) must be stripped; letters survive.
    const res = await callTool(client, 'fixture_sanitize', { raw: 'a\x00\x07b\x1Fc' });
    expect(res.isError ?? false).toBe(false);
    expect(res.structuredContent).toEqual({ clean: 'abc' });
  });

  it('step 9: an unexpected throw maps to a generic error and leaks NOTHING internal', async () => {
    const res = await callTool(client, 'fixture_throw', {});
    expect(res.isError).toBe(true);
    const text = firstText(res);
    const parsed = JSON.parse(text);
    expect(parsed.error.code).toBe('internal_error');
    expect(parsed.error.message).toBe('Internal tool error.');
    expect(text).not.toMatch(/\.ts:\d/);
    expect(text).not.toMatch(/node_modules/);
    expect(text).not.toMatch(/[A-Za-z]:\\/);
    expect(text).not.toContain('secret');
  });
});

describe('M1 Task 1: guardHelpers units', () => {
  it('ToolError extends Error and carries a code (Task 2 SchemaComplexityError depends on this)', () => {
    const err = new ToolError('input_too_complex', 'schema nesting too deep');
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ToolError);
    expect(err.code).toBe('input_too_complex');
    expect(err.message).toBe('schema nesting too deep');
  });

  it('enforceInputByteCap throws arguments_too_large past the cap and is silent under it', () => {
    let code = '';
    try {
      enforceInputByteCap({ a: 'x'.repeat(100) }, FIXTURE_TINY_CAP_BYTES, 'fixture_tiny_cap');
    } catch (err) {
      if (err instanceof ToolError) code = err.code;
    }
    expect(code).toBe('arguments_too_large');
    expect(() => enforceInputByteCap({ a: 1 }, LARGE_CAP_BYTES, 'fixture_good')).not.toThrow();
  });

  it('enforceInputByteCap throws input_too_complex (not a crash, not arguments_too_large) past MAX_ARGS_DEPTH', () => {
    // Regression test for the final-review finding: z.unknown() tool fields (e.g. json_validate's
    // schema/data) bypass Zod's shape validation, so args reaching enforceInputByteCap can be
    // arbitrarily deep. Without assertBoundedArgsDepth running first, a payload this deep — but
    // well under LARGE_CAP_BYTES — would instead reach the raw JSON.stringify call below and
    // crash with a native, uncaught RangeError. Built iteratively (never native recursion), same
    // convention as this file's other nested fixtures.
    let deep: unknown = 'leaf';
    for (let i = 0; i < MAX_ARGS_DEPTH + 50; i += 1) deep = { child: deep };

    let code = '';
    try {
      enforceInputByteCap(deep, LARGE_CAP_BYTES, 'fixture_good');
    } catch (err) {
      if (err instanceof ToolError) code = err.code;
    }
    expect(code).toBe('input_too_complex');
  });

  it('sanitizeOutput strips control chars, preserves whitespace, and caps length recursively', () => {
    // NUL (\x00) and BEL (\x07) must be stripped; letters survive.
    expect(sanitizeOutput({ s: 'a\x00b\x07c' })).toEqual({ s: 'abc' });
    // Unit Separator (\x1F) stripped inside an array element too.
    expect(sanitizeOutput({ nested: { list: ['x\x1F', 'y'] } })).toEqual({
      nested: { list: ['x', 'y'] },
    });
    expect(sanitizeOutput({ s: 'a\tb\nc\rd' })).toEqual({ s: 'a\tb\nc\rd' });
    const out = sanitizeOutput({ s: 'z'.repeat(MAX_OUTPUT_STRING_CHARS + 25) }) as { s: string };
    expect(out.s).toHaveLength(MAX_OUTPUT_STRING_CHARS);
  });
});
