# M1 Schema Validation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Do the tasks **in order**; each ends with a Verify step and a conventional commit. Do not start a task before its predecessor's Verify passes. Branch: `m1/schema-validation`.

**Goal:** Turn the M0 pass-through `withGuards` into a real schema-validation trust boundary and add the first batch of real tools. Concretely, M1 delivers: (1) **strict input rejection** — a tool call carrying an unknown/extra key is *rejected*, never silently accepted; (2) the real **`withGuards` steps 4, 6, 7, 9** (serialized-arg byte cap, output validation against `outputSchema`, output sanitization, and structured error mapping) — authz (1,2), rate limiting (3), and per-tool timeout (5) stay `TODO` until M2/M3; (3) a hostile-input-safe **bounded JSON-Schema validator** (`json_validate` treats the user-supplied schema itself as attacker input); (4) **four new tools** with strict input **and** output schemas — `get_time`, `hash_text`, `uuid_generate`, `json_validate`; and (5) the adversarial **`T05_schema_rejection`** suite, after which T05 flips to `CLOSED` in the threat model and Claim Audit.

The central, already-decided mechanism (verified against the installed `@modelcontextprotocol/sdk@1.29.0` — see Task 1): the M0 SDK parses input with a **non-strict** `z.object(shape)` built from the raw `ZodRawShape`, which *strips* unknown keys before any callback runs (`task-10-report.md`'s finding). M1 fixes this at the registration seam: `register()` hands the SDK a **pre-built strict `ZodObject`** (`z.object(tool.inputSchema).strict()`) instead of the raw shape. The SDK stores a pre-built schema instance *as-is* (`getZodSchemaObject`), preserves its strictness (`normalizeObjectSchema`), and parses the **raw** `request.params.arguments` with it (`validateToolInput`) — so unknown keys are **rejected by the SDK itself, before `withGuards` executes**. This avoids the "T05 passes for the wrong reason" trap: `withGuards` never has to re-strict already-stripped args, because there is nothing left to strip — the SDK already rejected it.

M1 is "done" (CLAUDE.md §10) when: code merged, CI green (typecheck, lint, build, unit, integration, **adversarial**), `docs/THREAT-MODEL.md` shows **T05 CLOSED**, and the human can demo an extra-key call being rejected end-to-end via a real MCP client. Auth, rate limiting, and tools 6–12 remain **out of scope** for M1.

**Architecture:**

```
register(server, tool)                       ── src/tools/registry.ts (rewritten in Task 1)
  ├─ inputSchema  = z.object(tool.inputSchema).strict()   ← SDK parses RAW args with THIS,
  ├─ outputSchema = z.object(tool.outputSchema).strict()    rejecting unknown keys itself
  └─ cb           = withGuards(tool)

SDK CallTool dispatch (unchanged, official):
  validateToolInput(strict)  ──► unknown key ⇒ "Unrecognized key(s) in object: …"  (SDK error, T05)
        │  (args now validated: no unknown keys, correctly typed)
        ▼
  executeToolHandler ─► withGuards(tool)(args, extra)      ── src/tools/registry.ts
        try {
          // 1 TODO(M2) resolve principal · 2 TODO(M2) authorize · 3 TODO(M3) tool rate limit
          4  enforceInputByteCap(args, tool.maxInputBytes)          ── guardHelpers  (→ arguments_too_large)
          // 5 TODO(M3) execute under timeoutMs + AbortSignal
             output = await tool.handler(args, ctx)
          6  validateOutput(tool.outputSchema, output)   // z.object(shape).strict().parse
          7  sanitizeOutput(validated)                   // control-char strip + length cap ONLY (T13 → M4)
          // 8 TODO(M2/M3) metric + audit log
             return { content:[…JSON.stringify(sanitized)…], structuredContent: sanitized }
        } catch (err) {
          9  return toStructuredToolError(err, ctx.logger) // ToolError→its code; else internal_error
        }                                                   // RETURNS isError result, never re-throws
        ▼
  validateToolOutput (SDK): skipped when isError:true; else strict-revalidates structuredContent
```

Two distinct client-facing error surfaces (Tasks 2–8 assert against both):
- **SDK strict-input rejection** (before `withGuards` runs) → first text block is plain text `MCP error -32602: Input validation error: Invalid arguments for tool <name>: [ … "Unrecognized key(s) in object: '…'" … ]` → matched with `/unrecognized key/i`.
- **`withGuards` structured errors** (steps 4/6/9) → first text block is JSON `{"error":{"code":"…","message":"…"}}` → read with `JSON.parse(firstText(res)).error.code`. Codes: `arguments_too_large` (step 4), `input_too_complex` (Task 2, `SchemaComplexityError`), `internal_error` with message exactly `Internal tool error.` (step 9 generic, incl. output-shape violations from step 6). No stack traces, file paths, module paths, or internals ever appear.

New supporting modules: `src/tools/lib/guardHelpers.ts` (Task 1 — `ToolError`, `enforceInputByteCap`, `validateOutput`, `sanitizeOutput`, `toStructuredToolError`) and `src/tools/lib/jsonSchemaGuard.ts` (Task 2 — bounded JSON-Schema size/depth cap + `SchemaComplexityError extends ToolError`).

**Tech Stack (unchanged from M0 — see ADR-0002; no new dependencies):**

M1 adds **no** packages. Everything is hand-rolled on the pins already in `package.json`:

| Layer | Package | Exact pin |
|---|---|---|
| MCP SDK | `@modelcontextprotocol/sdk` | 1.29.0 |
| Validation | `zod` | 3.25.76 |
| HTTP | `express` | 5.2.1 |
| Logging | `pino` | 10.3.1 |
| Tests | `vitest` / `@vitest/coverage-v8` | 4.1.10 |
| HTTP test | `supertest` | 7.2.2 |
| TS | `typescript` | 5.9.3 |

New files this milestone: `src/tools/lib/guardHelpers.ts`, `src/tools/lib/jsonSchemaGuard.ts` (Task 2), `src/tools/getTime.ts`, `src/tools/hashText.ts`, `src/tools/uuidGenerate.ts`, `src/tools/jsonValidate.ts` (Tasks 3–6, camelCase filenames per M0's existing convention — e.g. `httpApp.ts`, `createServer.ts` — tool *names* stay `snake_case` per the SDK-facing manifest, e.g. `get_time`). Rewritten: `src/tools/registry.ts` (Task 1). Additional import subpath used (present in the 1.29.0 `exports` map, verified installed): `@modelcontextprotocol/sdk/inMemory.js` (test harness for driving a real `Client` against fixture tools without an HTTP listener). `node:crypto` (`randomUUID`, `createHash`) is used by the tool tasks — Node built-in, no dependency.

## Global Constraints (carry M0 forward — CLAUDE.md — plus M1 additions)

- **`any` is banned** (§7). Use `unknown` + a Zod parse at the boundary. Honest, typed `as`/`as unknown as` bridges across an SDK generic gap are allowed and must carry a one-line justification comment (as in M0's `registry.ts`).
- tsconfig stays **`strict: true`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`** — code must satisfy all three.
- **`.strict()` everywhere, now runtime-enforced.** Input strictness is enforced by handing the SDK a strict `ZodObject` at registration (unknown keys *rejected*, not stripped). Output strictness is enforced inside `withGuards` step 6 (`z.object(tool.outputSchema).strict().parse`) *and* by registering a strict output object as an SDK-side backstop. **Never widen a schema to accommodate a client or handler bug** (§12).
- **Never hand-roll MCP protocol framing / raw JSON-RPC** (§1, §12). All protocol behavior via the SDK. **SDK-drift mandate (§1):** the strict-registration mechanism, the exact `/unrecognized key/i` phrasing, and the `isError`-passthrough behavior were verified against the *installed* `1.29.0` source and a live in-memory round-trip (Task 1). Do not substitute a different mechanism; if your own re-verification contradicts this, STOP and report rather than silently changing it.
- **Middleware order (§4) is FIXED and untouched this milestone.**
- **`withGuards` 9-step numbering is load-bearing — never renumber.** M1 implements **steps 4, 6, 7, 9** only. **Steps 1, 2, 3, 5, 8 keep their EXACT existing `TODO` comment wording and numbering** from M0's `registry.ts` — do not edit, reword, or reorder them.
- **Step 7 scope is capped:** control-character strip + per-string length cap **only**. T13 untrusted-content wrapping of fetched third-party data is explicitly **deferred to M4** — do not implement more.
- **Named constants, no magic numbers** (§7): byte caps, length caps, error codes, and error messages are exported named constants in `guardHelpers.ts`.
- **Errors are structured and internal-detail-free** (§6, §7): unexpected throws collapse to `{"error":{"code":"internal_error","message":"Internal tool error."}}`; the real error is logged to stderr only. `withGuards` **returns** an `isError` result and never re-throws (a raw throw leaks `error.message` to the client verbatim — verified).
- **Tests drive a real MCP SDK client, never a direct handler call** (§8). Task 1's fixture tools are **test-only** (`fixture_*`), registered onto a throwaway server and exercised through a real `Client`; they never appear in `createServer()`. Fixtures use obviously-fake values (§12).
- **Every control lands with its test in the same commit** (§11), and each adversarial control must go red if deleted (§8) — verified and noted in the PR body.

---

### Task 1: Strict input registration + `withGuards` steps 4/6/7/9 + guard helpers

**Files:** `src/tools/lib/guardHelpers.ts` (new), `src/tools/registry.ts` (full rewrite), `tests/integration/withGuards.test.ts` (new). `src/tools/echo.ts` and `src/server/createServer.ts` are **unchanged** — `echo`'s raw-shape schemas flow through the rewritten `register()` untouched, and the M0 smoke test must stay green.

**Interfaces exposed (imported verbatim by Tasks 2–8):**
- `guardHelpers.ts`: `ToolError` (class; constructor `(code: string, message: string)`), `enforceInputByteCap`, `validateOutput`, `sanitizeOutput`, `toStructuredToolError`, and constants `ARGUMENTS_TOO_LARGE_CODE`, `INTERNAL_ERROR_CODE`, `INTERNAL_ERROR_MESSAGE`, `MAX_OUTPUT_STRING_CHARS`.
- `registry.ts`: `withGuards(tool)`, `register(server, tool)` (signatures unchanged from M0). `register()`'s internal local variable holding the strict input `ZodObject` is named `inputObject` (referenced by name in Task 8's delete-the-control drill — do not rename without updating Task 8).

**Steps:**

1. [ ] Create `src/tools/lib/guardHelpers.ts`:
```ts
import { z } from 'zod';
import type { Logger } from 'pino';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

// --- Named constants (CLAUDE.md §7: no magic numbers) ---

/** withGuards step 4 (serialized-arg byte cap) rejection code. Referenced by T04/T05. */
export const ARGUMENTS_TOO_LARGE_CODE = 'arguments_too_large';
/** withGuards step 9 generic fallthrough: code + message for any UNEXPECTED throw. */
export const INTERNAL_ERROR_CODE = 'internal_error';
export const INTERNAL_ERROR_MESSAGE = 'Internal tool error.';
/** withGuards step 7: hard cap (chars) on any single output string after control-char stripping. */
export const MAX_OUTPUT_STRING_CHARS = 100_000;

/**
 * C0/C1 control characters to strip from output strings, EXCLUDING tab (\t = 	),
 * newline (\n = 
), and carriage return (\r = ), which are preserved.
 */
const CONTROL_CHARS = /[ ---]/g;

/**
 * A structured, CLIENT-SAFE tool error. Its `code` and `message` are intentionally safe to
 * surface to the calling agent: they must never carry stack traces, file paths, or other
 * internals. withGuards step 9 renders it as `{"error":{"code","message"}}`. Subclasses pass
 * a specific `code` (e.g. M1 Task 2's `SchemaComplexityError` calls `super('input_too_complex', …)`).
 */
export class ToolError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ToolError';
    this.code = code;
  }
}

/**
 * withGuards step 4 (CLAUDE.md §3, T04): reject when the serialized arguments exceed the
 * tool's byte cap. Unknown keys are already rejected upstream by the SDK's strict input parse
 * (see registry.register), so `args` is the validated input the handler will actually process.
 */
export function enforceInputByteCap(args: unknown, maxInputBytes: number, toolName: string): void {
  const bytes = Buffer.byteLength(JSON.stringify(args ?? null), 'utf8');
  if (bytes > maxInputBytes) {
    throw new ToolError(
      ARGUMENTS_TOO_LARGE_CODE,
      `Arguments for tool "${toolName}" exceed the ${maxInputBytes}-byte limit (${bytes} bytes).`,
    );
  }
}

/**
 * withGuards step 6 (CLAUDE.md §3): validate a handler's output against a STRICT object built
 * from the tool's declared outputSchema BEFORE it leaves the server. A shape violation (missing
 * field, wrong type, or EXTRA key) is a server-side bug: it must surface as an error — mapped to
 * a generic internal error by toStructuredToolError so the offending field is never disclosed —
 * and must never ship malformed structured content to the client.
 */
export function validateOutput<O extends z.ZodRawShape>(
  outputSchema: O,
  output: unknown,
): z.infer<z.ZodObject<O>> {
  return z.object(outputSchema).strict().parse(output);
}

/**
 * withGuards step 7 (M1 SCOPE ONLY): sanitize output — recursively strip control characters from
 * every string and cap each string's length. NOTE: T13 untrusted-content wrapping of fetched
 * third-party data is explicitly OUT OF SCOPE this milestone and lands in M4. Do not add more
 * than control-char strip + length cap here.
 */
export function sanitizeOutput<T>(output: T): T {
  return sanitizeValue(output) as T;
}

function sanitizeValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return sanitizeString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      result[key] = sanitizeValue(item);
    }
    return result;
  }
  return value;
}

function sanitizeString(value: string): string {
  const stripped = value.replace(CONTROL_CHARS, '');
  return stripped.length > MAX_OUTPUT_STRING_CHARS
    ? stripped.slice(0, MAX_OUTPUT_STRING_CHARS)
    : stripped;
}

/**
 * withGuards step 9 (CLAUDE.md §3, §6): map ANY throw to a structured, internal-detail-free MCP
 * tool error, returned as an isError CallToolResult. A ToolError carries a client-safe
 * code+message; anything else collapses to a generic internal error so stack traces, file paths,
 * and internals never leak. RETURNS (never re-throws): a raw throw would let the SDK surface
 * `error.message` verbatim to the client (verified against @modelcontextprotocol/sdk@1.29.0).
 */
export function toStructuredToolError(error: unknown, logger: Logger): CallToolResult {
  if (error instanceof ToolError) {
    return toErrorResult(error.code, error.message);
  }
  // Unexpected: record the real error server-side (stderr only), return an opaque message.
  logger.error({ err: error }, 'unhandled tool error');
  return toErrorResult(INTERNAL_ERROR_CODE, INTERNAL_ERROR_MESSAGE);
}

function toErrorResult(code: string, message: string): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify({ error: { code, message } }) }],
    isError: true,
  };
}
```

2. [ ] Rewrite `src/tools/registry.ts` in full. `register()` now hands the SDK a **strict `ZodObject`** for both input and output; `withGuards` implements steps **4, 6, 7, 9** and keeps steps **1, 2, 3, 5, 8** as their EXACT M0 `TODO` comments:
```ts
import { z } from 'zod';
import type { McpServer, ToolCallback } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { ToolDef, ToolContext } from '../types.js';
import { getContext } from '../security/context.js';
import { logger } from '../obs/logger.js';
import {
  enforceInputByteCap,
  sanitizeOutput,
  toStructuredToolError,
  validateOutput,
} from './lib/guardHelpers.js';

/**
 * Callback shape the SDK's `registerTool` expects for a tool handler.
 *
 * SDK type risk (CLAUDE.md §1, "SDK API drift"): `@modelcontextprotocol/sdk@1.29.0`'s
 * own `ToolCallback<Args>` is a conditional type keyed on `Args`. When `Args` is a
 * generic type parameter (as it is here, and in `register` below) rather than a
 * concrete shape, TS defers the conditional and infers the callback's `args`
 * parameter as `ShapeOutput<ZodRawShape>` instead of `ShapeOutput<I>`, which then
 * fails to assign into `ToolDef.handler`'s `z.infer<z.ZodObject<I>>` parameter
 * (TS2322/TS2345). Declaring the callback's shape explicitly — structurally
 * identical to what `ToolCallback<I>` resolves to for a concrete `I` — sidesteps the
 * deferred-conditional-type inference gap without introducing `any`.
 */
type GuardedToolCallback<I extends z.ZodRawShape> = (
  args: z.infer<z.ZodObject<I>>,
  extra: { signal: AbortSignal; requestId: string | number },
) => Promise<CallToolResult>;

/**
 * Wraps a tool handler with the withGuards pipeline (CLAUDE.md §3).
 * M1: implements steps 4, 6, 7, 9. Steps 1/2/3/5/8 remain numbered TODOs (M2/M3),
 * unchanged from M0 — do NOT renumber; later prompts reference these exact numbers.
 */
export function withGuards<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  tool: ToolDef<I, O>,
): GuardedToolCallback<I> {
  const guarded: GuardedToolCallback<I> = async (args, extra): Promise<CallToolResult> => {
    const context = getContext();
    const ctx: ToolContext = {
      requestId: context?.requestId ?? String(extra.requestId),
      signal: extra.signal,
      logger: logger.child({ tool: tool.name }),
      principal: context?.principal ?? null,
    };
    try {
      // 1. TODO(M2): resolve Principal from AsyncLocalStorage — absent ⇒ throw, never default.
      // 2. TODO(M2): authorize principal.scopes ⊇ tool.requiredScope (403 on miss).
      // 3. TODO(M3): per-tool-class rate limit check (see §4 for why this is ALSO at this layer).
      // 4. serialized-arg byte cap (M1). Unknown keys were already rejected by the SDK's strict
      //    input parse (see register), so `args` is the validated input the handler will process.
      enforceInputByteCap(args, tool.maxInputBytes, tool.name);
      // 5. TODO(M3): execute under tool.timeoutMs with an AbortSignal that cancels the handler.
      // `args` is typed as z.infer<z.ZodObject<I>> via GuardedToolCallback, so it flows in uncast.
      const output = await tool.handler(args, ctx);
      // 6. validate output against z.object(tool.outputSchema).strict() before it leaves the
      //    server (M1). A wrong/extra-keyed shape is a server bug: error, never a bad response.
      const validated = validateOutput(tool.outputSchema, output);
      // 7. sanitize output — strip control chars + cap string length (M1). T13 untrusted-content
      //    wrapping is OUT OF SCOPE this milestone (deferred to M4).
      const sanitized = sanitizeOutput(validated);
      // 8. TODO(M2/M3): emit prom-client metric + structured audit log line.
      return {
        content: [{ type: 'text', text: JSON.stringify(sanitized) }],
        structuredContent: sanitized,
      };
    } catch (err: unknown) {
      // 9. map any throw to a structured MCP error — never leak stack traces/internals (M1).
      //    Returns an isError result; never re-throws (a raw throw leaks error.message verbatim).
      return toStructuredToolError(err, ctx.logger);
    }
  };
  return guarded;
}

/**
 * Registers a ToolDef with an McpServer.
 *
 * T05 / CLAUDE.md §3: the SDK is handed a STRICT `ZodObject` (not the raw `ZodRawShape`). The
 * SDK stores a pre-built schema instance as-is (`getZodSchemaObject`), preserves its strictness
 * (`normalizeObjectSchema`), and parses the RAW `request.params.arguments` with it
 * (`validateToolInput`) — so unknown input keys are REJECTED by the SDK itself, BEFORE withGuards
 * runs. A raw shape would instead be wrapped in a NON-strict `z.object(shape)` that silently
 * STRIPS unknown keys (the M0 behaviour / task-10 finding). Verified against the installed
 * @modelcontextprotocol/sdk@1.29.0 (mcp.js + zod-compat.js) and a live in-memory round-trip.
 * The output object is registered strict too, as a defense-in-depth backstop to withGuards step 6.
 */
export function register<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  server: McpServer,
  tool: ToolDef<I, O>,
): void {
  const inputObject = z.object(tool.inputSchema).strict();
  const outputObject = z.object(tool.outputSchema).strict();
  server.registerTool<typeof outputObject, typeof inputObject>(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: inputObject,
      outputSchema: outputObject,
    },
    // Honest bridge (as in M0): our concretely-typed GuardedToolCallback<I> cannot be
    // structurally proven equal to the SDK's ToolCallback<typeof inputObject> while `I` is a
    // naked generic, so a single `as` is rejected (TS2352) and it must go through `unknown`.
    // The integration/adversarial tests driving a real MCP client are the real proof (§8).
    withGuards(tool) as unknown as ToolCallback<typeof inputObject>,
  );
}
```

3. [ ] Create `tests/integration/withGuards.test.ts` — drives **test-only** fixture tools through the **real** `register()` + `withGuards` + SDK dispatch via a real `Client` over an in-memory transport, exercising steps 4/6/7/9 and the SDK's strict-input rejection in isolation before the real tools exist. Also unit-tests the exported helpers:
```ts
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
    const res = await callTool(client, 'fixture_sanitize', { raw: 'a bc' });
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

  it('sanitizeOutput strips control chars, preserves whitespace, and caps length recursively', () => {
    expect(sanitizeOutput({ s: 'a bc' })).toEqual({ s: 'abc' });
    expect(sanitizeOutput({ nested: { list: ['x', 'y'] } })).toEqual({
      nested: { list: ['x', 'y'] },
    });
    expect(sanitizeOutput({ s: 'a\tb\nc\rd' })).toEqual({ s: 'a\tb\nc\rd' });
    const out = sanitizeOutput({ s: 'z'.repeat(MAX_OUTPUT_STRING_CHARS + 25) }) as { s: string };
    expect(out.s).toHaveLength(MAX_OUTPUT_STRING_CHARS);
  });
});
```

4. [ ] **Prove the controls are real (CLAUDE.md §8 red/green habit — record in the PR body):**
   - Delete `.strict()` from `validateOutput` (making it `z.object(outputSchema).parse(output)`) → `step 6` test goes red (the extra `leaked` key would be stripped and shipped, so `isError` no longer true). Restore.
   - In `toStructuredToolError`, temporarily return `toErrorResult(INTERNAL_ERROR_CODE, error instanceof Error ? error.message : String(error))` for the non-`ToolError` branch → `step 9` no-leak assertions go red. Restore.
   - In `register()`, temporarily change `inputSchema: inputObject` to `inputSchema: tool.inputSchema` (pass the raw shape instead of the strict object) → the strict-input test goes red (unknown key silently stripped, `isError` false). Restore.

**Verify & commit:** `npm run typecheck` (strict, 0 errors), `npm run lint` (0 errors, no `any`), `npm run build`, and `npm test` all pass — the new `tests/integration/withGuards.test.ts` is green **and** the M0 `tests/integration/smoke.test.ts` still passes (echo unchanged through the rewritten `register()`). If the live behavior of the SDK's strict-input rejection differs from what's asserted here (e.g. it surfaces as a rejected promise rather than an `isError` result — this was verified during planning via a live in-memory round-trip, but re-confirm against the actual test run), adjust the assertions to match REALITY and note the discrepancy in your report; do not weaken the test to force a pass. Commit: `feat(m1): strict input registration + withGuards steps 4/6/7/9 with guard helpers`.

---

### Task 2: `jsonSchemaGuard.ts` — schema-of-death cap + bounded subset validator

**Files:** `src/tools/lib/jsonSchemaGuard.ts` (new), `tests/unit/jsonSchemaGuard.test.ts` (new).

**Interfaces exposed:** `ComplexityLimits`, `SCHEMA_COMPLEXITY_LIMITS`, `DATA_COMPLEXITY_LIMITS`, `SchemaComplexityError`, `assertWithinComplexityBudget`, `JsonValidationResult`, `validateJsonAgainstSchema`.

**Steps:**

1. [ ] Create `src/tools/lib/jsonSchemaGuard.ts`:
```ts
import { ToolError } from './guardHelpers.js';

/** Caps for one user-supplied JSON value walked by the guard. */
export interface ComplexityLimits {
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxBytes: number;
}

// The schema is the primary attack surface; keep its budget tight.
const MAX_SCHEMA_DEPTH = 32;
const MAX_SCHEMA_NODES = 1_000;
const MAX_SCHEMA_BYTES = 32 * 1024;

// The data value can be a bit larger, but is still bounded.
const MAX_DATA_DEPTH = 64;
const MAX_DATA_NODES = 10_000;
const MAX_DATA_BYTES = 256 * 1024;

export const SCHEMA_COMPLEXITY_LIMITS: ComplexityLimits = {
  maxDepth: MAX_SCHEMA_DEPTH, maxNodes: MAX_SCHEMA_NODES, maxBytes: MAX_SCHEMA_BYTES,
};
export const DATA_COMPLEXITY_LIMITS: ComplexityLimits = {
  maxDepth: MAX_DATA_DEPTH, maxNodes: MAX_DATA_NODES, maxBytes: MAX_DATA_BYTES,
};

// Rough per-node byte estimates — bounds memory WITHOUT JSON.stringify, which would itself
// recurse over a hostile-deep structure.
const SCALAR_BYTES = 8;
const KEY_OVERHEAD_BYTES = 4;
const CONTAINER_OVERHEAD_BYTES = 2;

/** Raised when a user-supplied JSON value exceeds a complexity cap (schema-of-death defense). */
export class SchemaComplexityError extends ToolError {
  constructor(message: string) {
    super('input_too_complex', message);
    this.name = 'SchemaComplexityError';
  }
}

/**
 * Iteratively walks `value` (explicit stack, NEVER native recursion) and throws
 * `SchemaComplexityError` if it exceeds `limits` (nesting depth, node count, or approximate
 * serialized bytes). Safe to call on fully untrusted input — the guard itself cannot be driven
 * to overflow. `label` names the offending input in the client-safe message ("schema"/"data").
 */
export function assertWithinComplexityBudget(
  value: unknown, limits: ComplexityLimits, label: string,
): void {
  let nodeCount = 0;
  let approxBytes = 0;
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 1 }];

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break; // unreachable (length checked); satisfies noUncheckedIndexedAccess
    const { node, depth } = frame;

    if (depth > limits.maxDepth) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum nesting depth.`);
    }
    nodeCount += 1;
    if (nodeCount > limits.maxNodes) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum element count.`);
    }

    if (typeof node === 'string') {
      approxBytes += node.length + KEY_OVERHEAD_BYTES;
    } else if (Array.isArray(node)) {
      approxBytes += CONTAINER_OVERHEAD_BYTES;
      for (const child of node) stack.push({ node: child, depth: depth + 1 });
    } else if (node !== null && typeof node === 'object') {
      approxBytes += CONTAINER_OVERHEAD_BYTES;
      for (const [key, child] of Object.entries(node)) {
        approxBytes += key.length + KEY_OVERHEAD_BYTES;
        stack.push({ node: child, depth: depth + 1 });
      }
    } else {
      approxBytes += SCALAR_BYTES;
    }

    if (approxBytes > limits.maxBytes) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum size.`);
    }
  }
}

export interface JsonValidationResult {
  readonly valid: boolean;
  readonly errors: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const TYPE_CHECKS: Record<string, (v: unknown) => boolean> = {
  string: (v) => typeof v === 'string',
  number: (v) => typeof v === 'number',
  integer: (v) => typeof v === 'number' && Number.isInteger(v),
  boolean: (v) => typeof v === 'boolean',
  object: (v) => isPlainObject(v),
  array: (v) => Array.isArray(v),
  null: (v) => v === null,
};

function matchesType(type: string, value: unknown): boolean {
  const check = TYPE_CHECKS[type];
  return check === undefined ? true : check(value);
}

/**
 * Validates `data` against a documented SUBSET of JSON Schema draft-07: `type`, `enum`,
 * `properties`, `required`, `additionalProperties: false`, `items`, and the
 * `minLength`/`maxLength`/`minimum`/`maximum`/`minItems`/`maxItems` bounds. Unknown keywords are
 * ignored. PRECONDITION: callers MUST first run `assertWithinComplexityBudget` on BOTH arguments;
 * this function recurses, and its depth is only safe because that guard has bounded it.
 */
export function validateJsonAgainstSchema(schema: unknown, data: unknown): JsonValidationResult {
  const errors: string[] = [];
  validateNode(schema, data, '$', errors);
  return { valid: errors.length === 0, errors };
}

function validateNode(schema: unknown, data: unknown, path: string, errors: string[]): void {
  if (!isPlainObject(schema)) return; // non-object schema ⇒ accept anything (subset limitation)

  if (typeof schema.type === 'string' && !matchesType(schema.type, data)) {
    errors.push(`${path}: expected type "${schema.type}"`);
    return; // base type wrong ⇒ deeper checks are meaningless
  }

  if (Array.isArray(schema.enum)) {
    const encoded = JSON.stringify(data);
    if (!schema.enum.some((candidate) => JSON.stringify(candidate) === encoded)) {
      errors.push(`${path}: value is not one of the permitted enum values`);
    }
  }

  if (typeof data === 'string') {
    if (typeof schema.minLength === 'number' && data.length < schema.minLength) {
      errors.push(`${path}: string shorter than minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === 'number' && data.length > schema.maxLength) {
      errors.push(`${path}: string longer than maxLength ${schema.maxLength}`);
    }
  }

  if (typeof data === 'number') {
    if (typeof schema.minimum === 'number' && data < schema.minimum) {
      errors.push(`${path}: number below minimum ${schema.minimum}`);
    }
    if (typeof schema.maximum === 'number' && data > schema.maximum) {
      errors.push(`${path}: number above maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(data)) {
    if (typeof schema.minItems === 'number' && data.length < schema.minItems) {
      errors.push(`${path}: fewer than minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === 'number' && data.length > schema.maxItems) {
      errors.push(`${path}: more than maxItems ${schema.maxItems}`);
    }
    if (schema.items !== undefined) {
      data.forEach((item, index) => validateNode(schema.items, item, `${path}[${index}]`, errors));
    }
  }

  if (isPlainObject(data)) {
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (typeof key === 'string' && !(key in data)) {
          errors.push(`${path}.${key}: required property is missing`);
        }
      }
    }
    if (isPlainObject(schema.properties)) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (key in data) validateNode(propSchema, data[key], `${path}.${key}`, errors);
      }
      if (schema.additionalProperties === false) {
        const allowed = new Set(Object.keys(schema.properties));
        for (const key of Object.keys(data)) {
          if (!allowed.has(key)) errors.push(`${path}.${key}: additional property not permitted`);
        }
      }
    }
  }
}
```

2. [ ] Create `tests/unit/jsonSchemaGuard.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import {
  DATA_COMPLEXITY_LIMITS,
  SCHEMA_COMPLEXITY_LIMITS,
  SchemaComplexityError,
  assertWithinComplexityBudget,
  validateJsonAgainstSchema,
} from '../../src/tools/lib/jsonSchemaGuard.js';

function nestedObject(depth: number): unknown {
  let node: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < depth; i += 1) node = { child: node };
  return node;
}

describe('assertWithinComplexityBudget', () => {
  it('accepts a shallow, small value', () => {
    expect(() => assertWithinComplexityBudget({ a: 1 }, SCHEMA_COMPLEXITY_LIMITS, 'schema')).not.toThrow();
  });

  it('rejects a value deeper than maxDepth', () => {
    expect(() => assertWithinComplexityBudget(nestedObject(50), SCHEMA_COMPLEXITY_LIMITS, 'schema'))
      .toThrow(SchemaComplexityError);
  });

  it('rejects a value with too many nodes (wide fan-out)', () => {
    const wide: Record<string, number> = {};
    for (let i = 0; i < 5_000; i += 1) wide[`k${i}`] = i;
    expect(() => assertWithinComplexityBudget(wide, SCHEMA_COMPLEXITY_LIMITS, 'schema'))
      .toThrow(SchemaComplexityError);
  });

  it('rejects a value exceeding the byte budget', () => {
    const big = { s: 'x'.repeat(64 * 1024) };
    expect(() => assertWithinComplexityBudget(big, SCHEMA_COMPLEXITY_LIMITS, 'schema'))
      .toThrow(SchemaComplexityError);
  });

  it('allows data up to its (larger) depth budget', () => {
    expect(() => assertWithinComplexityBudget(nestedObject(50), DATA_COMPLEXITY_LIMITS, 'data')).not.toThrow();
  });
});

describe('validateJsonAgainstSchema', () => {
  it('accepts data that satisfies type, properties, and required', () => {
    const schema = { type: 'object', properties: { n: { type: 'integer' } }, required: ['n'] };
    expect(validateJsonAgainstSchema(schema, { n: 3 })).toEqual({ valid: true, errors: [] });
  });

  it('reports a type mismatch', () => {
    const res = validateJsonAgainstSchema({ type: 'string' }, 5);
    expect(res.valid).toBe(false);
    expect(res.errors[0]).toContain('expected type "string"');
  });

  it('reports a missing required field', () => {
    const res = validateJsonAgainstSchema({ type: 'object', required: ['id'] }, {});
    expect(res.valid).toBe(false);
  });

  it('enforces enum, bounds, and additionalProperties:false', () => {
    expect(validateJsonAgainstSchema({ enum: ['a', 'b'] }, 'c').valid).toBe(false);
    expect(validateJsonAgainstSchema({ type: 'number', minimum: 0, maximum: 10 }, 20).valid).toBe(false);
    expect(validateJsonAgainstSchema({ type: 'string', minLength: 2 }, 'x').valid).toBe(false);
    const strict = { type: 'object', properties: { a: { type: 'string' } }, additionalProperties: false };
    expect(validateJsonAgainstSchema(strict, { a: 'x', b: 1 }).valid).toBe(false);
    expect(validateJsonAgainstSchema({ type: 'array', items: { type: 'integer' }, minItems: 1 }, [1, 2]).valid).toBe(true);
  });
});
```

**Verify & commit:** `npm run typecheck && npm run lint && npm test` green. Commit: `feat(m1): bounded JSON-schema complexity guard + subset validator (schema-of-death defense)`.

---

### Task 3: `get_time` tool

**Files:** `src/tools/getTime.ts` (new), `src/server/createServer.ts` (edit — add `register`), `tests/unit/getTime.test.ts` (new).

**Steps:**

1. [ ] Create `src/tools/getTime.ts`:
```ts
import { z } from 'zod';
import type { ToolDef } from '../types.js';

const GET_TIME_TIMEOUT_MS = 5_000;
const GET_TIME_MAX_INPUT_BYTES = 4 * 1024;
const MAX_TIMEZONE_LEN = 64;
const DEFAULT_TIMEZONE = 'UTC';

/** True if `tz` is an IANA time zone Intl accepts. Rejects unknown zones before use. */
function isValidTimeZone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

const inputSchema = {
  timezone: z
    .string()
    .max(MAX_TIMEZONE_LEN)
    .refine(isValidTimeZone, { message: 'Unknown IANA time zone.' })
    .optional()
    .describe('IANA time zone (e.g. "America/New_York"). Defaults to UTC.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  unixMs: z.number().int().nonnegative().describe('Milliseconds since the Unix epoch (UTC).'),
  iso: z.string().describe('Current instant as an ISO-8601 UTC string.'),
  timezone: z.string().describe('The IANA time zone the localized field was rendered in.'),
  localized: z.string().describe('Human-readable current time rendered in `timezone`.'),
} satisfies z.ZodRawShape;

export const getTimeTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'get_time',
  title: 'Get Time',
  description:
    'Returns the current server time as epoch millis, an ISO-8601 UTC string, and a localized rendering in an optional IANA time zone.',
  inputSchema,
  outputSchema,
  requiredScope: 'time:read',
  costClass: 'cheap',
  timeoutMs: GET_TIME_TIMEOUT_MS,
  maxInputBytes: GET_TIME_MAX_INPUT_BYTES,
  handler: async ({ timezone }) => {
    const tz = timezone ?? DEFAULT_TIMEZONE;
    const now = new Date();
    const localized = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      dateStyle: 'full',
      timeStyle: 'long',
    }).format(now);
    return { unixMs: now.getTime(), iso: now.toISOString(), timezone: tz, localized };
  },
};
```

2. [ ] Edit `src/server/createServer.ts` — import and register (final form after Task 6 shown below; for this task add only `getTimeTool`):
```ts
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { register } from '../tools/registry.js';
import { echoTool } from '../tools/echo.js';
import { getTimeTool } from '../tools/getTime.js';

const SERVER_NAME = 'security-hardened-mcp-server';
const SERVER_VERSION = '0.1.0';

/** Builds a fresh McpServer with every tool registered. One instance per session. */
export function createServer(): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  register(server, echoTool);
  register(server, getTimeTool);
  return server;
}
```

3. [ ] Create `tests/unit/getTime.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { getTimeTool } from '../../src/tools/getTime.js';

const ctx = {} as never; // handler ignores ctx

describe('get_time', () => {
  it('returns epoch millis, an ISO string, and a localized rendering', async () => {
    const before = Date.now();
    const out = await getTimeTool.handler({ timezone: 'America/New_York' }, ctx);
    expect(out.unixMs).toBeGreaterThanOrEqual(before);
    expect(new Date(out.iso).toISOString()).toBe(out.iso);
    expect(out.timezone).toBe('America/New_York');
    expect(out.localized.length).toBeGreaterThan(0);
  });

  it('defaults the time zone to UTC when omitted', async () => {
    const out = await getTimeTool.handler({}, ctx);
    expect(out.timezone).toBe('UTC');
  });

  it('the input schema rejects an unknown time zone', () => {
    const parsed = getTimeTool.inputSchema.timezone.safeParse('Mars/Olympus');
    expect(parsed.success).toBe(false);
  });
});
```

**Verify & commit:** `npm run typecheck && npm run lint && npm test` green. Commit: `feat(m1): add get_time tool with strict input/output schemas`.

---

### Task 4: `hash_text` tool

**Files:** `src/tools/hashText.ts` (new), `src/server/createServer.ts` (edit), `tests/unit/hashText.test.ts` (new).

**Steps:**

1. [ ] Create `src/tools/hashText.ts`:
```ts
import { z } from 'zod';
import { createHash } from 'node:crypto';
import type { ToolDef } from '../types.js';

const HASH_TEXT_TIMEOUT_MS = 5_000;
const HASH_TEXT_MAX_INPUT_BYTES = 64 * 1024;
const MAX_TEXT_CHARS = 100_000;
const SUPPORTED_ALGORITHMS = ['sha256', 'sha384', 'sha512'] as const;

const inputSchema = {
  // `text` accepts ANY string, including control characters and lone surrogates: it is hashed as
  // UTF-8 bytes, so control chars carry no injection risk here and are intentionally NOT rejected
  // (T05 per-field decision). Length is capped to bound work.
  text: z.string().max(MAX_TEXT_CHARS).describe('The UTF-8 text to hash.'),
  algorithm: z.enum(SUPPORTED_ALGORITHMS).default('sha256').describe('Digest algorithm.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  algorithm: z.string().describe('The digest algorithm used.'),
  hexDigest: z.string().regex(/^[0-9a-f]+$/).describe('Lowercase hex digest.'),
  inputByteLength: z.number().int().nonnegative().describe('UTF-8 byte length of the input.'),
} satisfies z.ZodRawShape;

export const hashTextTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'hash_text',
  title: 'Hash Text',
  description: 'Computes a cryptographic digest (SHA-256/384/512) of the provided UTF-8 text.',
  inputSchema,
  outputSchema,
  requiredScope: 'hash:compute',
  costClass: 'cheap',
  timeoutMs: HASH_TEXT_TIMEOUT_MS,
  maxInputBytes: HASH_TEXT_MAX_INPUT_BYTES,
  handler: async ({ text, algorithm }) => {
    const hexDigest = createHash(algorithm).update(text, 'utf8').digest('hex');
    return { algorithm, hexDigest, inputByteLength: Buffer.byteLength(text, 'utf8') };
  },
};
```

2. [ ] Edit `src/server/createServer.ts` — add `import { hashTextTool } from '../tools/hashText.js';` and `register(server, hashTextTool);`.

3. [ ] Create `tests/unit/hashText.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { hashTextTool } from '../../src/tools/hashText.js';

const ctx = {} as never;

describe('hash_text', () => {
  it('matches node crypto for sha256', async () => {
    const out = await hashTextTool.handler({ text: 'hello', algorithm: 'sha256' }, ctx);
    expect(out.hexDigest).toBe(createHash('sha256').update('hello', 'utf8').digest('hex'));
    expect(out.inputByteLength).toBe(5);
  });

  it('accepts and safely hashes a control-character string', async () => {
    const raw = 'a bc';
    const out = await hashTextTool.handler({ text: raw, algorithm: 'sha512' }, ctx);
    expect(out.hexDigest).toBe(createHash('sha512').update(raw, 'utf8').digest('hex'));
  });

  it('rejects an unsupported algorithm at the schema', () => {
    expect(hashTextTool.inputSchema.algorithm.safeParse('md5').success).toBe(false);
  });
});
```

**Verify & commit:** gate green. Commit: `feat(m1): add hash_text tool with strict input/output schemas`.

---

### Task 5: `uuid_generate` tool

**Files:** `src/tools/uuidGenerate.ts` (new), `src/server/createServer.ts` (edit), `tests/unit/uuidGenerate.test.ts` (new).

**Steps:**

1. [ ] Create `src/tools/uuidGenerate.ts`:
```ts
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
import type { ToolDef } from '../types.js';

const UUID_TIMEOUT_MS = 5_000;
const UUID_MAX_INPUT_BYTES = 1_024;
const MAX_COUNT = 100;

const inputSchema = {
  count: z
    .number()
    .int()
    .min(1)
    .max(MAX_COUNT)
    .default(1)
    .describe('How many UUIDs to generate (1–100). Capped to bound output size.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  uuids: z.array(z.string().uuid()).describe('The generated RFC-4122 v4 UUIDs.'),
  count: z.number().int().describe('Number of UUIDs generated.'),
} satisfies z.ZodRawShape;

export const uuidGenerateTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'uuid_generate',
  title: 'Generate UUID',
  description: 'Generates one or more cryptographically-random RFC-4122 version-4 UUIDs.',
  inputSchema,
  outputSchema,
  requiredScope: 'uuid:generate',
  costClass: 'cheap',
  timeoutMs: UUID_TIMEOUT_MS,
  maxInputBytes: UUID_MAX_INPUT_BYTES,
  handler: async ({ count }) => {
    const uuids = Array.from({ length: count }, () => randomUUID());
    return { uuids, count };
  },
};
```

2. [ ] Edit `src/server/createServer.ts` — add `import { uuidGenerateTool } from '../tools/uuidGenerate.js';` and `register(server, uuidGenerateTool);`.

3. [ ] Create `tests/unit/uuidGenerate.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { uuidGenerateTool } from '../../src/tools/uuidGenerate.js';

const ctx = {} as never;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('uuid_generate', () => {
  it('defaults to one UUID', async () => {
    const out = await uuidGenerateTool.handler({ count: 1 }, ctx);
    expect(out.count).toBe(1);
    expect(out.uuids).toHaveLength(1);
    expect(out.uuids[0]).toMatch(UUID_RE);
  });

  it('generates the requested count of distinct v4 UUIDs', async () => {
    const out = await uuidGenerateTool.handler({ count: 5 }, ctx);
    expect(out.uuids).toHaveLength(5);
    expect(new Set(out.uuids).size).toBe(5);
  });

  it('rejects counts outside 1..100 at the schema', () => {
    expect(uuidGenerateTool.inputSchema.count.safeParse(0).success).toBe(false);
    expect(uuidGenerateTool.inputSchema.count.safeParse(101).success).toBe(false);
    expect(uuidGenerateTool.inputSchema.count.safeParse(1.5).success).toBe(false);
  });
});
```

**Verify & commit:** gate green. Commit: `feat(m1): add uuid_generate tool with strict input/output schemas`.

---

### Task 6: `json_validate` tool (uses the Task 2 guard)

**Files:** `src/tools/jsonValidate.ts` (new), `src/server/createServer.ts` (edit — final form), `tests/unit/jsonValidate.test.ts` (new).

**Steps:**

1. [ ] Create `src/tools/jsonValidate.ts`:
```ts
import { z } from 'zod';
import type { ToolDef } from '../types.js';
import {
  DATA_COMPLEXITY_LIMITS,
  SCHEMA_COMPLEXITY_LIMITS,
  assertWithinComplexityBudget,
  validateJsonAgainstSchema,
} from './lib/jsonSchemaGuard.js';

const JSON_VALIDATE_TIMEOUT_MS = 5_000;
const JSON_VALIDATE_MAX_INPUT_BYTES = 64 * 1024;

const inputSchema = {
  // `schema` and `data` are arbitrary JSON, typed `unknown` so Zod does NOT itself walk them
  // (a deep recursive Zod schema could be driven to overflow by the very payload we distrust).
  // The strict top-level object still REJECTS any key other than `schema`/`data`.
  schema: z.unknown().describe('A JSON Schema (documented subset) to validate against.'),
  data: z.unknown().describe('The JSON value to validate.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  valid: z.boolean().describe('Whether `data` satisfies `schema`.'),
  errors: z.array(z.string()).describe('Human-readable validation errors (empty when valid).'),
} satisfies z.ZodRawShape;

/**
 * THREAT (schema-of-death / algorithmic complexity): the JSON Schema passed as `schema` is
 * ATTACKER-CONTROLLED. A hostile client can hand-craft a schema with thousands of nested
 * `properties`/`items` (deep) or a huge fan-out (wide). A validator that walks such a schema
 * with unbounded native recursion suffers catastrophic stack growth or memory blowup — a DoS.
 * DEFENSE: before validating, `assertWithinComplexityBudget` caps the nesting depth, node count,
 * and approximate byte size of BOTH `schema` and `data` using an ITERATIVE walk (no native
 * recursion in the guard itself). Only after depth is proven ≤ the cap does the recursive subset
 * validator run, so its recursion depth is bounded and safe.
 */
export const jsonValidateTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'json_validate',
  title: 'Validate JSON',
  description:
    'Validates a JSON value against a user-supplied JSON Schema (documented subset). The schema is treated as hostile input: its size and nesting depth are capped.',
  inputSchema,
  outputSchema,
  requiredScope: 'json:validate',
  costClass: 'cheap',
  timeoutMs: JSON_VALIDATE_TIMEOUT_MS,
  maxInputBytes: JSON_VALIDATE_MAX_INPUT_BYTES,
  handler: async ({ schema, data }) => {
    // Schema-of-death defense — cap the hostile schema AND the data before walking either.
    assertWithinComplexityBudget(schema, SCHEMA_COMPLEXITY_LIMITS, 'schema');
    assertWithinComplexityBudget(data, DATA_COMPLEXITY_LIMITS, 'data');
    const result = validateJsonAgainstSchema(schema, data);
    return { valid: result.valid, errors: result.errors };
  },
};
```

2. [ ] Edit `src/server/createServer.ts` to its final form:
```ts
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { register } from '../tools/registry.js';
import { echoTool } from '../tools/echo.js';
import { getTimeTool } from '../tools/getTime.js';
import { hashTextTool } from '../tools/hashText.js';
import { uuidGenerateTool } from '../tools/uuidGenerate.js';
import { jsonValidateTool } from '../tools/jsonValidate.js';

const SERVER_NAME = 'security-hardened-mcp-server';
const SERVER_VERSION = '0.1.0';

/** Builds a fresh McpServer with every tool registered. One instance per session. */
export function createServer(): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  register(server, echoTool);
  register(server, getTimeTool);
  register(server, hashTextTool);
  register(server, uuidGenerateTool);
  register(server, jsonValidateTool);
  return server;
}
```

3. [ ] Create `tests/unit/jsonValidate.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { jsonValidateTool } from '../../src/tools/jsonValidate.js';
import { SchemaComplexityError } from '../../src/tools/lib/jsonSchemaGuard.js';

const ctx = {} as never;

function nestedSchema(depth: number): unknown {
  let node: Record<string, unknown> = { type: 'string' };
  for (let i = 0; i < depth; i += 1) node = { type: 'object', properties: { child: node } };
  return node;
}

describe('json_validate', () => {
  it('reports valid data against a well-formed schema', async () => {
    const out = await jsonValidateTool.handler(
      { schema: { type: 'object', properties: { n: { type: 'integer' } }, required: ['n'] }, data: { n: 1 } },
      ctx,
    );
    expect(out).toEqual({ valid: true, errors: [] });
  });

  it('reports invalid data with errors', async () => {
    const out = await jsonValidateTool.handler({ schema: { type: 'string' }, data: 5 }, ctx);
    expect(out.valid).toBe(false);
    expect(out.errors.length).toBeGreaterThan(0);
  });

  it('throws SchemaComplexityError on a schema-of-death (deep nesting)', async () => {
    await expect(jsonValidateTool.handler({ schema: nestedSchema(50), data: 'x' }, ctx))
      .rejects.toBeInstanceOf(SchemaComplexityError);
  });
});
```

**Verify & commit:** gate green. Commit: `feat(m1): add json_validate tool with hostile-schema depth/size cap`.

---

### Task 7: `T05_schema_rejection.test.ts` — full adversarial suite (real HTTP + real client)

**Files:** `tests/adversarial/T05_schema_rejection.test.ts` (new).

> Drives the **real** Express app (`createHttpApp`) with a **real** `@modelcontextprotocol/sdk` `Client` over `StreamableHTTPClientTransport` (CLAUDE.md §8 — not a direct handler call), against all four new tools plus `echo`.

**Steps:**

1. [ ] Create `tests/adversarial/T05_schema_rejection.test.ts`:
```ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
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
    await client.connect(transport);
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

  it('accepts a control-character string where the field allows it and hashes it safely', async () => {
    const raw = 'a bc';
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
```

**Verify & commit:** `npm run typecheck && npm run lint && npm test && npm run test:adversarial` all green. Commit: `test(m1): T05 adversarial schema-rejection suite over a real MCP client`.

---

### Task 8: Delete-the-control drill, threat model + claim audit, coverage/CI wiring, ADR, README

**Files:** `docs/THREAT-MODEL.md` (edit), `docs/ADR/0003-strict-input-validation.md` (new), `README.md` (edit), `vitest.config.ts` (edit), `package.json` (edit), `.github/workflows/ci.yml` (edit).

**Steps:**

1. [ ] **Delete-the-control drill #1 (strict input rejection).** In `src/tools/registry.ts` `register()`, temporarily change `inputSchema: inputObject,` to `inputSchema: tool.inputSchema,` (pass the raw shape instead of the strict object). Run `npm run test:adversarial`. **Record the actual output** — the "rejects an unknown/extra top-level key" test (and the no-leak test that reuses it) MUST go **red** (the extra key is now silently stripped, the call succeeds, `isError` is not `true`). Restore `inputSchema: inputObject,`, re-run, confirm **green**. Paste both runs' summaries into the PR body and the ADR (step 4).

2. [ ] **Delete-the-control drill #2 (schema-of-death cap).** In `src/tools/jsonValidate.ts` handler, temporarily comment out `assertWithinComplexityBudget(schema, SCHEMA_COMPLEXITY_LIMITS, 'schema');`. Run `npm run test:adversarial`. **Record the output** — "caps a deeply-nested hostile JSON Schema" MUST go **red** (with a depth-50 schema below the JS stack limit, the recursive validator now accepts it, `isError` is not `true`). Restore the line, re-run, confirm **green**. Paste both runs into the PR body.

3. [ ] Edit `docs/THREAT-MODEL.md` — flip **only** the T05 row and update the closing note:
   - T05 row `Status` cell: `OPEN` → `CLOSED`.
   - Replace the closing italic line with:
     > _T05 CLOSED in M1: `.strict()` Zod objects are handed to the SDK so unknown/extra keys are rejected against the raw JSON-RPC arguments (not stripped), output is strict-validated (withGuards step 6), and errors are internal-detail-free (step 9). `T05_schema_rejection.test.ts` fails when `.strict()` (input) or the json_validate complexity guard is removed — verified by the delete-the-control drill in the M1 PR. All other rows remain OPEN (auth T01–T03/T12 → M2; guards/limits T04/T11 → M3; T06–T10/T13–T15 → M4)._

4. [ ] Create `docs/ADR/0003-strict-input-validation.md`:
```markdown
# ADR-0003: Strict input validation via SDK-fed strict ZodObjects

- Status: Accepted
- Date: 2026-07-19
- Milestone: M1

## Context
CLAUDE.md §3 requires every tool's `inputSchema` to reject extra/unknown keys (`.strict()`),
and §0 forbids a control that passes for the wrong reason. `@modelcontextprotocol/sdk@1.29.0`
parses `params.arguments` BEFORE the tool callback runs and hands the callback only the parsed
data; a plain raw shape is wrapped in a NON-strict `z.object()` that silently STRIPS unknown
keys. A strict re-parse inside `withGuards` on that already-stripped `args` would always pass —
a false-positive control.

## Evidence (installed package source, read directly, plus a live in-memory round-trip)
- `dist/esm/server/mcp.js` `validateToolInput` → `safeParseAsync(normalizeObjectSchema(inputSchema), request.params.arguments)`; `executeToolHandler` passes `parseResult.data` to the callback.
- `mcp.js` `getZodSchemaObject`: a raw shape → `objectFromShape` (non-strict); a pre-built Zod schema instance → stored as-is.
- `zod-compat.js` `normalizeObjectSchema`: a v3 `ZodObject` is returned unchanged (preserving `.strict()`); `objectFromShape` uses a plain, non-strict `z.object(shape)`.
- `shared/protocol.d.ts` `RequestHandlerExtra` does not carry `params.arguments` — the raw args are unreachable from the callback's `extra`.
- A live in-memory round-trip (real `Client`/`McpServer` over `InMemoryTransport`) confirms: a raw-shape registration silently strips an extra key (`success:true`); a strict-object registration rejects it with `"Unrecognized key(s) in object: '<key>'"`, surfaced to the client as an `isError` result whose first text block matches `/unrecognized key/i`, with `structuredContent` absent.

## Decision
`register()` hands the SDK `z.object(tool.inputSchema).strict()` (a pre-built Zod schema
instance, accepted by `registerTool`'s typed `inputSchema?: InputArgs` parameter where
`InputArgs extends undefined | ZodRawShapeCompat | AnySchema`). The SDK stores it verbatim and
strict-parses the RAW arguments, rejecting unknown keys before `withGuards` runs. The `ToolDef`
contract keeps `inputSchema: I extends z.ZodRawShape`; strictness is applied once, centrally, at
the registration seam. Alternatives rejected: (a) raw args from `extra` — not present on the
type or at runtime; (b) overriding `server.server.setRequestHandler(CallToolRequestSchema, …)` —
reimplements SDK dispatch (manifest listing, error formatting, output validation) for no gain and
strictly more risk of hand-rolling protocol framing (CLAUDE.md §12).

## Proof
End-to-end in-memory Client↔Server dispatch: `{message:'hi', evil:'DROP'}` → isError with a
message matching `/unrecognized key/i`; wrong type → a distinct SDK validation error; the
advertised tool manifest gains `additionalProperties:false`; no stack trace or file path appears
in any error surfaced to the client. Reproduced by `tests/adversarial/T05_schema_rejection.test.ts`
and proven load-bearing by the delete-the-control drill (removing the strict registration turns
T05 red; restoring it turns T05 green again — both runs recorded in the M1 PR body).

## Consequences
Strict INPUT rejection is owned by the SDK parse fed a strict schema (not a numbered withGuards
step) — this is a deliberate, documented exception to "withGuards owns validation," justified
because the SDK's own dispatch runs strictly before withGuards and there is no way to intercept
raw arguments from within withGuards itself. withGuards owns steps 4 (arg byte cap), 6 (strict
OUTPUT validation), 7 (control-char strip/cap; T13 wrapping deferred to M4), and 9
(internal-detail-free error mapping).
```

5. [ ] Edit `vitest.config.ts` — add a per-directory coverage threshold (leave the M0 comment context):
```ts
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reportsDirectory: './coverage',
      include: ['src/**/*.ts'],
      // CLAUDE.md §8: 80% floor. src/tools/lib/ is first populated in M1 and is enforced now.
      // src/security/ gains its floor in M2, when auth code + tests exercise its helpers.
      thresholds: {
        'src/tools/lib/**/*.ts': { statements: 80, branches: 80, functions: 80, lines: 80 },
      },
    },
  },
});
```

6. [ ] Edit `package.json` `scripts` — add a coverage-enforcing script (leave all others):
```json
    "test:coverage": "vitest run --coverage",
```

7. [ ] Edit `.github/workflows/ci.yml` — add two steps after the existing `- run: npm test` line:
```yaml
      - run: npm run test:adversarial
      - run: npm run test:coverage
```

8. [ ] Edit `README.md`:
   - Change the status line to `> Status: **M1 (schema validation)**` and note strict input rejection + output validation are proven (T05 CLOSED); auth/rate-limit/other tools still open.
   - In the Tools table, change `get_time`, `hash_text`, `uuid_generate`, `json_validate` rows to **Implemented** (json_validate "Demonstrates" = "hostile-schema handling (schema-of-death)").
   - Update Known limitations: still no auth/scopes/rate limiting; per-tool authorization is M2; the arg byte-cap control exists but its dedicated adversarial test T04 lands in M3.
   - Append the M1 **Claim Audit** (blunt, CLAUDE.md §10):

| Resume phrase | Artifact | Verdict |
|---|---|---|
| "12 authenticated tools" | 5 of 12 tools exist (`echo`, `get_time`, `hash_text`, `uuid_generate`, `json_validate`); no auth yet — `withGuards` steps 1–2 are `TODO(M2)`, calls run with `principal: null` | **NOT YET** |
| "schema validation" | Strict input rejection is genuine and server-side: `register()` feeds the SDK `.strict()` objects, so unknown/extra keys, wrong types, missing required fields, out-of-range values, and deeply-nested payloads are rejected against the RAW arguments; output is strict-validated (step 6); `json_validate` caps a hostile schema's depth/size; errors are internal-detail-free (step 9). `T05_schema_rejection.test.ts` is green and **fails when strict registration or the complexity guard is removed** (delete-the-control drill recorded). | **PROVEN** |
| "rate limiting" | none yet (M3); `withGuards` step 3 + `rateLimit.ts` do not exist | **NOT YET** |
| "load-tested to 50+ concurrent" | none yet (M5) | **NOT YET** |

   State plainly: "schema validation" is now the one PROVEN phrase; the other three remain NOT YET as scoped. The per-tool arg **byte-cap** control (step 4) is implemented and unit-tested but its full adversarial proof is T04 (M3), so it is not yet claimed as an independently-proven line.

**Verify & commit:** run the full gate one final time:
```
npm run typecheck && npm run lint && npm run build && npm test && npm run test:adversarial && npm run test:coverage
```
All green; `docs/THREAT-MODEL.md` T05 = CLOSED; both delete-the-control drills recorded. Commit: `docs(m1): close T05, add ADR-0003, claim audit, coverage floor + CI steps`. Open the PR for `m1/schema-validation` with the two red→green drill transcripts in the body.

---

## Self-review — spec coverage

- **withGuards steps 4/6/7/9** (verified from CLAUDE-CODE-PROMPTS.md M1 verbatim + CLAUDE.md §3) → Task 1 registry rewrite; steps 1/2/3/5/8 keep exact M0 text.
- **Strict input rejection (the crux)** → Task 1 `register()` hands the SDK `z.object(shape).strict()`; mechanism proven end-to-end against the installed SDK (evidence + ADR-0003). Raw args unreachable from `extra` confirmed, so this is the only genuine option.
- **4 tools with strict input+output** → Tasks 3–6; scopes `time:read`/`hash:compute`/`uuid:generate`/`json:validate` already in `src/types.ts`.
- **Output validated before leaving the server** → step 6 (`.strict().parse`) + fixture `fixture_bad_output` test (Task 1) + SDK's own non-strict backstop.
- **Internal-detail-free errors** → step 9 `toStructuredToolError` + `guardHelpers`/T05 no-leak assertions.
- **json_validate hostile-schema cap** → Task 2 `jsonSchemaGuard` (iterative depth/node/byte caps, no native recursion in the guard) + explicit threat doc comment; T05 + unit tests.
- **T05 cases** (extra key / missing required / wrong type / deeply-nested / unicode+control-char) → Task 7, spread across `echo`, `hash_text`, `uuid_generate`, `json_validate`, with per-field control-char justification (hashed bytes accepted; scalar-typed fields reject nesting).
- **Delete-the-control drill** → Task 8 steps 1–2 (two controls, real red→green recorded).
- **THREAT-MODEL T05 → CLOSED + Claim Audit** → Task 8 with exact wording; only "schema validation" moves to PROVEN.
- **Global constraints** → no new deps; no `any` (only honest bridges); named constants; SDK owns framing; coverage floor on `src/tools/lib/` enabled.

## Risks / notes

1. **SDK registration typing.** `registerTool`'s `inputSchema?: InputArgs extends …|AnySchema` accepts the strict object (verified in `mcp.d.ts`); the `withGuards(tool) as unknown as ToolCallback<typeof inputObject>` bridge mirrors M0's established pattern. If tsc widens inference over the config literal, use explicit generics `server.registerTool<typeof outputObject, typeof inputObject>(…)` (already used in Task 1) — never `any`. Reconcile via `npm run typecheck`.
2. **Runtime mechanism is proven, not assumed.** The strict-rejection path was executed end-to-end against the installed `@modelcontextprotocol/sdk@1.29.0` + `zod@3.25.76` during planning (extra key → an SDK validation error matching `/unrecognized key/i`; manifest → `additionalProperties:false`). The strict object routes through the v3 classic parser (`normalizeObjectSchema` returns it unchanged). Task 1's own test run is the authoritative confirmation — if the live behavior differs in any way (exact error text, whether it's an `isError` result vs. a rejected promise), Task 1's implementer must adjust the assertions to match reality and flag the discrepancy, not force a pass.
3. **Step 7 scope honesty.** M1 implements only control-char strip + length cap; T13 untrusted-third-party-content wrapping is genuinely M4 (no M1 tool returns fetched content) and stays documented in the step-7 comment. Do not over-claim T13.
4. **Coverage thresholds only enforce with `--coverage`.** CI runs `npm run test:coverage`; keep `src/tools/lib/` branches covered (the unit tests are written to hit every keyword/limit branch). Do not add the `src/security/**` threshold in M1 — `context.ts`'s `requirePrincipal` is unexercised until M2 and would fail the floor.
5. **Client error surface.** `client.callTool` resolves with `isError: true` for tool/validation errors (not a thrown exception) — T05 asserts on `result.isError` / `content[0].text`, confirmed against the SDK during planning and re-confirmed by Task 1's own live test run.
