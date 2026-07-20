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
      //    NOTE (forward-looking, not a behavior change): step 6 (output validate) runs BEFORE
      //    step 7 (sanitize), so a future tool whose sanitization could mutate a value below a
      //    schema constraint (e.g. a `.regex()` or `.min()` length) would have the SDK's own
      //    post-return validation throw on the SANITIZED value, since that check happens after
      //    this pipeline returns `sanitized` as `structuredContent`. Worth revisiting when M4
      //    adds `url_metadata` (a content-returning tool where sanitization is likely to matter).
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
