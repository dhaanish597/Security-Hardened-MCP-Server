import type { z } from 'zod';
import type { McpServer, ToolCallback } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { ToolDef, ToolContext } from '../types.js';
import { getContext } from '../security/context.js';
import { logger } from '../obs/logger.js';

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
 * M0: PASS-THROUGH. Each numbered slot is filled IN ORDER by a later milestone.
 * Do NOT renumber — later prompts reference these exact step numbers.
 */
export function withGuards<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  tool: ToolDef<I, O>,
): GuardedToolCallback<I> {
  const guarded: GuardedToolCallback<I> = async (args, extra): Promise<CallToolResult> => {
    // 1. TODO(M2): resolve Principal from AsyncLocalStorage — absent ⇒ throw, never default.
    // 2. TODO(M2): authorize principal.scopes ⊇ tool.requiredScope (403 on miss).
    // 3. TODO(M3): per-tool-class rate limit check (see §4 for why this is ALSO at this layer).
    // 4. TODO(M3): serialized-arg byte cap against tool.maxInputBytes.
    // 5. TODO(M3): execute under tool.timeoutMs with an AbortSignal that cancels the handler.
    // 6. TODO(M1): validate output against z.object(tool.outputSchema).strict() before return.
    // 7. TODO(M4): sanitize output — strip control chars, cap length, wrap untrusted content (T13).
    // 8. TODO(M2/M3): emit prom-client metric + structured audit log line.
    // 9. TODO(M1): map any throw to a structured MCP error — never leak stack traces/internals.
    const context = getContext();
    const ctx: ToolContext = {
      requestId: context?.requestId ?? String(extra.requestId),
      signal: extra.signal,
      logger: logger.child({ tool: tool.name }),
      principal: context?.principal ?? null,
    };
    // `args` is explicitly typed as z.infer<z.ZodObject<I>> via GuardedToolCallback
    // above, so it flows into tool.handler without a cast.
    const output = await tool.handler(args, ctx);
    return {
      content: [{ type: 'text', text: JSON.stringify(output) }],
      structuredContent: output,
    };
  };
  return guarded;
}

/**
 * Registers a ToolDef with an McpServer. The SDK generates JSON Schema from the raw
 * shapes, validates input, and validates `structuredContent` against outputSchema
 * before the response leaves the server. Strict unknown-key REJECTION on input is
 * enforced by withGuards (§3, T05) starting M1.
 */
export function register<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  server: McpServer,
  tool: ToolDef<I, O>,
): void {
  server.registerTool(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      outputSchema: tool.outputSchema,
    },
    // Same deferred-conditional-type gap as GuardedToolCallback above, one level up:
    // `registerTool`'s `cb` parameter is `ToolCallback<InputArgs>`, which TS cannot
    // structurally verify against our concretely-shaped GuardedToolCallback<I> while
    // `I` is still a naked (unresolved) generic parameter of `register` itself —
    // `ToolCallback<I>` stays a deferred conditional type that tsc will not expand
    // and compare structurally against a named type in this context. `as unknown as
    // ToolCallback<I>` is a deliberate, honest bridge across that gap: it is NOT a
    // proof of equivalence tsc could have made itself — a single-step `as
    // ToolCallback<I>` is rejected with TS2352 ("neither type sufficiently
    // overlaps"), so it must go through `unknown`. This is intentionally the one
    // place in the file
    // where tsc is trusted rather than convinced; every one of the 12 tools is wired
    // through this exact call, so if `withGuards`'s return shape ever breaks in a
    // way that matters, it must be caught by the adversarial/integration tests
    // driving a real MCP client (CLAUDE.md §8), not by this assertion.
    withGuards(tool) as unknown as ToolCallback<I>,
  );
}
