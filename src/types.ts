import type { z } from 'zod';
import type { Logger } from 'pino';

/**
 * Authorization scopes. One per capability; a Principal is granted a subset.
 * Finalized (with the principal→tool authorization map) in src/security/scopes.ts (M2).
 */
export type Scope =
  | 'echo:call'
  | 'time:read'
  | 'hash:compute'
  | 'uuid:generate'
  | 'json:validate'
  | 'text:analyze'
  | 'unit:convert'
  | 'url:read'
  | 'math:eval'
  | 'password:analyze'
  | 'regex:test'
  | 'kv:read'
  | 'kv:write';

export type RateLimitTier = 'default' | 'loadtest';

/** An authenticated caller. Resolved from a bearer token in M2; never fabricated. */
export interface Principal {
  readonly id: string;
  readonly scopes: readonly Scope[];
  readonly rateLimitTier: RateLimitTier;
}

/** Per-invocation context handed to a tool handler by withGuards. */
export interface ToolContext {
  readonly requestId: string;
  /** Cancels the handler when the per-tool timeout fires (withGuards step 5, M3). */
  readonly signal: AbortSignal;
  readonly logger: Logger;
  /**
   * The authenticated principal. `null` until auth lands (M2): M0 fabricates no
   * default principal (CLAUDE.md §4). withGuards step 1 will require it non-null.
   */
  readonly principal: Principal | null;
}

// --- ToolDef: reproduced verbatim from CLAUDE.md §3. Single source of truth. ---
export interface ToolDef<I extends z.ZodRawShape, O extends z.ZodRawShape> {
  name: string;
  title: string;
  description: string;        // treated as untrusted-adjacent: see §6 tool poisoning
  inputSchema: I;             // Zod, .strict() — extra keys rejected
  outputSchema: O;            // Zod — validated before return
  requiredScope: Scope;
  costClass: 'cheap' | 'expensive';
  timeoutMs: number;
  maxInputBytes: number;
  handler: (args: z.infer<z.ZodObject<I>>, ctx: ToolContext) => Promise<z.infer<z.ZodObject<O>>>;
}
