import { AsyncLocalStorage } from 'node:async_hooks';
import type { Principal } from '../types.js';

export interface RequestContext {
  readonly requestId: string;
  readonly principal: Principal | null;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Runs `fn` with `ctx` bound to the async-local store for its entire async subtree. */
export function runWithContext<T>(ctx: RequestContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function getContext(): RequestContext | undefined {
  return storage.getStore();
}

/**
 * Returns the authenticated principal or throws. Used by withGuards step 1 (M2+).
 * CLAUDE.md §3/§4: an absent principal must throw — never default, never best-effort.
 */
export function requirePrincipal(): Principal {
  const ctx = storage.getStore();
  if (ctx === undefined || ctx.principal === null) {
    // TODO(M2): map to a structured 401/AuthError instead of a bare Error.
    throw new Error('no authenticated principal in request context');
  }
  return ctx.principal;
}
