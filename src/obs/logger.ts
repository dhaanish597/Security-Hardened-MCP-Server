import pino from 'pino';
import { getContext } from '../security/context.js';

const LOG_LEVEL = process.env.LOG_LEVEL ?? 'info';

/**
 * JSON logger writing to STDERR (fd 2). The stdio MCP transport owns stdout for
 * JSON-RPC framing, so any log on stdout corrupts the protocol stream. stderr is
 * correct for http mode too. `requestId` is injected on every line from the
 * AsyncLocalStorage context (src/security/context.ts).
 */
export const logger = pino(
  {
    level: LOG_LEVEL,
    formatters: {
      level(label: string): { level: string } {
        return { level: label };
      },
    },
    mixin(): Record<string, unknown> {
      const ctx = getContext();
      return ctx === undefined ? {} : { requestId: ctx.requestId };
    },
    // TODO(M2, T12): register src/security/redact.ts as a serializer so token
    // material (Authorization headers, token fingerprints) never reaches logs.
  },
  process.stderr,
);
