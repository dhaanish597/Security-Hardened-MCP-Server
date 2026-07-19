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
