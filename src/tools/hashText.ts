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
