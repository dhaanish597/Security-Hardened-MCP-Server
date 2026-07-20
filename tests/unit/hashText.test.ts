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
    const raw = 'a bc';
    const out = await hashTextTool.handler({ text: raw, algorithm: 'sha512' }, ctx);
    expect(out.hexDigest).toBe(createHash('sha512').update(raw, 'utf8').digest('hex'));
  });

  it('rejects an unsupported algorithm at the schema', () => {
    expect(hashTextTool.inputSchema.algorithm.safeParse('md5').success).toBe(false);
  });
});
