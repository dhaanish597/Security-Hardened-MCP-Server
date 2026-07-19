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
