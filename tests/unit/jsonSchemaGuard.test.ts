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
