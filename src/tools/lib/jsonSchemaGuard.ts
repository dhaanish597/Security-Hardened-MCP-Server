import { INPUT_TOO_COMPLEX_CODE, ToolError } from './guardHelpers.js';

/** Caps for one user-supplied JSON value walked by the guard. */
export interface ComplexityLimits {
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxBytes: number;
}

// The schema is the primary attack surface; keep its budget tight.
const MAX_SCHEMA_DEPTH = 32;
const MAX_SCHEMA_NODES = 1_000;
const MAX_SCHEMA_BYTES = 32 * 1024;

// The data value can be a bit larger, but is still bounded.
const MAX_DATA_DEPTH = 64;
const MAX_DATA_NODES = 10_000;
const MAX_DATA_BYTES = 256 * 1024;

export const SCHEMA_COMPLEXITY_LIMITS: ComplexityLimits = {
  maxDepth: MAX_SCHEMA_DEPTH, maxNodes: MAX_SCHEMA_NODES, maxBytes: MAX_SCHEMA_BYTES,
};
export const DATA_COMPLEXITY_LIMITS: ComplexityLimits = {
  maxDepth: MAX_DATA_DEPTH, maxNodes: MAX_DATA_NODES, maxBytes: MAX_DATA_BYTES,
};

// Rough per-node byte estimates — bounds memory WITHOUT JSON.stringify, which would itself
// recurse over a hostile-deep structure.
const SCALAR_BYTES = 8;
const KEY_OVERHEAD_BYTES = 4;
const CONTAINER_OVERHEAD_BYTES = 2;

/** Raised when a user-supplied JSON value exceeds a complexity cap (schema-of-death defense). */
export class SchemaComplexityError extends ToolError {
  constructor(message: string) {
    super(INPUT_TOO_COMPLEX_CODE, message);
    this.name = 'SchemaComplexityError';
  }
}

/**
 * Iteratively walks `value` (explicit stack, NEVER native recursion) and throws
 * `SchemaComplexityError` if it exceeds `limits` (nesting depth, node count, or approximate
 * serialized bytes). Safe to call on fully untrusted input — the guard itself cannot be driven
 * to overflow. `label` names the offending input in the client-safe message ("schema"/"data").
 */
export function assertWithinComplexityBudget(
  value: unknown, limits: ComplexityLimits, label: string,
): void {
  let nodeCount = 0;
  let approxBytes = 0;
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 1 }];

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break; // unreachable (length checked); satisfies noUncheckedIndexedAccess
    const { node, depth } = frame;

    if (depth > limits.maxDepth) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum nesting depth.`);
    }
    nodeCount += 1;
    if (nodeCount > limits.maxNodes) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum element count.`);
    }

    if (typeof node === 'string') {
      approxBytes += node.length + KEY_OVERHEAD_BYTES;
    } else if (Array.isArray(node)) {
      approxBytes += CONTAINER_OVERHEAD_BYTES;
      for (const child of node) stack.push({ node: child, depth: depth + 1 });
    } else if (node !== null && typeof node === 'object') {
      approxBytes += CONTAINER_OVERHEAD_BYTES;
      for (const [key, child] of Object.entries(node)) {
        approxBytes += key.length + KEY_OVERHEAD_BYTES;
        stack.push({ node: child, depth: depth + 1 });
      }
    } else {
      approxBytes += SCALAR_BYTES;
    }

    if (approxBytes > limits.maxBytes) {
      throw new SchemaComplexityError(`Input "${label}" exceeds the maximum size.`);
    }
  }
}

export interface JsonValidationResult {
  readonly valid: boolean;
  readonly errors: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const TYPE_CHECKS: Record<string, (v: unknown) => boolean> = {
  string: (v) => typeof v === 'string',
  number: (v) => typeof v === 'number',
  integer: (v) => typeof v === 'number' && Number.isInteger(v),
  boolean: (v) => typeof v === 'boolean',
  object: (v) => isPlainObject(v),
  array: (v) => Array.isArray(v),
  null: (v) => v === null,
};

function matchesType(type: string, value: unknown): boolean {
  const check = TYPE_CHECKS[type];
  return check === undefined ? true : check(value);
}

/**
 * Validates `data` against a documented SUBSET of JSON Schema draft-07: `type`, `enum`,
 * `properties`, `required`, `additionalProperties: false`, `items`, and the
 * `minLength`/`maxLength`/`minimum`/`maximum`/`minItems`/`maxItems` bounds. Unknown keywords are
 * ignored. PRECONDITION: callers MUST first run `assertWithinComplexityBudget` on BOTH arguments;
 * this function recurses, and its depth is only safe because that guard has bounded it.
 */
export function validateJsonAgainstSchema(schema: unknown, data: unknown): JsonValidationResult {
  const errors: string[] = [];
  validateNode(schema, data, '$', errors);
  return { valid: errors.length === 0, errors };
}

function validateNode(schema: unknown, data: unknown, path: string, errors: string[]): void {
  if (!isPlainObject(schema)) return; // non-object schema ⇒ accept anything (subset limitation)

  if (typeof schema.type === 'string' && !matchesType(schema.type, data)) {
    errors.push(`${path}: expected type "${schema.type}"`);
    return; // base type wrong ⇒ deeper checks are meaningless
  }

  if (Array.isArray(schema.enum)) {
    const encoded = JSON.stringify(data);
    if (!schema.enum.some((candidate) => JSON.stringify(candidate) === encoded)) {
      errors.push(`${path}: value is not one of the permitted enum values`);
    }
  }

  if (typeof data === 'string') {
    if (typeof schema.minLength === 'number' && data.length < schema.minLength) {
      errors.push(`${path}: string shorter than minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === 'number' && data.length > schema.maxLength) {
      errors.push(`${path}: string longer than maxLength ${schema.maxLength}`);
    }
  }

  if (typeof data === 'number') {
    if (typeof schema.minimum === 'number' && data < schema.minimum) {
      errors.push(`${path}: number below minimum ${schema.minimum}`);
    }
    if (typeof schema.maximum === 'number' && data > schema.maximum) {
      errors.push(`${path}: number above maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(data)) {
    if (typeof schema.minItems === 'number' && data.length < schema.minItems) {
      errors.push(`${path}: fewer than minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === 'number' && data.length > schema.maxItems) {
      errors.push(`${path}: more than maxItems ${schema.maxItems}`);
    }
    if (schema.items !== undefined) {
      data.forEach((item, index) => validateNode(schema.items, item, `${path}[${index}]`, errors));
    }
  }

  if (isPlainObject(data)) {
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (typeof key === 'string' && !(key in data)) {
          errors.push(`${path}.${key}: required property is missing`);
        }
      }
    }
    if (isPlainObject(schema.properties)) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (key in data) validateNode(propSchema, data[key], `${path}.${key}`, errors);
      }
      if (schema.additionalProperties === false) {
        const allowed = new Set(Object.keys(schema.properties));
        for (const key of Object.keys(data)) {
          if (!allowed.has(key)) errors.push(`${path}.${key}: additional property not permitted`);
        }
      }
    }
  }
}
