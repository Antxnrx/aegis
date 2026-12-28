/**
 * Output-shape validator. The LLM output you get is attacker-controlled
 * content: validate it before trusting it. Supports regex contract and
 * a tiny declarative schema (JSON-schema-style but intentionally small).
 */

export type Schema =
  | { type: "string"; minLength?: number; maxLength?: number; pattern?: string; enum?: readonly string[] }
  | { type: "number"; min?: number; max?: number }
  | { type: "boolean" }
  | { type: "null" }
  | { type: "array"; items: Schema; minItems?: number; maxItems?: number }
  | { type: "object"; properties: Record<string, Schema>; required?: readonly string[]; additionalProperties?: boolean }
  | { type: "any" };

export interface ValidationError {
  path: string;
  message: string;
}

export interface ValidationResult {
  valid: boolean;
  errors: ValidationError[];
  value?: unknown;
}

export function validate(value: unknown, schema: Schema, path = ""): ValidationResult {
  const errors: ValidationError[] = [];
  walk(value, schema, path, errors);
  return { valid: errors.length === 0, errors, value };
}

function walk(value: unknown, schema: Schema, path: string, errors: ValidationError[]): void {
  switch (schema.type) {
    case "any":
      return;
    case "null":
      if (value !== null) errors.push({ path, message: "expected null" });
      return;
    case "boolean":
      if (typeof value !== "boolean") errors.push({ path, message: "expected boolean" });
      return;
    case "number":
      if (typeof value !== "number" || !Number.isFinite(value)) {
        errors.push({ path, message: "expected number" });
        return;
      }
      if (schema.min !== undefined && value < schema.min) errors.push({ path, message: `must be >= ${schema.min}` });
      if (schema.max !== undefined && value > schema.max) errors.push({ path, message: `must be <= ${schema.max}` });
      return;
    case "string":
      if (typeof value !== "string") {
        errors.push({ path, message: "expected string" });
        return;
      }
      if (schema.minLength !== undefined && value.length < schema.minLength) {
        errors.push({ path, message: `shorter than minLength ${schema.minLength}` });
      }
      if (schema.maxLength !== undefined && value.length > schema.maxLength) {
        errors.push({ path, message: `longer than maxLength ${schema.maxLength}` });
      }
      if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
        errors.push({ path, message: `does not match pattern /${schema.pattern}/` });
      }
      if (schema.enum && !schema.enum.includes(value)) {
        errors.push({ path, message: `not in enum ${JSON.stringify(schema.enum)}` });
      }
      return;
    case "array": {
      if (!Array.isArray(value)) {
        errors.push({ path, message: "expected array" });
        return;
      }
      if (schema.minItems !== undefined && value.length < schema.minItems) errors.push({ path, message: `fewer than minItems ${schema.minItems}` });
      if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push({ path, message: `more than maxItems ${schema.maxItems}` });
      value.forEach((v, i) => walk(v, schema.items, `${path}[${i}]`, errors));
      return;
    }
    case "object": {
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        errors.push({ path, message: "expected object" });
        return;
      }
      const obj = value as Record<string, unknown>;
      for (const req of schema.required ?? []) {
        if (!(req in obj)) errors.push({ path: joinPath(path, req), message: "required property missing" });
      }
      for (const [k, v] of Object.entries(obj)) {
        const sub = schema.properties[k];
        if (sub) walk(v, sub, joinPath(path, k), errors);
        else if (schema.additionalProperties === false) {
          errors.push({ path: joinPath(path, k), message: "additional property not allowed" });
        }
      }
      return;
    }
  }
}

function joinPath(parent: string, key: string): string {
  if (!parent) return key;
  return parent + "." + key;
}

/** Try to extract a JSON object or array from arbitrary LLM output. */
export function extractJson(raw: string): unknown | undefined {
  // Fenced code blocks first.
  const fenced = raw.match(/```(?:json)?\n?([\s\S]*?)```/);
  if (fenced) {
    try { return JSON.parse(fenced[1]!.trim()); } catch { /* fall through */ }
  }
  // First full {...} or [...] in the string.
  const start = Math.min(
    ...["{", "["].map(ch => {
      const i = raw.indexOf(ch);
      return i < 0 ? Infinity : i;
    }),
  );
  if (!Number.isFinite(start)) return undefined;
  const endChar = raw[start] === "{" ? "}" : "]";
  let depth = 0;
  for (let i = start; i < raw.length; i++) {
    const c = raw[i];
    if (c === raw[start]) depth++;
    else if (c === endChar) {
      depth--;
      if (depth === 0) {
        try { return JSON.parse(raw.slice(start, i + 1)); } catch { return undefined; }
      }
    }
  }
  return undefined;
}
