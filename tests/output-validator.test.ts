import { describe, expect, it } from "vitest";
import { extractJson, validate, type Schema } from "../src/output-validator.js";

describe("validate", () => {
  it("validates a simple object", () => {
    const schema: Schema = {
      type: "object",
      required: ["name", "age"],
      properties: {
        name: { type: "string", minLength: 1 },
        age: { type: "number", min: 0 },
      },
    };
    expect(validate({ name: "ada", age: 32 }, schema).valid).toBe(true);
    expect(validate({ name: "", age: -1 }, schema).valid).toBe(false);
  });

  it("flags additional properties when disallowed", () => {
    const schema: Schema = {
      type: "object",
      properties: { a: { type: "number" } },
      additionalProperties: false,
    };
    expect(validate({ a: 1 }, schema).valid).toBe(true);
    const bad = validate({ a: 1, b: 2 }, schema);
    expect(bad.valid).toBe(false);
    expect(bad.errors.some(e => e.path === "b")).toBe(true);
  });

  it("validates arrays and enums", () => {
    const schema: Schema = {
      type: "array",
      items: { type: "string", enum: ["red", "green", "blue"] },
      minItems: 1,
      maxItems: 3,
    };
    expect(validate(["red", "blue"], schema).valid).toBe(true);
    expect(validate(["red", "purple"], schema).valid).toBe(false);
    expect(validate([], schema).valid).toBe(false);
  });

  it("accepts string patterns and rejects mismatches", () => {
    const schema: Schema = { type: "string", pattern: "^[0-9]+$" };
    expect(validate("12345", schema).valid).toBe(true);
    expect(validate("12a45", schema).valid).toBe(false);
  });
});

describe("extractJson", () => {
  it("extracts from fenced ```json blocks", () => {
    const raw = "Here is the JSON:\n```json\n{\"a\": 1}\n```\n";
    expect(extractJson(raw)).toEqual({ a: 1 });
  });

  it("extracts from unfenced inline JSON", () => {
    expect(extractJson("blah blah [1,2,3] tail")).toEqual([1, 2, 3]);
  });

  it("returns undefined on garbage", () => {
    expect(extractJson("no json at all")).toBeUndefined();
  });

  it("handles nested objects", () => {
    expect(extractJson('{"a": {"b": {"c": 3}}}')).toEqual({ a: { b: { c: 3 } } });
  });
});
