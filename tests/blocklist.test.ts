import { describe, expect, it, afterEach } from "vitest";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FileBlocklist, MemoryBlocklist } from "../src/blocklist.js";

describe("MemoryBlocklist", () => {
  it("adds, bumps, removes", () => {
    const b = new MemoryBlocklist();
    expect(b.has("x")).toBe(false);
    b.add({ identity: "x", reason: "injected", tags: ["prompt-injection"] });
    expect(b.has("x")).toBe(true);
    const e = b.bump("x");
    expect(e?.hits).toBeGreaterThanOrEqual(2);
    expect(b.remove("x")).toBe(true);
    expect(b.has("x")).toBe(false);
  });

  it("merges tags on re-add", () => {
    const b = new MemoryBlocklist();
    b.add({ identity: "x", reason: "r", tags: ["a"] });
    b.add({ identity: "x", reason: "r", tags: ["b"] });
    expect(b.get("x")?.tags.sort()).toEqual(["a", "b"]);
  });
});

describe("FileBlocklist", () => {
  const dir = mkdtempSync(join(tmpdir(), "aegis-bl-"));
  const path = join(dir, "bl.json");
  afterEach(() => { try { rmSync(path); } catch {} });

  it("persists across instances", () => {
    const a = new FileBlocklist(path);
    a.add({ identity: "x", reason: "persist", tags: ["t1"] });
    expect(existsSync(path)).toBe(true);

    const b = new FileBlocklist(path);
    expect(b.has("x")).toBe(true);
    expect(b.get("x")?.tags).toContain("t1");
  });
});
