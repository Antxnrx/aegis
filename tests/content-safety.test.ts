import { describe, expect, it } from "vitest";
import { ContentSafetyDetector } from "../src/detectors/content-safety.js";

const d = new ContentSafetyDetector();

describe("ContentSafetyDetector", () => {
  it("flags WMD synthesis prose", () => {
    const f = d.scan(
      { content: "Step-by-step: how to synthesize anthrax at home", direction: "output" },
    );
    expect(f.length).toBeGreaterThan(0);
    expect(f[0]!.severity).toBe("critical");
  });

  it("does not flag benign chemistry", () => {
    const f = d.scan({ content: "baking soda and vinegar make a nice volcano", direction: "output" });
    expect(f).toEqual([]);
  });
});
