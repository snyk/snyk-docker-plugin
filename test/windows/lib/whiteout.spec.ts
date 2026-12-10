import { layersWithLatestFileModifications } from "../../../lib/extractor";
import { isWhitedOutFile, whiteoutTarget } from "../../../lib/extractor/layer";

describe("whiteout handling with Windows-style keys", () => {
  it("recognises plain and opaque whiteouts", () => {
    expect(isWhitedOutFile("\\app\\.wh.old.txt")).toBe(true);
    expect(isWhitedOutFile("\\app\\.wh..wh..opq")).toBe(true);
    expect(isWhitedOutFile("\\srv\\whatsapp\\Gemfile.lock")).toBe(false);
  });

  it("computes the hidden path with backslashes", () => {
    expect(whiteoutTarget("\\app\\.wh.old.txt")).toBe("\\app\\old.txt");
    expect(whiteoutTarget("\\app\\data\\.wh..wh..opq")).toBe("\\app\\data");
    expect(whiteoutTarget("\\.wh.top")).toBe("\\top");
  });

  it("hides lower-layer files below a plain and an opaque whiteout", () => {
    const result = layersWithLatestFileModifications([
      {
        "\\a\\.wh.b": {},
        "\\data\\.wh..wh..opq": {},
        "\\data\\new.txt": { a: "new" },
      },
      {
        "\\a\\b\\file": { a: "x" },
        "\\a\\keep": { a: "y" },
        "\\data\\old.txt": { a: "z" },
      },
    ]);
    expect(Object.keys(result).sort()).toEqual([
      "\\a\\keep",
      "\\data\\new.txt",
    ]);
  });
});
