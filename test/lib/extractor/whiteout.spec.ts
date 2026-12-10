import {
  layersWithLatestFileModifications,
  symlinksWithLatestModifications,
} from "../../../lib/extractor";
import { isWhitedOutFile, whiteoutTarget } from "../../../lib/extractor/layer";

// Layers are ordered newest first, as produced by the archive extractors.
describe("whiteout handling", () => {
  describe("isWhitedOutFile", () => {
    it("matches whiteout entries by file name prefix", () => {
      expect(isWhitedOutFile("/app/.wh.Gemfile.lock")).toBe(true);
      expect(isWhitedOutFile("/app/.wh..wh..opq")).toBe(true);
    });

    it("does not match paths that merely contain 'wh'", () => {
      expect(isWhitedOutFile("/srv/whatsapp/Gemfile.lock")).toBe(false);
      expect(isWhitedOutFile("/a/b.whx/file")).toBe(false);
    });
  });

  describe("Windows-style keys", () => {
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

  describe("layersWithLatestFileModifications", () => {
    it("keeps files whose path contains 'wh'", () => {
      const result = layersWithLatestFileModifications([
        { "/srv/whatsapp/Gemfile.lock": { a: "x" } },
      ]);
      expect(Object.keys(result)).toEqual(["/srv/whatsapp/Gemfile.lock"]);
    });

    it("removes a plain whiteout target from lower layers only", () => {
      const result = layersWithLatestFileModifications([
        { "/app/.wh.old.txt": {} },
        { "/app/old.txt": { a: "x" }, "/app/keep.txt": { a: "y" } },
      ]);
      expect(Object.keys(result)).toEqual(["/app/keep.txt"]);
    });

    it("removes nested paths under a whited-out directory", () => {
      const result = layersWithLatestFileModifications([
        { "/a/.wh.b": {} },
        { "/a/b/c/file": { a: "x" }, "/a/other": { a: "y" } },
      ]);
      expect(Object.keys(result)).toEqual(["/a/other"]);
    });

    it("honours opaque whiteouts for files in lower layers", () => {
      const result = layersWithLatestFileModifications([
        { "/data/.wh..wh..opq": {} },
        { "/data/old/file": { a: "x" }, "/data/top": { a: "y" } },
        { "/elsewhere": { a: "z" } },
      ]);
      expect(Object.keys(result)).toEqual(["/elsewhere"]);
    });

    it("keeps files re-added in the same layer as an opaque whiteout", () => {
      const result = layersWithLatestFileModifications([
        {
          "/data/new.txt": { a: "new" },
          "/data/.wh..wh..opq": {},
          "/data/later.txt": { a: "later" },
        },
        { "/data/old.txt": { a: "old" } },
      ]);
      expect(Object.keys(result).sort()).toEqual([
        "/data/later.txt",
        "/data/new.txt",
      ]);
    });

    it("keeps files re-added in a higher layer after a lower opaque whiteout", () => {
      const result = layersWithLatestFileModifications([
        { "/data/readded.txt": { a: "new" } },
        { "/data/.wh..wh..opq": {} },
        { "/data/readded.txt": { a: "old" }, "/data/gone.txt": { a: "x" } },
      ]);
      expect(result).toEqual({ "/data/readded.txt": { a: "new" } });
    });
  });

  describe("symlinksWithLatestModifications", () => {
    it("drops lower-layer symlinks under an opaque directory", () => {
      const result = symlinksWithLatestModifications(
        [{}, { "/data/link": "target", "/other": "t" }],
        [{ "/data/.wh..wh..opq": {} }, {}],
      );
      expect(result).toEqual({ "/other": "t" });
    });
  });
});
