import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { extractImageContent } from "../../../lib/extractor";
import { ExtractAction } from "../../../lib/extractor/types";
import { getNodeAppFileContentAction } from "../../../lib/inputs/node/static";
import { streamToString } from "../../../lib/stream-utils";
import { ImageType } from "../../../lib/types";
import { createTestDockerArchive } from "./docker-archive-builder";
import type { LayerEntry } from "./docker-archive-builder";

// Captures every regular file, so the assertions see exactly what survives
// the layer merge rather than what one ecosystem's matcher happens to pick.
const allFilesAction: ExtractAction = {
  actionName: "all-files",
  filePathMatches: () => true,
  callback: streamToString,
};

let tempDir: string;

async function extractFiles(
  layers: LayerEntry[][],
  actions: ExtractAction[] = [allFilesAction],
): Promise<string[]> {
  const archivePath = await createTestDockerArchive(tempDir, layers);
  const result = await extractImageContent(
    ImageType.DockerArchive,
    archivePath,
    actions,
    {},
  );
  return Object.keys(result.extractedLayers).sort();
}

describe("docker-archive whiteout handling across layers", () => {
  beforeAll(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "docker-whiteout-test-"));
  });

  afterAll(() => {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("keeps files whose path contains 'wh' next to other characters", async () => {
    const files = await extractFiles([
      [
        { name: "srv/whatsapp/Gemfile.lock", content: "GEM\n" },
        { name: "opt/dwh-service/package.json", content: "{}" },
        { name: "home/whoami/requirements.txt", content: "flask\n" },
        { name: "app/b.wh.c", content: "x" },
      ],
    ]);

    expect(files).toEqual([
      path.join(path.sep, "app/b.wh.c"),
      path.join(path.sep, "home/whoami/requirements.txt"),
      path.join(path.sep, "opt/dwh-service/package.json"),
      path.join(path.sep, "srv/whatsapp/Gemfile.lock"),
    ]);
  });

  it("keeps an ecosystem manifest under a 'wh' directory for its matcher", async () => {
    const files = await extractFiles(
      [[{ name: "opt/dwh-service/package.json", content: "{}" }]],
      [getNodeAppFileContentAction],
    );

    expect(files).toEqual([
      path.join(path.sep, "opt/dwh-service/package.json"),
    ]);
  });

  it("still deletes a lower-layer file hidden by a regular whiteout", async () => {
    const files = await extractFiles([
      [
        { name: "app/package.json", content: "{}" },
        { name: "app/yarn.lock", content: "" },
      ],
      [{ name: "app/.wh.yarn.lock" }],
    ]);

    expect(files).toEqual([path.join(path.sep, "app/package.json")]);
  });

  it("hides lower-layer files under an opaque directory but keeps same-layer files and siblings", async () => {
    const files = await extractFiles([
      // base layer
      [
        { name: "app/package-lock.json", content: "{}" },
        { name: "app/nested/old.txt", content: "old" },
        { name: "app-sibling/keep.txt", content: "keep" },
        { name: "other/keep.txt", content: "keep" },
      ],
      // upper layer replaces /app wholesale
      [
        { name: "app/.wh..wh..opq" },
        { name: "app/package.json", content: "{}" },
      ],
    ]);

    expect(files).toEqual([
      path.join(path.sep, "app-sibling/keep.txt"),
      path.join(path.sep, "app/package.json"),
      path.join(path.sep, "other/keep.txt"),
    ]);
  });

  it("lets a layer above an opaque whiteout add files back to that directory", async () => {
    const files = await extractFiles([
      [{ name: "app/a.txt", content: "a" }],
      [{ name: "app/.wh..wh..opq" }, { name: "app/b.txt", content: "b" }],
      [{ name: "app/c.txt", content: "c" }],
    ]);

    expect(files).toEqual([
      path.join(path.sep, "app/b.txt"),
      path.join(path.sep, "app/c.txt"),
    ]);
  });

  it("never reports whiteout markers as files", async () => {
    const files = await extractFiles([
      [{ name: "app/a.txt", content: "a" }],
      [{ name: "app/.wh..wh..opq" }, { name: "app/.wh.a.txt" }],
    ]);

    expect(files).toEqual([]);
  });
});
