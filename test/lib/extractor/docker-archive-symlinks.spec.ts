import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { extractImageContent } from "../../../lib/extractor";
import { ImageType } from "../../../lib/types";
import { createTestDockerArchive as buildArchive } from "./docker-archive-builder";
import type { LayerEntry } from "./docker-archive-builder";

function createTestDockerArchive(layers: LayerEntry[][]): Promise<string> {
  return buildArchive(tempDir, layers);
}

let tempDir: string;

describe("docker-archive symlink extraction across layers", () => {
  beforeAll(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "docker-archive-test-"));
  });

  afterAll(() => {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("uses the upper layer's symlink when it replaces a base-layer symlink", async () => {
    const archivePath = await createTestDockerArchive([
      // base layer
      [{ name: "bin", type: "symlink", linkname: "usr/old-bin" }],
      // upper layer
      [{ name: "bin", type: "symlink", linkname: "usr/new-bin" }],
    ]);

    const result = await extractImageContent(
      ImageType.DockerArchive,
      archivePath,
      [],
      {},
    );

    expect(result.symlinks).toEqual({ "/bin": "/usr/new-bin" });
  });

  it("drops a base-layer symlink deleted by an upper-layer whiteout", async () => {
    const archivePath = await createTestDockerArchive([
      // base layer
      [
        { name: "bin", type: "symlink", linkname: "usr/bin" },
        { name: "lib", type: "symlink", linkname: "usr/lib" },
      ],
      // upper layer deletes /bin
      [{ name: ".wh.bin", type: "file" }],
    ]);

    const result = await extractImageContent(
      ImageType.DockerArchive,
      archivePath,
      [],
      {},
    );

    expect(result.symlinks).toEqual({ "/lib": "/usr/lib" });
  });

  it("keeps a base-layer symlink untouched by upper layers", async () => {
    const archivePath = await createTestDockerArchive([
      // base layer
      [{ name: "lib", type: "symlink", linkname: "usr/lib" }],
      // upper layer adds an unrelated file
      [{ name: "etc/hostname", type: "file", content: "myhost\n" }],
    ]);

    const result = await extractImageContent(
      ImageType.DockerArchive,
      archivePath,
      [],
      {},
    );

    expect(result.symlinks).toEqual({ "/lib": "/usr/lib" });
  });
});
