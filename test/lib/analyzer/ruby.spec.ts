import * as fs from "fs";
import * as path from "path";
import { win32 as win32Path } from "path";
import { rubyFilesToScannedProjects } from "../../../lib/analyzer/applications";
import { isInstalledGemLockfile } from "../../../lib/analyzer/applications/ruby";
import { getRubyAppFileContentAction } from "../../../lib/inputs/ruby/static";

const fixturesPath = path.join(__dirname, "../../fixtures/ruby");

function loadFixture(filename: string): string {
  return fs.readFileSync(path.join(fixturesPath, filename), "utf-8");
}

describe("ruby Gemfile.lock analyzer", () => {
  describe("basic Gemfile.lock parsing", () => {
    it("should look up lockfile contents via POSIX archive path keys", async () => {
      // Host win32 path.join rebuilds "/app/Gemfile.lock" as "\\app\\Gemfile.lock"
      // and misses the map — keep the original key instead of rebuilding.
      const content = loadFixture("simple.Gemfile.lock");
      const archiveKey = "/app/Gemfile.lock";
      const filePathToContent = { [archiveKey]: content };
      expect(filePathToContent[win32Path.join("/app", "Gemfile.lock")]).toBe(
        undefined,
      );

      const results = await rubyFilesToScannedProjects(filePathToContent);
      expect(results).toHaveLength(1);
      expect(results[0].identity.targetFile).toBe(archiveKey);
      expect(filePathToContent[results[0].identity.targetFile!]).toBe(content);
    });

    it("should look up lockfile contents via Windows-style archive path keys", async () => {
      // On Windows hosts, layer extraction stores keys with backslashes.
      const content = loadFixture("simple.Gemfile.lock");
      const archiveKey = "\\app\\Gemfile.lock";
      const filePathToContent = {
        [archiveKey]: content,
        "\\app\\Gemfile": "source 'https://rubygems.org'\ngem 'rack-test'\n",
      };

      const results = await rubyFilesToScannedProjects(filePathToContent);
      expect(results).toHaveLength(1);
      expect(results[0].identity.targetFile).toBe(archiveKey);
      expect(filePathToContent[results[0].identity.targetFile!]).toBe(content);

      const testedFilesFact = results[0].facts.find(
        (f) => f.type === "testedFiles",
      );
      expect(testedFilesFact!.data).toEqual(["Gemfile", "Gemfile.lock"]);
    });

    it("should parse a valid Gemfile.lock and produce a rubygems scan result", async () => {
      const content = loadFixture("simple.Gemfile.lock");
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile.lock": content,
      });

      expect(results).toHaveLength(1);
      expect(results[0].identity.type).toBe("rubygems");
      expect(results[0].identity.targetFile).toBe("/app/Gemfile.lock");

      const depGraphFact = results[0].facts.find((f) => f.type === "depGraph");
      expect(depGraphFact).toBeDefined();
      expect(depGraphFact!.data.pkgManager.name).toBe("rubygems");

      const pkgs = depGraphFact!.data.getPkgs();
      expect(
        pkgs.find((p) => p.name === "rack" && p.version === "1.6.4"),
      ).toBeDefined();
      expect(
        pkgs.find((p) => p.name === "rack-test" && p.version === "0.6.3"),
      ).toBeDefined();
    });

    it("should include testedFiles with Gemfile.lock and optional Gemfile", async () => {
      const content = loadFixture("simple.Gemfile.lock");
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile": "source 'https://rubygems.org'\ngem 'rack-test'\n",
        "/app/Gemfile.lock": content,
      });

      const testedFilesFact = results[0].facts.find(
        (f) => f.type === "testedFiles",
      );
      expect(testedFilesFact).toBeDefined();
      expect(testedFilesFact!.data).toEqual(["Gemfile", "Gemfile.lock"]);
    });

    it("should work with Gemfile.lock alone (Gemfile optional)", async () => {
      const content = loadFixture("simple.Gemfile.lock");
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile.lock": content,
      });

      expect(results).toHaveLength(1);
      const testedFilesFact = results[0].facts.find(
        (f) => f.type === "testedFiles",
      );
      expect(testedFilesFact!.data).toEqual(["Gemfile.lock"]);
    });
  });

  describe("malformed lockfiles", () => {
    it("should skip a malformed Gemfile.lock and still succeed", async () => {
      const warnSpy = jest.spyOn(console, "warn");
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile.lock": "this is not a valid lockfile",
        "/other/Gemfile.lock": loadFixture("simple.Gemfile.lock"),
      });

      expect(results).toHaveLength(1);
      expect(results[0].identity.targetFile).toBe("/other/Gemfile.lock");
      // @snyk/gemfile would console.warn; keep that off the user's terminal.
      expect(warnSpy).not.toHaveBeenCalled();
      warnSpy.mockRestore();
    });
  });

  describe("cyclic lockfiles", () => {
    it("should skip a cyclic Gemfile.lock and still report other lockfiles", async () => {
      const cyclic = [
        "GEM",
        "  remote: https://rubygems.org/",
        "  specs:",
        "    a (1.0.0)",
        "      b",
        "    b (1.0.0)",
        "      a",
        "",
        "PLATFORMS",
        "  ruby",
        "",
        "DEPENDENCIES",
        "  a",
        "",
      ].join("\n");
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile.lock": cyclic,
        "/other/Gemfile.lock": loadFixture("simple.Gemfile.lock"),
      });

      expect(results).toHaveLength(1);
      expect(results[0].identity.targetFile).toBe("/other/Gemfile.lock");
    });
  });

  describe("multiple lockfiles", () => {
    it("should produce two results for Gemfile.lock files in different directories", async () => {
      const content = loadFixture("simple.Gemfile.lock");
      const results = await rubyFilesToScannedProjects({
        "/app/one/Gemfile.lock": content,
        "/app/two/Gemfile.lock": content,
      });

      expect(results).toHaveLength(2);
      const targets = results.map((r) => r.identity.targetFile).sort();
      expect(targets).toEqual([
        "/app/one/Gemfile.lock",
        "/app/two/Gemfile.lock",
      ]);
    });
  });

  describe("deleted / missing lockfiles", () => {
    it("should not report a Gemfile.lock that is absent after whiteout merge", async () => {
      // Extractor drops whited-out paths before the analyzer runs; an absent
      // lockfile must not produce a result.
      const results = await rubyFilesToScannedProjects({
        "/app/Gemfile": "source 'https://rubygems.org'\n",
      });
      expect(results).toHaveLength(0);
    });

    it("should match Gemfile.lock whiteout paths for extraction", () => {
      expect(
        getRubyAppFileContentAction.filePathMatches!("/app/.wh.Gemfile.lock"),
      ).toBe(true);
      expect(
        getRubyAppFileContentAction.filePathMatches!("/app/.wh.Gemfile"),
      ).toBe(true);
      expect(
        getRubyAppFileContentAction.filePathMatches!("/app/Gemfile.lock"),
      ).toBe(true);
      expect(
        getRubyAppFileContentAction.filePathMatches!("/app/other.txt"),
      ).toBe(false);
    });
  });

  describe("installed gem lockfiles", () => {
    const skippedLockfiles = [
      "/usr/local/lib/ruby/gems/3.3.0/gems/rbs-3.4.0/Gemfile.lock",
      "/usr/local/lib/ruby/gems/3.3.0/gems/typeprof-0.21.9/Gemfile.lock",
      "/usr/local/bundle/gems/rack-test-0.6.3/Gemfile.lock",
      "/usr/local/bundle/bundler/gems/rails-abcdef1234567890abcdef12/Gemfile.lock",
      "/usr/local/bundle/bundler/gems/rails-0123456789abcdef01234567/Gemfile.lock",
      // Bundler isolated layout (vendor/bundle, --path, --deployment)
      "/app/vendor/bundle/ruby/3.3.0/gems/rack-test-0.6.3/Gemfile.lock",
      "/usr/local/bundle/ruby/3.3.0/gems/rbs-3.4.0/Gemfile.lock",
      // Fixtures nested inside an installed gem (bundler-audit ships these)
      "/usr/local/bundle/gems/bundler-audit-0.9.2/spec/bundle/unpatched_gems/Gemfile.lock",
      "/usr/local/lib/ruby/gems/3.3.0/gems/bundler-audit-0.9.2/spec/bundle/secure/Gemfile.lock",
      // Distro and version-manager gem homes
      "/var/lib/gems/3.0.0/gems/webpacker-5.4.4/Gemfile.lock",
      "/usr/share/gems/gems/rack-2.2.3/Gemfile.lock",
      "/usr/local/rvm/gems/ruby-3.2.0/gems/webpacker-5.4.4/Gemfile.lock",
      "/opt/jruby/lib/ruby/gems/shared/gems/rack-2.2.3/Gemfile.lock",
      // vendor/cache unpacked gems and git checkouts
      "/app/vendor/cache/rails-abc1234def56/Gemfile.lock",
      "/app/vendor/cache/webpacker-5.4.4/Gemfile.lock",
    ];

    const reportedLockfiles = [
      "/app/Gemfile.lock",
      "/usr/local/bundle/Gemfile.lock",
      "/srv/gems/myapp-2/Gemfile.lock",
      "/srv/ruby/myapp/Gemfile.lock",
      // bundler/gems needs a <name>-<sha> checkout dir to be skipped
      "/app/bundler/gems/admin/Gemfile.lock",
      "/app/vendor/cache/Gemfile.lock",
      "/srv/gems/myapp-2/spec/Gemfile.lock",
    ];

    it("should skip gem-home, Bundler isolated, bundle/gems, and bundler/gems lockfiles", () => {
      for (const lockPath of skippedLockfiles) {
        expect(isInstalledGemLockfile(lockPath)).toBe(true);
      }
    });

    it("should not skip application lockfiles outside install layouts", () => {
      for (const lockPath of reportedLockfiles) {
        expect(isInstalledGemLockfile(lockPath)).toBe(false);
      }
    });

    it("should skip install-layout lockfiles and still report app lockfiles", async () => {
      const content = loadFixture("simple.Gemfile.lock");
      const filePathToContent: { [path: string]: string } = {};
      for (const lockPath of [...skippedLockfiles, ...reportedLockfiles]) {
        filePathToContent[lockPath] = content;
      }

      const results = await rubyFilesToScannedProjects(filePathToContent);
      const targets = results.map((r) => r.identity.targetFile).sort();
      expect(targets).toEqual([...reportedLockfiles].sort());
    });

    it("should apply the install-layout skip to Windows-style path keys", () => {
      expect(
        isInstalledGemLockfile(
          "\\usr\\local\\lib\\ruby\\gems\\3.3.0\\gems\\rbs-3.4.0\\Gemfile.lock",
        ),
      ).toBe(true);
      expect(
        isInstalledGemLockfile(
          "\\app\\vendor\\bundle\\ruby\\3.3.0\\gems\\rack-test-0.6.3\\Gemfile.lock",
        ),
      ).toBe(true);
      expect(isInstalledGemLockfile("\\app\\Gemfile.lock")).toBe(false);
      expect(isInstalledGemLockfile("\\srv\\ruby\\myapp\\Gemfile.lock")).toBe(
        false,
      );
    });
  });
});
