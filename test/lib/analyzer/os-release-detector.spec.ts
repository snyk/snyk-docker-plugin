import * as fs from "fs";
import * as path from "path";
import { ExtractedLayers } from "../../../lib/extractor/types";

import { detect } from "../../../lib/analyzer/os-release/static";

const getOsFixtureFiles = async (
  dir,
  extractAction,
): Promise<ExtractedLayers> => {
  const root = path.join(__dirname, "../../fixtures/os", dir, "fs");
  const fac: ExtractedLayers = {};

  async function* getFiles(dir) {
    const entries = await fs.promises.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const res = path.resolve(dir, entry.name);
      if (entry.isDirectory()) {
        yield* getFiles(res);
      } else {
        yield res;
      }
    }
  }

  if (fs.existsSync(root)) {
    for await (const f of getFiles(root)) {
      fac[f.substring(root.length)] = {
        [extractAction]: fs.readFileSync(f).toString("utf8"),
      };
    }
  }

  return fac;
};

describe("os release parsing", () => {
  it("should parse os release files correctly", async () => {
    const examples = {
      "alpine:2.6": {
        dir: "alpine_2_6_6",
        extractActon: "alpine-release",
        expected: { name: "alpine", version: "2.6.6", prettyName: "" },
      },
      "alpine:3.7": {
        dir: "alpine_3_7_0",
        extractActon: "os-release",
        expected: {
          name: "alpine",
          version: "3.7.0",
          prettyName: "Alpine Linux v3.7",
        },
      },
      "centos:5": {
        dir: "centos_5",
        extractActon: "redhat-release",
        expected: { name: "centos", version: "5", prettyName: "" },
      },
      "centos:6": {
        dir: "centos_6",
        extractActon: "redhat-release",
        expected: { name: "centos", version: "6", prettyName: "" },
      },
      "centos:7": {
        dir: "centos_7",
        extractActon: "os-release",
        expected: {
          name: "centos",
          version: "7",
          prettyName: "CentOS Linux 7 (Core)",
        },
      },
      "debian:6": {
        dir: "debian_6",
        extractActon: "debian-version",
        expected: { name: "debian", version: "6", prettyName: "" },
      },
      "debian:7": {
        dir: "debian_7",
        extractActon: "os-release",
        expected: {
          name: "debian",
          version: "7",
          prettyName: "Debian GNU/Linux 7 (wheezy)",
        },
      },
      "debian:8": {
        dir: "debian_8",
        extractActon: "os-release",
        expected: {
          name: "debian",
          version: "8",
          prettyName: "Debian GNU/Linux 8 (jessie)",
        },
      },
      "debian:9": {
        dir: "debian_9",
        extractActon: "os-release",
        expected: {
          name: "debian",
          version: "9",
          prettyName: "Debian GNU/Linux 9 (stretch)",
        },
      },
      "debian:unstable": {
        dir: "debian_unstable",
        extractActon: "os-release",
        expected: {
          name: "debian",
          version: "unstable",
          prettyName: "Debian GNU/Linux buster/sid",
        },
      },
      "oracle:5.11": {
        dir: "oraclelinux_5_11",
        extractActon: "oracle-release",
        expected: { name: "oracle", version: "5", prettyName: "" },
      },
      "oracle:6.9": {
        dir: "oraclelinux_6_9",
        extractActon: "os-release",
        expected: {
          name: "oracle",
          version: "6",
          prettyName: "Oracle Linux Server 6.9",
        },
      },
      "oracle:7.5": {
        dir: "oraclelinux_7_5",
        extractActon: "os-release",
        expected: {
          name: "oracle",
          version: "7",
          prettyName: "Oracle Linux Server 7.5",
        },
      },
      "ubuntu:10.04": {
        dir: "ubuntu_10_04",
        extractActon: "lsb-release",
        expected: { name: "ubuntu", version: "10.04", prettyName: "" },
      },
      "ubuntu:12.04": {
        dir: "ubuntu_12_04",
        extractActon: "os-release",
        expected: {
          name: "ubuntu",
          version: "12.04",
          prettyName: "Ubuntu precise (12.04.5 LTS)",
        },
      },
      "ubuntu:14.04": {
        dir: "ubuntu_14_04",
        extractActon: "os-release",
        expected: {
          name: "ubuntu",
          version: "14.04",
          prettyName: "Ubuntu 14.04.5 LTS",
        },
      },
      "ubuntu:16.04": {
        dir: "ubuntu_16_04",
        extractActon: "os-release",
        expected: {
          name: "ubuntu",
          version: "16.04",
          prettyName: "Ubuntu 16.04.4 LTS",
        },
      },
      "ubuntu:18.04": {
        dir: "ubuntu_18_04",
        extractActon: "os-release",
        expected: {
          name: "ubuntu",
          version: "18.04",
          prettyName: "Ubuntu 18.04 LTS",
        },
      },
      scratch: {
        dir: "",
        expected: { name: "scratch", version: "0.0", prettyName: "" },
        dockerfileAnalysis: {
          baseImage: "scratch",
          dockerfilePackages: [],
        },
      },
      "unexpected:unexpected": {
        dir: "missing",
        expected: { name: "unknown", version: "0.0", prettyName: "" },
      },
      "sles:15": {
        dir: "sles_15",
        extractActon: "os-release",
        expected: {
          name: "sles",
          version: "15.0",
          prettyName: "SUSE Linux Enterprise Server 15",
        },
      },
      "dhi debian:13": {
        dir: "dhi_debian_13",
        extractActon: "os-release",
        expected: {
          name: "debian",
          version: "13",
          prettyName: "Docker Hardened Images/Debian GNU/Linux 13 (trixie)",
          dhiFallback: true,
          originalId: "dhi",
          originalVersion: "13",
          originalIdLike: "debian",
        },
      },
      "dhi alpine:3.24": {
        dir: "dhi_alpine_3_24",
        extractActon: "os-release",
        expected: {
          name: "alpine",
          version: "3.24",
          prettyName: "Docker Hardened Images/Alpine Linux v3.24",
          dhiFallback: true,
          originalId: "dhi",
          originalVersion: "3.24",
          originalIdLike: "alpine",
        },
      },
      "redhat:6.5": {
        dir: "redhat_6_5",
        extractActon: "redhat-release",
        expected: {
          name: "rhel",
          version: "6",
          prettyName: "",
        },
      },
      "redhat:7.0": {
        dir: "redhat_7",
        extractActon: "redhat-release",
        expected: {
          name: "rhel",
          version: "7",
          prettyName: "",
        },
      },
    };

    for (const targetImage of Object.keys(examples)) {
      const example = examples[targetImage];
      const extractedLayers = await getOsFixtureFiles(
        example.dir,
        example.extractActon,
      );
      const res = await detect(extractedLayers, example.dockerfileAnalysis);

      expect(res).toEqual(example.expected);
    }
  });
});

describe("OS Release Analyzer - Error Cases", () => {
  const releaseAnalyzer = require("../../../lib/analyzer/os-release/release-analyzer");

  // Test all parsers for null/empty text handling
  describe("All parsers null/empty handling", () => {
    const parsers = [
      { name: "tryOSRelease", func: releaseAnalyzer.tryOSRelease },
      { name: "tryLsbRelease", func: releaseAnalyzer.tryLsbRelease },
      { name: "tryDebianVersion", func: releaseAnalyzer.tryDebianVersion },
      { name: "tryAlpineRelease", func: releaseAnalyzer.tryAlpineRelease },
      { name: "tryRedHatRelease", func: releaseAnalyzer.tryRedHatRelease },
      { name: "tryCentosRelease", func: releaseAnalyzer.tryCentosRelease },
      { name: "tryOracleRelease", func: releaseAnalyzer.tryOracleRelease },
    ];

    test.each(parsers)(
      "$name should return null for empty/null text",
      async ({ func }) => {
        expect(await func("")).toBeNull();
        expect(await func(null)).toBeNull();
      },
    );
  });

  describe("tryOSRelease", () => {
    it("should keep ID=dhi when ID_LIKE is missing or not a supported distro", async () => {
      await expect(
        releaseAnalyzer.tryOSRelease('ID="dhi"\nVERSION_ID="1"'),
      ).resolves.toEqual({ name: "dhi", version: "1", prettyName: "" });
      await expect(
        releaseAnalyzer.tryOSRelease(
          'ID="dhi"\nID_LIKE="fedora"\nVERSION_ID="1"',
        ),
      ).resolves.toEqual({ name: "dhi", version: "1", prettyName: "" });
    });

    it("should only remap ID=dhi", async () => {
      await expect(
        releaseAnalyzer.tryOSRelease(
          'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"',
        ),
      ).resolves.toEqual({ name: "ubuntu", version: "24.04", prettyName: "" });
    });

    it("should throw error when ID is missing", async () => {
      const text = "VERSION_ID=20.04\nPRETTY_NAME=Ubuntu";
      await expect(releaseAnalyzer.tryOSRelease(text)).rejects.toThrow(
        "Failed to parse /etc/os-release",
      );
    });
  });

  describe("tryLsbRelease", () => {
    it("should throw error when required fields are missing", async () => {
      // Missing DISTRIB_ID
      await expect(
        releaseAnalyzer.tryLsbRelease("DISTRIB_RELEASE=20.04"),
      ).rejects.toThrow("Failed to parse /etc/lsb-release");

      // Missing DISTRIB_RELEASE
      await expect(
        releaseAnalyzer.tryLsbRelease("DISTRIB_ID=Ubuntu"),
      ).rejects.toThrow("Failed to parse /etc/lsb-release");
    });
  });

  describe("tryDebianVersion and tryAlpineRelease - short text handling", () => {
    const shortTextParsers = [
      {
        name: "tryDebianVersion",
        func: releaseAnalyzer.tryDebianVersion,
        file: "/etc/debian_version",
      },
      {
        name: "tryAlpineRelease",
        func: releaseAnalyzer.tryAlpineRelease,
        file: "/etc/alpine-release",
      },
    ];

    test.each(shortTextParsers)(
      "$name should throw error for text shorter than 2 chars after trim",
      async ({ func, file }) => {
        // Test single character
        await expect(func("9")).rejects.toThrow(`Failed to parse ${file}`);
        // Test whitespace only
        await expect(func(" ")).rejects.toThrow(`Failed to parse ${file}`);
        // Test single char with whitespace
        await expect(func(" a ")).rejects.toThrow(`Failed to parse ${file}`);
      },
    );
  });

  describe("RedHat-based release parsers", () => {
    const rhParsers = [
      {
        name: "tryRedHatRelease",
        func: releaseAnalyzer.tryRedHatRelease,
        file: "/etc/redhat-release",
      },
      {
        name: "tryCentosRelease",
        func: releaseAnalyzer.tryCentosRelease,
        file: "/etc/centos-release",
      },
      {
        name: "tryOracleRelease",
        func: releaseAnalyzer.tryOracleRelease,
        file: "/etc/oracle-release",
      },
    ];

    test.each(rhParsers)(
      "$name should throw error for missing ID/version patterns",
      async ({ func, file }) => {
        // No ID pattern found (whitespace only)
        await expect(func("   \n  ")).rejects.toThrow(
          `Failed to parse ${file}`,
        );

        // ID found but no version number
        await expect(func("OS Linux release")).rejects.toThrow(
          `Failed to parse ${file}`,
        );
      },
    );
  });
});
