import { AnalyzedPackageWithVersion } from "../../../lib/analyzer/types";
import { buildTree } from "../../../lib/dependency-tree";

const targetImage = "snyk/deptree-test@1.0.0";
const targetOS = {
  name: "snykos",
  version: "1",
  prettyName: "SnykOS GNU/Linux 1",
};
const freqDep = {
  Name: `libsut`,
  Version: "1.0",
  Provides: [],
  Deps: {},
  AutoInstalled: true,
  Purl: `pkg:snyk/libsut@1.0`,
};

function buildFreqDepsList(count: number) {
  const depsInfoList: AnalyzedPackageWithVersion[] = [];

  for (let i = 0, l = count; i < l; i = i + 1) {
    depsInfoList.push({
      Name: `libtest-${i + 1}`,
      Version: "1.0",
      Provides: [],
      Deps: { libsut: true },
      AutoInstalled: true,
      Purl: `pkg:snyk/libtest-${i + 1}@1.0`,
    });
  }

  depsInfoList.push(freqDep);

  return depsInfoList;
}

// `layers` layers of `width` packages, each depending on every package in the
// next layer, so there are width^n paths into layer n. Layer 0 is installed
// manually. `reads` counts how often buildTree looks up a package's Deps.
function buildLayeredDepsList(
  layers: number,
  width: number,
  reads: { count: number },
) {
  const depsInfoList: AnalyzedPackageWithVersion[] = [];

  for (let layer = 0; layer < layers; layer = layer + 1) {
    const deps = {};
    for (let i = 0; layer + 1 < layers && i < width; i = i + 1) {
      deps[`liblayer-${layer + 1}-${i}`] = true;
    }
    for (let i = 0; i < width; i = i + 1) {
      const pkg = {
        Name: `liblayer-${layer}-${i}`,
        Version: "1.0",
        Provides: [],
        AutoInstalled: layer > 0,
        Purl: `pkg:snyk/liblayer-${layer}-${i}@1.0`,
      };
      Object.defineProperty(pkg, "Deps", {
        get: () => {
          reads.count = reads.count + 1;
          return deps;
        },
      });
      depsInfoList.push(pkg as AnalyzedPackageWithVersion);
    }
  }

  return depsInfoList;
}

function obj2array(obj) {
  const arr: any[] = [];
  for (const dep in obj) {
    if (obj.hasOwnProperty(dep)) {
      arr.push(obj[dep]);
    }
  }

  return arr;
}

describe("dependency-tree", () => {
  describe("buildTree", () => {
    describe("Linux Package Managers", () => {
      it("should attach frequent deps to parent when threshold is exceeded", () => {
        const fixture = buildFreqDepsList(100);
        const tree = buildTree(targetImage, "deb", fixture, targetOS);
        const res = obj2array(tree.dependencies);
        expect(
          res.filter((dep) => freqDep.Name in dep.dependencies),
        ).toHaveLength(0);
      });
      it("should attach frequent deps to root when threshold is not met", () => {
        const fixture = buildFreqDepsList(50);
        const tree = buildTree(targetImage, "deb", fixture, targetOS);
        const res = obj2array(tree.dependencies);
        expect(
          res.filter((dep) => freqDep.Name in dep.dependencies),
        ).not.toHaveLength(0);
      });
      it("should stop counting paths through a dep once it is too frequent", () => {
        const reads = { count: 0 };
        const fixture = buildLayeredDepsList(20, 2, reads);
        const tree = buildTree(targetImage, "deb", fixture, targetOS);

        // Counting every path would read Deps more than 4 million times.
        expect(reads.count).toBeLessThan(fixture.length * 200);
        // 2^(n+1) - 1 paths end at each package in layer n, so layers 6 and
        // up are too frequent and attached to the root without deps.
        for (let layer = 6; layer < 20; layer = layer + 1) {
          for (const i of [0, 1]) {
            const dep = tree.dependencies[`liblayer-${layer}-${i}`];
            expect(dep).toBeTruthy();
            expect(dep.dependencies).toEqual({});
          }
        }
        expect(tree.dependencies["liblayer-5-0"]).toBeUndefined();
        expect(tree.dependencies["liblayer-5-1"]).toBeUndefined();
      });
    });

    describe("Non-Linux Package Managers", () => {
      it("should attach frequent deps to meta-common-packages for non-linux pkg managers when threshold is met", () => {
        const fixture = buildFreqDepsList(100);
        const tree = buildTree(targetImage, "snyk", fixture, targetOS);
        expect(tree.dependencies["meta-common-packages"]).toBeTruthy();
      });
    });
  });
});
