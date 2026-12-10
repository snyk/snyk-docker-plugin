import { legacy } from "@snyk/dep-graph";
import * as gemfile from "@snyk/gemfile";
import { GemDepTreeMap } from "@snyk/gemfile";
import * as Debug from "debug";
import { posix as path } from "path";
import { getErrorMessage } from "../../error-utils";
import { DepGraphFact, TestedFilesFact } from "../../facts";
import { DepTreeDep } from "../../types";
import { AppDepsScanResultWithoutTarget, FilePathToContent } from "./types";

const debug = Debug("snyk");
const PACKAGE_MANAGER_TYPE = "rubygems";

function debugWarn(message: string): void {
  debug(`@snyk/gemfile: ${message}`);
}

/**
 * Lockfiles that are not application lockfiles: anything inside an installed
 * gem's directory, at any depth (gems ship test fixtures such as
 * bundler-audit's spec/bundle/<case>/Gemfile.lock). Gem directories live under:
 * - a gem home:        .../gems/<ruby-ver>/gems/<name>-<ver>/
 *   (ruby/gems/3.3.0, /var/lib/gems/3.0.0, rvm gems/ruby-3.2.0, jruby gems/shared)
 * - a distro gem home: .../gems/gems/<name>-<ver>/ (e.g. /usr/share/gems/gems)
 * - Bundler isolated:  .../ruby/<abi>/gems/<name>-<ver>/ (ABI starts with a digit,
 *   e.g. vendor/bundle/ruby/3.3.0/gems)
 * - Bundler path:      .../bundle/gems/<name>-<ver>/
 * - git checkouts:     .../bundler/gems/<name>-<sha>/
 * - vendor cache:      .../vendor/cache/<name>-<ver or sha>/
 *
 * App lockfiles such as /app/Gemfile.lock, /usr/local/bundle/Gemfile.lock,
 * /srv/gems/myapp-2/Gemfile.lock, /srv/ruby/myapp/Gemfile.lock, or
 * /app/bundler/gems/admin/Gemfile.lock must not match.
 */
const INSTALLED_GEM_LOCKFILE = new RegExp(
  [
    "(^|/)(?:",
    // gem home, distro gem home, Bundler isolated, Bundler path: <name>-<ver>
    "(?:gems/[^/]+/gems|gems/gems|ruby/[0-9][^/]*/gems|bundle/gems)/[^/]+-[0-9][^/]*",
    // Bundler git checkouts: <name>-<sha>
    "|bundler/gems/[^/]+-[0-9a-f]{7,}",
    // vendor/cache unpacked gems and git checkouts: <name>-<ver or sha>
    "|vendor/cache/[^/]+-(?:[0-9][^/]*|[0-9a-f]{7,})",
    ")/(?:[^/]+/)*Gemfile\\.lock$",
  ].join(""),
);

export function isInstalledGemLockfile(filePath: string): boolean {
  // Normalize so Windows-style separators still match the layout rule.
  return INSTALLED_GEM_LOCKFILE.test(toPosix(filePath));
}

interface GemfileLockPath {
  lock: string;
  manifest?: string;
}

function gemfileLockToDependencies(fileContents: string): GemDepTreeMap {
  const meta = gemfile.interpret(fileContents, true, { warn: debugWarn });
  // Lockfiles without a DEPENDENCIES section are not Gemfile.lock-shaped.
  if (!meta.dependencies) {
    throw new Error("Invalid Gemfile.lock: missing DEPENDENCIES section");
  }
  return gemfile.gemfileLockToDependencies(fileContents, { warn: debugWarn });
}

function toPosix(filePath: string): string {
  return filePath.replace(/\\/g, "/");
}

function fileBasename(filePath: string): string {
  return path.basename(toPosix(filePath));
}

/**
 * Swap the trailing basename while preserving the original key's separators,
 * so lookups hit filePathToContent whether keys are POSIX or Windows-style.
 */
function replaceBasename(filePath: string, newBasename: string): string {
  const base = fileBasename(filePath);
  return filePath.slice(0, filePath.length - base.length) + newBasename;
}

export async function rubyFilesToScannedProjects(
  filePathToContent: FilePathToContent,
): Promise<AppDepsScanResultWithoutTarget[]> {
  const scanResults: AppDepsScanResultWithoutTarget[] = [];
  const lockPaths = findGemfileLockPaths(filePathToContent);

  for (const pathPair of lockPaths) {
    let dependencies: GemDepTreeMap;
    try {
      dependencies = gemfileLockToDependencies(
        filePathToContent[pathPair.lock],
      );
    } catch (error) {
      // Skip malformed lockfiles so a single bad file cannot fail the scan.
      debug(
        `Skipping Gemfile.lock at ${pathPair.lock}: ${getErrorMessage(error)}`,
      );
      continue;
    }

    const parentDir = path.basename(path.dirname(toPosix(pathPair.lock)));
    const depTree = {
      name:
        parentDir && parentDir !== "." && parentDir !== "/" ? parentDir : "app",
      dependencies,
    } as DepTreeDep;

    const depGraph = await legacy.depTreeToGraph(depTree, PACKAGE_MANAGER_TYPE);

    const depGraphFact: DepGraphFact = {
      type: "depGraph",
      data: depGraph,
    };

    const testedFiles = [fileBasename(pathPair.lock)];
    if (pathPair.manifest) {
      testedFiles.unshift(fileBasename(pathPair.manifest));
    }
    const testedFilesFact: TestedFilesFact = {
      type: "testedFiles",
      data: testedFiles,
    };

    scanResults.push({
      facts: [depGraphFact, testedFilesFact],
      identity: {
        type: depGraph.pkgManager.name,
        // Keep the original map key (POSIX or Windows) for consumers.
        targetFile: pathPair.lock,
      },
    });
  }

  return scanResults;
}

/**
 * Prefer the original filePathToContent keys over path.join rebuilds.
 * Host path.join turns "/app/Gemfile.lock" into "\\app\\Gemfile.lock" on
 * Windows; extractor keys may also already be Windows-style. Either way,
 * rebuilding breaks the lookup.
 */
function findGemfileLockPaths(
  filePathToContent: FilePathToContent,
): GemfileLockPath[] {
  const lockPaths: GemfileLockPath[] = [];

  for (const filePath of Object.keys(filePathToContent)) {
    if (fileBasename(filePath) !== "Gemfile.lock") {
      continue;
    }
    if (isInstalledGemLockfile(filePath)) {
      continue;
    }

    const pair: GemfileLockPath = { lock: filePath };
    const manifestPath = replaceBasename(filePath, "Gemfile");
    if (filePathToContent[manifestPath] !== undefined) {
      pair.manifest = manifestPath;
    }
    lockPaths.push(pair);
  }

  return lockPaths;
}
