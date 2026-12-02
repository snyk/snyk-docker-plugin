import { OSRelease } from "../types";

export async function tryOSRelease(text: string): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  const idRes = text.match(/^ID=(.+)$/m);
  if (!idRes) {
    throw new Error("Failed to parse /etc/os-release");
  }
  const id = idRes[1].replace(/"/g, "");
  const dhiInfo = resolveDhiBaseDistro(text, id);
  const name = dhiInfo?.baseDistro || id;
  const versionRes = text.match(/^VERSION_ID=(.+)$/m);
  let version = versionRes ? versionRes[1].replace(/"/g, "") : "unstable";

  if (name === "ol") {
    version = version.split(".")[0];
  }

  let prettyName: string = "";
  const prettyNameRes = text.match(/^PRETTY_NAME=(.+)$/m);
  if (prettyNameRes) {
    prettyName = prettyNameRes[1].replace(/"/g, "");
  }

  if (dhiInfo) {
    return {
      name,
      version,
      prettyName,
      dhiFallback: true,
      originalId: id,
      originalVersion: version,
      originalIdLike: dhiInfo.idLike,
    };
  }

  return { name, version, prettyName };
}

// Docker Hardened Images report ID=dhi with the underlying distro in ID_LIKE.
// We don't have DHI advisory data yet, so scan them as that distro rather
// than as `dhi`, which has no advisory data (so it returns no vulnerabilities).
const DHI_BASE_DISTROS = ["debian", "alpine"];

function resolveDhiBaseDistro(
  text: string,
  id: string,
): { baseDistro: string; idLike: string } | undefined {
  if (id !== "dhi") {
    return undefined;
  }
  const idLikeRes = text.match(/^ID_LIKE=(.+)$/m);
  if (!idLikeRes) {
    return undefined;
  }
  const idLike = idLikeRes[1].replace(/"/g, "").trim();
  const baseDistro = idLike
    .split(/\s+/)
    .find((distro) => DHI_BASE_DISTROS.includes(distro));
  if (!baseDistro) {
    return undefined;
  }
  return { baseDistro, idLike };
}

export async function tryLsbRelease(text: string): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  const idRes = text.match(/^DISTRIB_ID=(.+)$/m);
  const versionRes = text.match(/^DISTRIB_RELEASE=(.+)$/m);
  if (!idRes || !versionRes) {
    throw new Error("Failed to parse /etc/lsb-release");
  }
  const name = idRes[1].replace(/"/g, "").toLowerCase();
  const version = versionRes[1].replace(/"/g, "");
  return { name, version, prettyName: "" };
}

export async function tryDebianVersion(
  text: string,
): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  text = text.trim();
  if (text.length < 2) {
    throw new Error("Failed to parse /etc/debian_version");
  }
  return { name: "debian", version: text.split(".")[0], prettyName: "" };
}

export async function tryAlpineRelease(
  text: string,
): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  text = text.trim();
  if (text.length < 2) {
    throw new Error("Failed to parse /etc/alpine-release");
  }
  return { name: "alpine", version: text, prettyName: "" };
}

export async function tryRedHatRelease(
  text: string,
): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  const idRes = text.match(/^(\S+)/m);
  const versionRes = text.match(/(\d+)\./m);
  if (!idRes || !versionRes) {
    throw new Error("Failed to parse /etc/redhat-release");
  }
  const name =
    text.indexOf("Red Hat") !== -1
      ? "rhel"
      : idRes[1].replace(/"/g, "").toLowerCase();
  const version = versionRes[1].replace(/"/g, "");
  return { name, version, prettyName: "" };
}

export async function tryCentosRelease(
  text: string,
): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  const idRes = text.match(/^(\S+)/m);
  const versionRes = text.match(/(\d+)\./m);
  if (!idRes || !versionRes) {
    throw new Error("Failed to parse /etc/centos-release");
  }
  const name = idRes[1].replace(/"/g, "").toLowerCase();
  const version = versionRes[1].replace(/"/g, "");
  return { name, version, prettyName: "" };
}

export async function tryOracleRelease(
  text: string,
): Promise<OSRelease | null> {
  if (!text) {
    return null;
  }
  const idRes = text.match(/^(\S+)/m);
  const versionRes = text.match(/(\d+\.\d+)/m);
  if (!idRes || !versionRes) {
    throw new Error("Failed to parse /etc/oracle-release");
  }
  const name = idRes[1].replace(/"/g, "").toLowerCase();
  const version = versionRes[1].replace(/"/g, "").split(".")[0];

  return { name, version, prettyName: "" };
}
