import {
  DEFAULT_EXCLUDE_PATTERNS,
  LEGACY_PLUGIN_ID,
  PLUGIN_ID,
  PQC_KEYRING_FILENAME,
  buildDefaultExcludePatterns,
} from "../types";

export { DEFAULT_EXCLUDE_PATTERNS, buildDefaultExcludePatterns };

/**
 * Normalizes any vault-relative path to use forward slashes with no leading or
 * trailing slashes and no redundant `./` segments.
 */
export function normalizeVaultPath(p: string): string {
  if (!p) {
    return "";
  }
  const replaced = p.replace(/\\/g, "/").replace(/\/+/g, "/");
  const rawSegments = replaced.split("/");
  const clean: string[] = [];
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") {
      continue;
    }
    clean.push(seg);
  }
  return clean.join("/");
}

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globToRegExp(rawPattern: string): RegExp | null {
  const trimmed = rawPattern.trim();
  if (!trimmed || trimmed.startsWith("#")) {
    return null;
  }

  let pattern = trimmed.replace(/\\/g, "/").replace(/\/+/g, "/");
  while (pattern.startsWith("./")) {
    pattern = pattern.slice(2);
  }
  const anchored = pattern.startsWith("/");
  if (anchored) {
    pattern = pattern.slice(1);
  }
  if (pattern.endsWith("/")) {
    pattern = `${pattern}**`;
  }
  if (!pattern) {
    return null;
  }

  const hasSlash = anchored || pattern.includes("/");

  let regexStr = "";
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        // Consume any extra consecutive asterisks
        while (pattern[i + 1] === "*") {
          i++;
        }
        const prevIsStartOrSlash =
          regexStr === "" || regexStr.endsWith("/");
        const nextIsSlash = pattern[i + 1] === "/";
        const nextIsEnd = i + 1 === pattern.length;

        if (prevIsStartOrSlash && nextIsSlash) {
          // `**/` matches zero or more directories
          regexStr += "(?:.*/)?";
          i += 2;
          continue;
        }
        if (regexStr.endsWith("/") && nextIsEnd) {
          // `dir/**` matches `dir` and anything under `dir/`
          regexStr = `${regexStr.slice(0, -1)}(?:/.*)?`;
          i++;
          continue;
        }
        regexStr += ".*";
        i++;
        continue;
      }
      regexStr += "[^/]*";
      i++;
      continue;
    }
    if (ch === "?") {
      regexStr += "[^/]";
      i++;
      continue;
    }
    regexStr += escapeRegexChar(ch);
    i++;
  }

  if (hasSlash) {
    return new RegExp(`^${regexStr}$`);
  }
  // Basename-only pattern (e.g., ".DS_Store", "Thumbs.db", "*.tmp") matches at any depth
  return new RegExp(`(?:^|/)${regexStr}$`);
}

function isSelfOrLegacyPluginPath(
  normPath: string,
  normConfigDir: string
): boolean {
  if (normConfigDir) {
    for (const id of [PLUGIN_ID, LEGACY_PLUGIN_ID]) {
      const prefix = `${normConfigDir}/plugins/${id}`;
      if (normPath === prefix || normPath.startsWith(`${prefix}/`)) {
        return true;
      }
    }
    return false;
  }

  const segments = normPath.split("/");
  if (
    segments.length >= 3 &&
    segments[0].startsWith(".") &&
    segments[0].length > 1 &&
    segments[1] === "plugins" &&
    (segments[2] === PLUGIN_ID || segments[2] === LEGACY_PLUGIN_ID)
  ) {
    return true;
  }

  return false;
}

/**
 * Determines whether a vault-relative path must be excluded from sync.
 * Unconditionally excludes this plugin's own folder and legacy plugin folder
 * inside the vault configuration directory (`Vault#configDir`), `.git/**`,
 * `.ogd-keyring.json` (at vault root or any subfolder), and staging/partial
 * files ending with `.ogdtmp` or `.ogdpart`, in addition to any
 * user-configured glob patterns (`*`, `**`, `?`).
 */
export function isPathExcluded(
  rawPath: string,
  userPatterns: readonly string[],
  configDir?: string
): boolean {
  const norm = normalizeVaultPath(rawPath);
  if (!norm) {
    return true;
  }

  if (
    norm.endsWith(".ogdtmp") ||
    norm.endsWith(".ogdpart") ||
    norm === PQC_KEYRING_FILENAME ||
    norm.endsWith(`/${PQC_KEYRING_FILENAME}`)
  ) {
    return true;
  }

  const normConfigDir =
    configDir && configDir !== PLUGIN_ID && configDir !== LEGACY_PLUGIN_ID
      ? normalizeVaultPath(configDir)
      : "";
  if (isSelfOrLegacyPluginPath(norm, normConfigDir)) {
    return true;
  }

  if (norm === ".git" || norm.startsWith(".git/")) {
    return true;
  }

  for (const rawPattern of userPatterns) {
    const regex = globToRegExp(rawPattern);
    if (regex && regex.test(norm)) {
      return true;
    }
  }

  return false;
}

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function formatConflictTimestamp(timestampMs: number): string {
  const d = new Date(timestampMs);
  const year = d.getUTCFullYear();
  const month = pad2(d.getUTCMonth() + 1);
  const day = pad2(d.getUTCDate());
  const hour = pad2(d.getUTCHours());
  const minute = pad2(d.getUTCMinutes());
  const second = pad2(d.getUTCSeconds());
  return `${year}${month}${day}-${hour}${minute}${second}`;
}

/**
 * Generates a conflict-safe sibling path preserving parent folders and extension:
 * e.g. `notes/daily.md` -> `notes/daily.conflict-dev-a1b2-20261207-173000.md`
 */
export function buildConflictPath(
  vaultPath: string,
  deviceId: string,
  timestampMs: number = Date.now()
): string {
  const norm = normalizeVaultPath(vaultPath);
  const lastSlash = norm.lastIndexOf("/");
  const dir = lastSlash >= 0 ? norm.slice(0, lastSlash) : "";
  const fileName = lastSlash >= 0 ? norm.slice(lastSlash + 1) : norm;

  const safeDevice =
    (deviceId || "device")
      .replace(/[^a-zA-Z0-9_-]/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 24) || "device";

  const stamp = formatConflictTimestamp(timestampMs);

  const lastDot = fileName.lastIndexOf(".");
  let stem: string;
  let ext: string;
  if (lastDot > 0) {
    stem = fileName.slice(0, lastDot);
    ext = fileName.slice(lastDot);
  } else {
    stem = fileName;
    ext = "";
  }

  const conflictName = `${stem}.conflict-${safeDevice}-${stamp}${ext}`;
  return dir ? `${dir}/${conflictName}` : conflictName;
}
