import { describe, expect, it } from "vitest";
import {
  DEFAULT_EXCLUDE_PATTERNS,
  DEFAULT_SETTINGS,
  LEGACY_PLUGIN_ID,
  PLUGIN_ID,
  PQC_KEYRING_FILENAME,
  buildDefaultExcludePatterns,
} from "../src/types";
import {
  buildConflictPath,
  isPathExcluded,
  normalizeVaultPath,
} from "../src/utils/pathFilter";

describe("normalizeVaultPath", () => {
  it("converts backslashes, collapses slashes, and strips leading/trailing slashes", () => {
    expect(normalizeVaultPath("notes\\sub\\\\file.md")).toBe(
      "notes/sub/file.md"
    );
    expect(normalizeVaultPath("/notes/daily.md/")).toBe("notes/daily.md");
    expect(normalizeVaultPath("./folder/./note.md")).toBe("folder/note.md");
    expect(normalizeVaultPath("")).toBe("");
    expect(normalizeVaultPath("///")).toBe("");
  });

  it("preserves CJK characters and spaces inside names", () => {
    expect(
      normalizeVaultPath("Dario_Amodei_视频策划案\\子目录\\我的 笔记.md")
    ).toBe("Dario_Amodei_视频策划案/子目录/我的 笔记.md");
  });
});

describe("buildDefaultExcludePatterns", () => {
  it("keeps DEFAULT_EXCLUDE_PATTERNS and DEFAULT_SETTINGS free of hardcoded .obsidian paths", () => {
    for (const pattern of DEFAULT_EXCLUDE_PATTERNS) {
      expect(pattern).not.toContain(".obsidian");
    }
    for (const pattern of DEFAULT_SETTINGS.excludePatterns) {
      expect(pattern).not.toContain(".obsidian");
    }
    expect(DEFAULT_EXCLUDE_PATTERNS).toEqual(
      expect.arrayContaining([
        ".ogd-keyring.json",
        "*.ogdtmp",
        "*.ogdpart",
        ".git/**",
      ])
    );
  });

  it("builds configDir-aware patterns for default and custom Vault#configDir values", () => {
    const std = buildDefaultExcludePatterns(".obsidian");
    expect(std).toContain(".obsidian/workspace*.json");
    expect(std).toContain(".obsidian/plugins/obsidian-local-rest-api/**");
    expect(std).toContain(".ogd-keyring.json");
    expect(std).toContain("*.ogdtmp");
    expect(std).toContain("*.ogdpart");
    expect(std).toContain(".git/**");

    const custom = buildDefaultExcludePatterns("/.custom-vault-config/");
    expect(custom[0]).toBe(".custom-vault-config/workspace*.json");
    expect(custom[1]).toBe(
      ".custom-vault-config/plugins/obsidian-local-rest-api/**"
    );
    expect(custom.some((p) => p.includes(".obsidian"))).toBe(false);
  });
});

describe("isPathExcluded", () => {
  it("unconditionally excludes own and legacy plugin folders with default or omitted configDir", () => {
    for (const dirName of [PLUGIN_ID, LEGACY_PLUGIN_ID]) {
      expect(
        isPathExcluded(`.obsidian/plugins/${dirName}/data.json`, [], ".obsidian")
      ).toBe(true);
      expect(
        isPathExcluded(`.obsidian/plugins/${dirName}/main.js`, [], ".obsidian")
      ).toBe(true);
      expect(
        isPathExcluded(
          `.obsidian/plugins/${dirName}/nested/cache.bin`,
          [],
          ".obsidian"
        )
      ).toBe(true);
      expect(
        isPathExcluded(`.obsidian/plugins/${dirName}`, [], ".obsidian")
      ).toBe(true);
      // Also works when configDir is omitted
      expect(
        isPathExcluded(`.obsidian/plugins/${dirName}/data.json`, [])
      ).toBe(true);
    }

    expect(
      isPathExcluded(".obsidian/plugins/other-plugin/data.json", [], ".obsidian")
    ).toBe(false);
    expect(
      isPathExcluded(".obsidian/plugins/other-plugin/data.json", [])
    ).toBe(false);
  });

  it("supports custom Vault#configDir for unconditional self and legacy plugin exclusion", () => {
    expect(
      isPathExcluded(
        ".my-config/plugins/encrypted-drive-sync/data.json",
        [],
        ".my-config"
      )
    ).toBe(true);
    expect(
      isPathExcluded(
        ".my-config/plugins/gdrive-e2ee-sync/data.json",
        [],
        ".my-config"
      )
    ).toBe(true);
    expect(
      isPathExcluded(
        "vault-cfg/plugins/encrypted-drive-sync/main.js",
        [],
        "vault-cfg"
      )
    ).toBe(true);
    expect(
      isPathExcluded(
        ".obsidian/plugins/encrypted-drive-sync/data.json",
        [],
        ".my-config"
      )
    ).toBe(false);
    expect(
      isPathExcluded(
        ".my-config/plugins/other-plugin/data.json",
        [],
        ".my-config"
      )
    ).toBe(false);
  });

  it("unconditionally excludes .git/** even with empty excludePatterns", () => {
    expect(isPathExcluded(".git/HEAD", [])).toBe(true);
    expect(isPathExcluded(".git/objects/pack/abc.pack", [])).toBe(true);
    expect(isPathExcluded(".git", [])).toBe(true);
    expect(isPathExcluded(".gitignore", [])).toBe(false);
    expect(isPathExcluded("notes/.git-notes.md", [])).toBe(false);
  });

  it("matches buildDefaultExcludePatterns accurately for standard and custom configDir", () => {
    const patterns = buildDefaultExcludePatterns(".obsidian");
    expect(isPathExcluded(".obsidian/workspace.json", patterns, ".obsidian")).toBe(
      true
    );
    expect(
      isPathExcluded(".obsidian/workspace-mobile.json", patterns, ".obsidian")
    ).toBe(true);
    expect(isPathExcluded(".obsidian/app.json", patterns, ".obsidian")).toBe(
      false
    );
    expect(
      isPathExcluded(
        ".obsidian/plugins/obsidian-local-rest-api/data.json",
        patterns,
        ".obsidian"
      )
    ).toBe(true);
    expect(isPathExcluded(".trash/old-note.md", patterns, ".obsidian")).toBe(
      true
    );
    expect(
      isPathExcluded(".trash/sub/deep/a.pdf", patterns, ".obsidian")
    ).toBe(true);
    expect(isPathExcluded(".DS_Store", patterns, ".obsidian")).toBe(true);
    expect(isPathExcluded("notes/sub/.DS_Store", patterns, ".obsidian")).toBe(
      true
    );
    expect(isPathExcluded("attachments/Thumbs.db", patterns, ".obsidian")).toBe(
      true
    );
    expect(isPathExcluded("notes/meeting.md", patterns, ".obsidian")).toBe(
      false
    );

    const customPatterns = buildDefaultExcludePatterns(".vault-cfg");
    expect(
      isPathExcluded(".vault-cfg/workspace.json", customPatterns, ".vault-cfg")
    ).toBe(true);
    expect(
      isPathExcluded(
        ".vault-cfg/plugins/obsidian-local-rest-api/data.json",
        customPatterns,
        ".vault-cfg"
      )
    ).toBe(true);
    expect(
      isPathExcluded(".vault-cfg/app.json", customPatterns, ".vault-cfg")
    ).toBe(false);
  });

  it("handles *, **, ?, trailing slash, and comment/empty lines", () => {
    const patterns = [
      "",
      "  ",
      "# comment line",
      "drafts/*.tmp",
      "archive/**/backup.zip",
      "logs/day-?.txt",
      "cache/",
    ];
    expect(isPathExcluded("drafts/a.tmp", patterns)).toBe(true);
    expect(isPathExcluded("drafts/nested/a.tmp", patterns)).toBe(false);
    expect(isPathExcluded("archive/backup.zip", patterns)).toBe(true);
    expect(isPathExcluded("archive/2026/12/backup.zip", patterns)).toBe(true);
    expect(isPathExcluded("logs/day-1.txt", patterns)).toBe(true);
    expect(isPathExcluded("logs/day-12.txt", patterns)).toBe(false);
    expect(isPathExcluded("cache/sub/item.bin", patterns)).toBe(true);
    expect(isPathExcluded("# comment line", patterns)).toBe(false);
  });

  it("excludes empty paths", () => {
    expect(isPathExcluded("", [])).toBe(true);
    expect(isPathExcluded("///", [])).toBe(true);
  });

  it("unconditionally excludes .ogdtmp and .ogdpart staging files even when excludePatterns is empty", () => {
    expect(isPathExcluded("note.md.12345.ogdtmp", [])).toBe(true);
    expect(isPathExcluded("nested/video.mp4.ogdpart", [])).toBe(true);
    expect(isPathExcluded("中文目录\\素材.bin.ogdpart", [])).toBe(true);
    expect(isPathExcluded("中文目录/temp.ogdtmp", [])).toBe(true);
    expect(isPathExcluded("notes/readme.ogdpart.md", [])).toBe(false);
    expect(isPathExcluded("notes/readme.ogdtmp.txt", [])).toBe(false);
  });

  it("unconditionally excludes .ogd-keyring.json at root or any subfolder regardless of excludePatterns", () => {
    expect(isPathExcluded(PQC_KEYRING_FILENAME, [])).toBe(true);
    expect(isPathExcluded(".ogd-keyring.json", [])).toBe(true);
    expect(isPathExcluded("./.ogd-keyring.json", [])).toBe(true);
    expect(isPathExcluded("sub/.ogd-keyring.json", [])).toBe(true);
    expect(isPathExcluded("nested/deep/.ogd-keyring.json", [])).toBe(true);
    expect(isPathExcluded("中文目录\\.ogd-keyring.json", [])).toBe(true);
    expect(isPathExcluded("notes/my.ogd-keyring.json", [])).toBe(false);
    expect(isPathExcluded(".ogd-keyring.json.bak", [])).toBe(false);
  });
});

describe("buildConflictPath", () => {
  it("preserves directory and extension with sanitized deviceId and UTC timestamp", () => {
    const ts = Date.UTC(2026, 11, 7, 17, 30, 45);
    expect(buildConflictPath("notes/daily.md", "dev-a1b2", ts)).toBe(
      "notes/daily.conflict-dev-a1b2-20261207-173045.md"
    );
  });

  it("handles files at root, files without extensions, dotfiles, and unsafe deviceIds", () => {
    const ts = Date.UTC(2026, 0, 5, 9, 4, 3);
    expect(buildConflictPath("README", "My Mac:Book/1", ts)).toBe(
      "README.conflict-My-Mac-Book-1-20260105-090403"
    );
    expect(buildConflictPath(".env", "dev_01", ts)).toBe(
      ".env.conflict-dev_01-20260105-090403"
    );
    expect(buildConflictPath("中文目录\\报告.pdf", "", ts)).toBe(
      "中文目录/报告.conflict-device-20260105-090403.pdf"
    );
  });
});
