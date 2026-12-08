import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { App, DataAdapter, FileSystemAdapter, Platform } from "obsidian";
import {
  IncrementalSha256,
  InMemoryChunkFileAdapter,
  ObsidianChunkFileAdapter,
} from "../src/storage/fileChunkIO";

function makeMockApp(adapter: DataAdapter): App {
  return {
    vault: {
      adapter,
    },
  } as unknown as App;
}

function makeDesktopFsAdapter(basePath: string): FileSystemAdapter {
  const instance = Object.create(
    FileSystemAdapter.prototype
  ) as FileSystemAdapter & {
    getBasePath: () => string;
  };
  instance.getBasePath = () => basePath;
  return instance;
}

async function webCryptoSha256Hex(bytes: Uint8Array): Promise<string> {
  const exact = bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  ) as ArrayBuffer;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", exact);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("IncrementalSha256", () => {
  it("matches WebCrypto SHA-256 across edge lengths and chunk boundaries", async () => {
    const sizes = [0, 1, 55, 56, 63, 64, 65, 127, 128, 1024, 131072 + 17];
    for (const size of sizes) {
      const data = new Uint8Array(size);
      for (let i = 0; i < size; i++) {
        data[i] = (i * 31 + 17) & 0xff;
      }
      const expected = await webCryptoSha256Hex(data);

      const hasher = new IncrementalSha256();
      let offset = 0;
      const step = 37;
      while (offset < data.byteLength) {
        hasher.update(data.subarray(offset, Math.min(offset + step, data.byteLength)));
        offset += step;
      }
      expect(hasher.digestHex()).toBe(expected);
    }
  });
});

describe("InMemoryChunkFileAdapter", () => {
  it("supports seeding, listing, chunk reading, staged writes, rename, delete, and SHA-256", async () => {
    const adapter = new InMemoryChunkFileAdapter({ isMobile: true });
    expect(adapter.isMobile).toBe(true);

    const payload = new Uint8Array(1000);
    for (let i = 0; i < payload.length; i++) {
      payload[i] = i & 0xff;
    }
    adapter.seedFile("notes/a.bin", payload, 1700000000000);
    adapter.seedFile("notes/b.md", "hello world", 1700000001000);

    const files = await adapter.listFiles();
    expect(files.map((f) => f.path)).toEqual(["notes/a.bin", "notes/b.md"]);

    const chunk = await adapter.readChunk("notes/a.bin", 250, 100);
    expect(chunk.byteLength).toBe(100);
    expect(chunk).toEqual(payload.slice(250, 350));

    const tail = await adapter.readChunk("notes/a.bin", 950, 200);
    expect(tail).toEqual(payload.slice(950, 1000));

    const sha = await adapter.computeSha256Hex("notes/a.bin");
    expect(sha).toBe(await webCryptoSha256Hex(payload));

    const writer = await adapter.beginWrite("staged/new.bin");
    await writer.writeChunk(payload.subarray(0, 400));
    await writer.writeChunk(payload.subarray(400));
    expect(await adapter.stat("staged/new.bin")).toBeNull();
    await writer.commit(1700000005000);

    const raw = adapter.getRawFile("staged/new.bin");
    expect(raw?.mtime).toBe(1700000005000);
    expect(raw?.bytes).toEqual(payload);

    // Abort leaves target untouched
    const abortedWriter = await adapter.beginWrite("staged/new.bin");
    await abortedWriter.writeChunk(new Uint8Array([1, 2, 3]));
    await abortedWriter.abort();
    expect(adapter.getRawFile("staged/new.bin")?.bytes).toEqual(payload);

    await adapter.renameFile("staged/new.bin", "moved/final.bin");
    expect(await adapter.stat("staged/new.bin")).toBeNull();
    expect((await adapter.stat("moved/final.bin"))?.size).toBe(1000);

    await adapter.deleteFile("moved/final.bin");
    expect(await adapter.stat("moved/final.bin")).toBeNull();
  });

  it("supports resumable .ogdpart pause/resume/truncate, listFiles filtering, abort, and deletePart", async () => {
    const adapter = new InMemoryChunkFileAdapter();
    const full = new Uint8Array(1000);
    for (let i = 0; i < full.length; i++) {
      full[i] = (i * 7 + 3) & 0xff;
    }

    // Also seed a .ogdtmp directly to confirm listFiles hides both staging suffixes
    adapter.seedFile("stray.ogdtmp", new Uint8Array([1, 2]), 1700000000000);

    const target = "videos/clip.bin";
    expect(await adapter.statPart(target)).toBeNull();

    // Write 400 good bytes + 50 dirty trailing bytes, then pause
    const w1 = await adapter.beginWrite(target, { resumable: true });
    await w1.writeChunk(full.subarray(0, 400));
    await w1.writeChunk(new Uint8Array(50).fill(0xee));
    await w1.pause();

    expect(await adapter.stat(target)).toBeNull();
    expect(await adapter.statPart(target)).toBe(450);
    expect(await adapter.listFiles()).toEqual([]);

    // Resume from exact offset 400 (slicing off the 50 dirty bytes), write 300 more, pause again
    const w2 = await adapter.beginWrite(target, {
      resumable: true,
      resumeOffset: 400,
    });
    await w2.writeChunk(full.subarray(400, 700));
    await w2.pause();
    expect(await adapter.statPart(target)).toBe(700);

    // Final resume from 700 -> commit
    const w3 = await adapter.beginWrite(target, {
      resumable: true,
      resumeOffset: 700,
    });
    await w3.writeChunk(full.subarray(700));
    await w3.commit(1730000000000);

    expect(await adapter.statPart(target)).toBeNull();
    expect(adapter.getRawFile(target)?.bytes).toEqual(full);
    expect(adapter.getRawFile(target)?.mtime).toBe(1730000000000);
    expect((await adapter.listFiles()).map((f) => f.path)).toEqual([target]);

    // abort() deletes .ogdpart and preserves existing target
    const wAbort = await adapter.beginWrite(target, { resumable: true });
    await wAbort.writeChunk(new Uint8Array([1, 2, 3, 4]));
    await wAbort.abort();
    expect(await adapter.statPart(target)).toBeNull();
    expect(adapter.getRawFile(target)?.bytes).toEqual(full);

    // pause() then deletePart()
    const wDel = await adapter.beginWrite("other/file.bin", { resumable: true });
    await wDel.writeChunk(new Uint8Array([9, 8, 7]));
    await wDel.pause();
    expect(await adapter.statPart("other/file.bin")).toBe(3);
    await adapter.deletePart("other/file.bin");
    expect(await adapter.statPart("other/file.bin")).toBeNull();

    // Non-resumable pause() behaves like abort()
    const wNonRes = await adapter.beginWrite("nonres/a.bin");
    await wNonRes.writeChunk(new Uint8Array([5, 6]));
    await wNonRes.pause();
    expect(await adapter.stat("nonres/a.bin")).toBeNull();
    expect(await adapter.statPart("nonres/a.bin")).toBeNull();

    // Resuming with missing part or offset > size rejects
    await expect(
      adapter.beginWrite("missing.bin", { resumable: true, resumeOffset: 10 })
    ).rejects.toThrow();
  });
});

describe("ObsidianChunkFileAdapter", () => {
  const tempDirs: string[] = [];
  const origIsDesktopApp = Platform.isDesktopApp;
  const origIsMobileApp = Platform.isMobileApp;

  afterEach(async () => {
    Platform.isDesktopApp = origIsDesktopApp;
    Platform.isMobileApp = origIsMobileApp;
    for (const dir of tempDirs.splice(0)) {
      await fs.promises.rm(dir, { recursive: true, force: true });
    }
  });

  it("performs desktop chunked I/O, atomic .ogdtmp staged writes, and abort cleanup", async () => {
    Platform.isDesktopApp = true;
    Platform.isMobileApp = false;

    const tmpRoot = await fs.promises.mkdtemp(
      path.join(os.tmpdir(), "gdrive-e2ee-io-")
    );
    tempDirs.push(tmpRoot);

    const app = makeMockApp(makeDesktopFsAdapter(tmpRoot));
    const adapter = new ObsidianChunkFileAdapter(app);
    expect(adapter.isMobile).toBe(false);

    // Write multi-chunk binary file atomically
    const data = new Uint8Array(600_000);
    for (let i = 0; i < data.length; i++) {
      data[i] = (i * 13 + 7) & 0xff;
    }

    const targetPath = "中文目录/sub/large.bin";
    const writer = await adapter.beginWrite(targetPath, data.byteLength);
    await writer.writeChunk(data.subarray(0, 262144));
    await writer.writeChunk(data.subarray(262144, 524288));
    await writer.writeChunk(data.subarray(524288));
    // Before commit, target file must not exist yet
    expect(await adapter.stat(targetPath)).toBeNull();

    const targetMtime = 1712345678000;
    await writer.commit(targetMtime);

    const st = await adapter.stat(targetPath);
    expect(st).not.toBeNull();
    expect(st?.size).toBe(data.byteLength);
    expect(Math.abs((st?.mtime ?? 0) - targetMtime)).toBeLessThan(2000);

    // Chunked read
    const slice = await adapter.readChunk(targetPath, 262144, 10000);
    expect(slice).toEqual(data.subarray(262144, 272144));

    const all = await adapter.readAll(targetPath);
    expect(all).toEqual(data);

    // SHA-256 matches WebCrypto
    expect(await adapter.computeSha256Hex(targetPath)).toBe(
      await webCryptoSha256Hex(data)
    );

    // Aborted write cleans up .ogdtmp file and leaves original intact
    const abortWriter = await adapter.beginWrite(targetPath);
    await abortWriter.writeChunk(new Uint8Array([9, 9, 9]));
    await abortWriter.abort();

    const subEntries = await fs.promises.readdir(
      path.join(tmpRoot, "中文目录", "sub")
    );
    expect(subEntries.filter((name) => name.endsWith(".ogdtmp"))).toEqual([]);
    expect(await adapter.readAll(targetPath)).toEqual(data);

    // Listing skips .git and own plugin directory
    await fs.promises.mkdir(path.join(tmpRoot, ".git"), { recursive: true });
    await fs.promises.writeFile(path.join(tmpRoot, ".git", "HEAD"), "ref");
    await fs.promises.mkdir(
      path.join(tmpRoot, ".obsidian", "plugins", "encrypted-drive-sync"),
      { recursive: true }
    );
    await fs.promises.writeFile(
      path.join(
        tmpRoot,
        ".obsidian",
        "plugins",
        "encrypted-drive-sync",
        "data.json"
      ),
      "{}"
    );

    const listed = await adapter.listFiles();
    expect(listed.map((f) => f.path)).toEqual([targetPath]);

    // Rename & delete
    await adapter.renameFile(targetPath, "moved/renamed.bin");
    expect(await adapter.stat(targetPath)).toBeNull();
    expect((await adapter.stat("moved/renamed.bin"))?.size).toBe(data.byteLength);

    await adapter.deleteFile("moved/renamed.bin");
    expect(await adapter.stat("moved/renamed.bin")).toBeNull();
  });

  it("supports desktop resumable .ogdpart pause/resume/truncate, abort, deletePart, and hides .ogdpart from listFiles", async () => {
    Platform.isDesktopApp = true;
    Platform.isMobileApp = false;

    const tmpRoot = await fs.promises.mkdtemp(
      path.join(os.tmpdir(), "gdrive-e2ee-part-")
    );
    tempDirs.push(tmpRoot);

    const app = makeMockApp(makeDesktopFsAdapter(tmpRoot));
    const adapter = new ObsidianChunkFileAdapter(app);

    const payload = new Uint8Array(600_000);
    for (let i = 0; i < payload.length; i++) {
      payload[i] = (i * 29 + 11) & 0xff;
    }

    const target = "中文目录/resumable/movie.bin";
    expect(await adapter.statPart(target)).toBeNull();

    // Stage first 262144 bytes + 1000 dirty trailing bytes, then pause
    const w1 = await adapter.beginWrite(target, { resumable: true });
    await w1.writeChunk(payload.subarray(0, 262144));
    await w1.writeChunk(new Uint8Array(1000).fill(0xaa));
    await w1.pause();

    expect(await adapter.stat(target)).toBeNull();
    expect(await adapter.statPart(target)).toBe(263144);
    expect(await adapter.listFiles()).toEqual([]);

    // Resume from 262144 (truncates dirty tail), write next 200000 bytes, pause
    const w2 = await adapter.beginWrite(target, {
      resumable: true,
      resumeOffset: 262144,
    });
    await w2.writeChunk(payload.subarray(262144, 462144));
    await w2.pause();
    expect(await adapter.statPart(target)).toBe(462144);

    // Final resume -> commit atomically
    const w3 = await adapter.beginWrite(target, {
      resumable: true,
      resumeOffset: 462144,
    });
    await w3.writeChunk(payload.subarray(462144));
    const mtime = 1735000000000;
    await w3.commit(mtime);

    expect(await adapter.statPart(target)).toBeNull();
    expect(await adapter.readAll(target)).toEqual(payload);
    const st = await adapter.stat(target);
    expect(st?.size).toBe(payload.byteLength);
    expect(Math.abs((st?.mtime ?? 0) - mtime)).toBeLessThan(2000);
    expect((await adapter.listFiles()).map((f) => f.path)).toEqual([target]);

    // abort() cleans up .ogdpart and leaves existing file untouched
    const wAbort = await adapter.beginWrite(target, { resumable: true });
    await wAbort.writeChunk(new Uint8Array([1, 2, 3]));
    await wAbort.abort();
    expect(await adapter.statPart(target)).toBeNull();
    expect(await adapter.readAll(target)).toEqual(payload);

    // pause() -> deletePart() removes .ogdpart from disk
    const wDel = await adapter.beginWrite("中文目录/resumable/temp.bin", {
      resumable: true,
    });
    await wDel.writeChunk(new Uint8Array([4, 5, 6, 7]));
    await wDel.pause();
    expect(await adapter.statPart("中文目录/resumable/temp.bin")).toBe(4);
    await adapter.deletePart("中文目录/resumable/temp.bin");
    expect(await adapter.statPart("中文目录/resumable/temp.bin")).toBeNull();

    // Non-resumable pause() behaves identically to abort() and removes .ogdtmp
    const wNonRes = await adapter.beginWrite("中文目录/resumable/plain.bin");
    await wNonRes.writeChunk(new Uint8Array([8, 9]));
    await wNonRes.pause();
    expect(await adapter.stat("中文目录/resumable/plain.bin")).toBeNull();
    const dirEntries = await fs.promises.readdir(
      path.join(tmpRoot, "中文目录", "resumable")
    );
    expect(
      dirEntries.filter((n) => n.endsWith(".ogdtmp") || n.endsWith(".ogdpart"))
    ).toEqual([]);

    // Resuming missing or undersized part throws
    await expect(
      adapter.beginWrite("中文目录/resumable/missing.bin", {
        resumable: true,
        resumeOffset: 16,
      })
    ).rejects.toThrow();
  });

  it("falls back cleanly to vault.adapter readBinary/writeBinary on mobile", async () => {
    Platform.isDesktopApp = false;
    Platform.isMobileApp = true;

    const store = new Map<string, { data: ArrayBuffer; mtime: number }>();
    const dirs = new Set<string>();

    const mockMobileAdapter = {
      getName: () => "CapacitorAdapter",
      exists: async (p: string) => store.has(p) || dirs.has(p),
      stat: async (p: string) => {
        const entry = store.get(p);
        if (!entry) return null;
        return {
          type: "file" as const,
          ctime: entry.mtime,
          mtime: entry.mtime,
          size: entry.data.byteLength,
        };
      },
      list: async (dir: string) => {
        const files: string[] = [];
        const folders: string[] = [];
        const prefix = dir ? `${dir}/` : "";
        const seenFolders = new Set<string>();
        for (const k of store.keys()) {
          if (!k.startsWith(prefix)) continue;
          const rest = k.slice(prefix.length);
          const slash = rest.indexOf("/");
          if (slash === -1) {
            files.push(k);
          } else {
            const sub = `${prefix}${rest.slice(0, slash)}`;
            if (!seenFolders.has(sub)) {
              seenFolders.add(sub);
              folders.push(sub);
            }
          }
        }
        return { files, folders };
      },
      read: async (p: string) => new TextDecoder().decode(store.get(p)!.data),
      readBinary: async (p: string) => store.get(p)!.data.slice(0),
      write: async (p: string, text: string, opts?: { mtime?: number }) => {
        const bytes = new TextEncoder().encode(text);
        store.set(p, {
          data: bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength
          ) as ArrayBuffer,
          mtime: opts?.mtime ?? Date.now(),
        });
      },
      writeBinary: async (
        p: string,
        data: ArrayBuffer,
        opts?: { mtime?: number }
      ) => {
        store.set(p, {
          data: data.slice(0),
          mtime: opts?.mtime ?? Date.now(),
        });
      },
      mkdir: async (p: string) => {
        dirs.add(p);
      },
      remove: async (p: string) => {
        store.delete(p);
      },
      rename: async (oldP: string, newP: string) => {
        const entry = store.get(oldP)!;
        store.delete(oldP);
        store.set(newP, entry);
      },
    } as unknown as DataAdapter;

    const app = makeMockApp(mockMobileAdapter);
    const adapter = new ObsidianChunkFileAdapter(app);
    expect(adapter.isMobile).toBe(true);

    const payload = new Uint8Array([10, 20, 30, 40, 50, 60]);
    const writer = await adapter.beginWrite("mobile/note.bin");
    await writer.writeChunk(payload.subarray(0, 3));
    await writer.writeChunk(payload.subarray(3));
    await writer.commit(1720000000000);

    expect(dirs.has("mobile")).toBe(true);
    expect(await adapter.readChunk("mobile/note.bin", 2, 3)).toEqual(
      new Uint8Array([30, 40, 50])
    );
    expect(await adapter.computeSha256Hex("mobile/note.bin")).toBe(
      await webCryptoSha256Hex(payload)
    );

    const files = await adapter.listFiles();
    expect(files.map((f) => f.path)).toEqual(["mobile/note.bin"]);

    await adapter.renameFile("mobile/note.bin", "mobile/renamed.bin");
    expect(await adapter.stat("mobile/note.bin")).toBeNull();
    expect((await adapter.stat("mobile/renamed.bin"))?.size).toBe(6);

    await adapter.deleteFile("mobile/renamed.bin");
    expect(await adapter.stat("mobile/renamed.bin")).toBeNull();

    // Mobile resumable .ogdpart pause -> statPart -> resume with slice -> commit
    const big = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const mw1 = await adapter.beginWrite("mobile/resumable.bin", {
      resumable: true,
    });
    await mw1.writeChunk(big.subarray(0, 4));
    await mw1.writeChunk(new Uint8Array([0xff, 0xff])); // dirty tail
    await mw1.pause();

    expect(await adapter.stat("mobile/resumable.bin")).toBeNull();
    expect(await adapter.statPart("mobile/resumable.bin")).toBe(6);
    expect(await adapter.listFiles()).toEqual([]);

    const mw2 = await adapter.beginWrite("mobile/resumable.bin", {
      resumable: true,
      resumeOffset: 4,
    });
    await mw2.writeChunk(big.subarray(4));
    await mw2.commit(1725000000000);

    expect(await adapter.statPart("mobile/resumable.bin")).toBeNull();
    expect(await adapter.readAll("mobile/resumable.bin")).toEqual(big);
    expect((await adapter.stat("mobile/resumable.bin"))?.mtime).toBe(
      1725000000000
    );

    // Mobile abort() and deletePart()
    const mwAbort = await adapter.beginWrite("mobile/abort.bin", {
      resumable: true,
    });
    await mwAbort.writeChunk(new Uint8Array([7, 8]));
    await mwAbort.pause();
    expect(await adapter.statPart("mobile/abort.bin")).toBe(2);
    await adapter.deletePart("mobile/abort.bin");
    expect(await adapter.statPart("mobile/abort.bin")).toBeNull();

    const mwAbort2 = await adapter.beginWrite("mobile/abort2.bin", {
      resumable: true,
    });
    await mwAbort2.writeChunk(new Uint8Array([1, 2]));
    await mwAbort2.abort();
    expect(await adapter.statPart("mobile/abort2.bin")).toBeNull();

    // Non-resumable mobile pause behaves like abort
    const mwNonRes = await adapter.beginWrite("mobile/nonres.bin", {
      resumable: false,
    });
    await mwNonRes.writeChunk(new Uint8Array([3, 4]));
    await mwNonRes.pause();
    expect(await adapter.stat("mobile/nonres.bin")).toBeNull();
    expect(await adapter.statPart("mobile/nonres.bin")).toBeNull();
  });

  it("rejects path traversal attempts", async () => {
    const adapter = new InMemoryChunkFileAdapter();
    await expect(adapter.stat("../secret.txt")).rejects.toThrow();
    await expect(adapter.beginWrite("a/../../escape.txt")).rejects.toThrow();
  });
});
