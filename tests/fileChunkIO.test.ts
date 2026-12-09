import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { App, DataAdapter, DataWriteOptions, ListedFiles, Platform, Stat } from "obsidian";
import {
  IncrementalSha256,
  InMemoryChunkFileAdapter,
  ObsidianChunkFileAdapter,
} from "../src/storage/fileChunkIO";

function makeMockApp(adapter: DataAdapter, configDir = ".obsidian"): App {
  return {
    vault: {
      adapter,
      configDir,
    },
  } as unknown as App;
}

interface DiskAdapterCounters {
  readBinaryCalls: number;
  writeBinaryCalls: number;
  appendBinaryCalls: number;
}

function makeNodeBackedDataAdapter(
  basePath: string
): { adapter: DataAdapter; counters: DiskAdapterCounters } {
  const counters: DiskAdapterCounters = {
    readBinaryCalls: 0,
    writeBinaryCalls: 0,
    appendBinaryCalls: 0,
  };

  const resolveAbs = (normPath: string): string => {
    const cleanRel = normPath.replace(/^\/+|\/+$/g, "");
    return cleanRel ? path.join(basePath, ...cleanRel.split("/")) : basePath;
  };

  const applyOptions = async (
    absPath: string,
    options?: DataWriteOptions
  ): Promise<void> => {
    if (options?.mtime !== undefined && Number.isFinite(options.mtime)) {
      const sec = options.mtime / 1000;
      await fs.promises.utimes(absPath, sec, sec);
    }
  };

  const adapter: DataAdapter = {
    getName: () => "DiskBackedDataAdapter",
    async exists(normalizedPath: string): Promise<boolean> {
      try {
        await fs.promises.access(resolveAbs(normalizedPath));
        return true;
      } catch {
        return false;
      }
    },
    async stat(normalizedPath: string): Promise<Stat | null> {
      try {
        const st = await fs.promises.stat(resolveAbs(normalizedPath));
        return {
          type: st.isDirectory() ? "folder" : "file",
          ctime: Math.floor(st.ctimeMs),
          mtime: Math.floor(st.mtimeMs),
          size: st.size,
        };
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          return null;
        }
        throw err;
      }
    },
    async list(normalizedPath: string): Promise<ListedFiles> {
      const absDir = resolveAbs(normalizedPath);
      const files: string[] = [];
      const folders: string[] = [];
      let entries: fs.Dirent[];
      try {
        entries = await fs.promises.readdir(absDir, { withFileTypes: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          return { files, folders };
        }
        throw err;
      }
      const prefix = normalizedPath.replace(/^\/+|\/+$/g, "");
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          continue;
        }
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          folders.push(rel);
        } else if (entry.isFile()) {
          files.push(rel);
        }
      }
      return { files, folders };
    },
    async read(normalizedPath: string): Promise<string> {
      return fs.promises.readFile(resolveAbs(normalizedPath), "utf8");
    },
    async readBinary(normalizedPath: string): Promise<ArrayBuffer> {
      counters.readBinaryCalls += 1;
      const buf = await fs.promises.readFile(resolveAbs(normalizedPath));
      return buf.buffer.slice(
        buf.byteOffset,
        buf.byteOffset + buf.byteLength
      ) as ArrayBuffer;
    },
    async write(
      normalizedPath: string,
      data: string,
      options?: DataWriteOptions
    ): Promise<void> {
      const abs = resolveAbs(normalizedPath);
      await fs.promises.mkdir(path.dirname(abs), { recursive: true });
      await fs.promises.writeFile(abs, data, "utf8");
      await applyOptions(abs, options);
    },
    async writeBinary(
      normalizedPath: string,
      data: ArrayBuffer,
      options?: DataWriteOptions
    ): Promise<void> {
      counters.writeBinaryCalls += 1;
      const abs = resolveAbs(normalizedPath);
      await fs.promises.mkdir(path.dirname(abs), { recursive: true });
      await fs.promises.writeFile(abs, new Uint8Array(data));
      await applyOptions(abs, options);
    },
    async append(
      normalizedPath: string,
      data: string,
      options?: DataWriteOptions
    ): Promise<void> {
      const abs = resolveAbs(normalizedPath);
      await fs.promises.appendFile(abs, data, "utf8");
      await applyOptions(abs, options);
    },
    async appendBinary(
      normalizedPath: string,
      data: ArrayBuffer,
      options?: DataWriteOptions
    ): Promise<void> {
      counters.appendBinaryCalls += 1;
      const abs = resolveAbs(normalizedPath);
      if (data.byteLength > 0) {
        await fs.promises.appendFile(abs, new Uint8Array(data));
      }
      await applyOptions(abs, options);
    },
    async mkdir(normalizedPath: string): Promise<void> {
      await fs.promises.mkdir(resolveAbs(normalizedPath), { recursive: true });
    },
    async remove(normalizedPath: string): Promise<void> {
      await fs.promises.rm(resolveAbs(normalizedPath), { force: true });
    },
    async rename(
      normalizedPath: string,
      normalizedNewPath: string
    ): Promise<void> {
      const destAbs = resolveAbs(normalizedNewPath);
      try {
        await fs.promises.access(destAbs);
        throw new Error(`Destination file already exists: ${normalizedNewPath}`);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
      await fs.promises.rename(resolveAbs(normalizedPath), destAbs);
    },
    async process(
      normalizedPath: string,
      fn: (data: string) => string,
      options?: DataWriteOptions
    ): Promise<string> {
      const current = await this.read(normalizedPath);
      const updated = fn(current);
      await this.write(normalizedPath, updated, options);
      return updated;
    },
    getResourcePath(normalizedPath: string): string {
      return normalizedPath;
    },
    async trashSystem(normalizedPath: string): Promise<boolean> {
      await this.remove(normalizedPath);
      return true;
    },
    async trashLocal(normalizedPath: string): Promise<void> {
      await this.remove(normalizedPath);
    },
    async rmdir(normalizedPath: string, recursive: boolean): Promise<void> {
      await fs.promises.rm(resolveAbs(normalizedPath), {
        recursive,
        force: true,
      });
    },
    async copy(
      normalizedPath: string,
      normalizedNewPath: string
    ): Promise<void> {
      await fs.promises.copyFile(
        resolveAbs(normalizedPath),
        resolveAbs(normalizedNewPath)
      );
    },
  };

  return { adapter, counters };
}

async function webCryptoSha256Hex(bytes: Uint8Array): Promise<string> {
  const exact = bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  ) as ArrayBuffer;
  const digest = await window.crypto.subtle.digest("SHA-256", exact);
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
        hasher.update(
          data.subarray(offset, Math.min(offset + step, data.byteLength))
        );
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

    adapter.seedFile("stray.ogdtmp", new Uint8Array([1, 2]), 1700000000000);

    const target = "videos/clip.bin";
    expect(await adapter.statPart(target)).toBeNull();

    const w1 = await adapter.beginWrite(target, { resumable: true });
    await w1.writeChunk(full.subarray(0, 400));
    await w1.writeChunk(new Uint8Array(50).fill(0xee));
    await w1.pause();

    expect(await adapter.stat(target)).toBeNull();
    expect(await adapter.statPart(target)).toBe(450);
    expect(await adapter.listFiles()).toEqual([]);

    const w2 = await adapter.beginWrite(target, {
      resumable: true,
      resumeOffset: 400,
    });
    await w2.writeChunk(full.subarray(400, 700));
    await w2.pause();
    expect(await adapter.statPart(target)).toBe(700);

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

    const wAbort = await adapter.beginWrite(target, { resumable: true });
    await wAbort.writeChunk(new Uint8Array([1, 2, 3, 4]));
    await wAbort.abort();
    expect(await adapter.statPart(target)).toBeNull();
    expect(adapter.getRawFile(target)?.bytes).toEqual(full);

    const wDel = await adapter.beginWrite("other/file.bin", { resumable: true });
    await wDel.writeChunk(new Uint8Array([9, 8, 7]));
    await wDel.pause();
    expect(await adapter.statPart("other/file.bin")).toBe(3);
    await adapter.deletePart("other/file.bin");
    expect(await adapter.statPart("other/file.bin")).toBeNull();

    const wNonRes = await adapter.beginWrite("nonres/a.bin");
    await wNonRes.writeChunk(new Uint8Array([5, 6]));
    await wNonRes.pause();
    expect(await adapter.stat("nonres/a.bin")).toBeNull();
    expect(await adapter.statPart("nonres/a.bin")).toBeNull();

    await expect(
      adapter.beginWrite("missing.bin", { resumable: true, resumeOffset: 10 })
    ).rejects.toThrow();
  });
});

describe("ObsidianChunkFileAdapter", () => {
  const tempDirs: string[] = [];
  const origIsDesktop = Platform.isDesktop;
  const origIsDesktopApp = Platform.isDesktopApp;
  const origIsMobile = Platform.isMobile;
  const origIsMobileApp = Platform.isMobileApp;

  afterEach(async () => {
    Platform.isDesktop = origIsDesktop;
    Platform.isDesktopApp = origIsDesktopApp;
    Platform.isMobile = origIsMobile;
    Platform.isMobileApp = origIsMobileApp;
    for (const dir of tempDirs.splice(0)) {
      await fs.promises.rm(dir, { recursive: true, force: true });
    }
  });

  it("streams multi-chunk writes via DataAdapter.appendBinary, caches active read slices, and honors custom Vault#configDir", async () => {
    Platform.isDesktop = true;
    Platform.isDesktopApp = true;
    Platform.isMobile = false;
    Platform.isMobileApp = false;

    const tmpRoot = await fs.promises.mkdtemp(
      path.join(os.tmpdir(), "gdrive-e2ee-io-")
    );
    tempDirs.push(tmpRoot);

    const { adapter: dataAdapter, counters } = makeNodeBackedDataAdapter(tmpRoot);
    const app = makeMockApp(dataAdapter, ".custom-obsidian");
    const adapter = new ObsidianChunkFileAdapter(app);
    expect(adapter.isMobile).toBe(false);

    const data = new Uint8Array(600_000);
    for (let i = 0; i < data.length; i++) {
      data[i] = (i * 13 + 7) & 0xff;
    }

    const targetPath = "中文目录/sub/large.bin";
    const writer = await adapter.beginWrite(targetPath, data.byteLength);
    await writer.writeChunk(data.subarray(0, 262144));
    await writer.writeChunk(data.subarray(262144, 524288));
    await writer.writeChunk(data.subarray(524288));

    // 1st chunk uses writeBinary; chunks 2 and 3 stream via appendBinary
    expect(counters.writeBinaryCalls).toBe(1);
    expect(counters.appendBinaryCalls).toBe(2);
    expect(await adapter.stat(targetPath)).toBeNull();

    const targetMtime = 1712345678000;
    await writer.commit(targetMtime);

    const st = await adapter.stat(targetPath);
    expect(st).not.toBeNull();
    expect(st?.size).toBe(data.byteLength);
    expect(Math.abs((st?.mtime ?? 0) - targetMtime)).toBeLessThan(2000);

    // Multi-slice reads hit the single-active-file ArrayBuffer cache (1 readBinary call)
    counters.readBinaryCalls = 0;
    const slice1 = await adapter.readChunk(targetPath, 0, 10000);
    const slice2 = await adapter.readSlice(targetPath, 262144, 10000);
    const slice3 = await adapter.readChunk(targetPath, 590000, 20000);
    expect(slice1).toEqual(data.subarray(0, 10000));
    expect(slice2).toEqual(data.subarray(262144, 272144));
    expect(slice3).toEqual(data.subarray(590000, 600000));
    expect(counters.readBinaryCalls).toBe(1);

    // Switching to another file evicts the previous active file cache
    const secondPath = "中文目录/sub/other.bin";
    const secondWriter = await adapter.beginWrite(secondPath);
    await secondWriter.writeChunk(new Uint8Array([1, 2, 3, 4, 5, 6]));
    await secondWriter.commit(1712345680000);

    counters.readBinaryCalls = 0;
    expect(await adapter.readChunk(secondPath, 1, 3)).toEqual(
      new Uint8Array([2, 3, 4])
    );
    expect(counters.readBinaryCalls).toBe(1);
    // Reading targetPath again reloads since single-file cache switched to secondPath
    expect(await adapter.readChunk(targetPath, 0, 4)).toEqual(
      data.subarray(0, 4)
    );
    expect(counters.readBinaryCalls).toBe(2);

    // Overwriting existing file via atomic commit works cleanly and invalidates cache
    const updatedSecond = new Uint8Array([10, 20, 30, 40]);
    const overwriteWriter = await adapter.beginWrite(secondPath);
    await overwriteWriter.writeChunk(updatedSecond);
    await overwriteWriter.commit(1712345690000);
    expect(await adapter.readAll(secondPath)).toEqual(updatedSecond);
    await adapter.deleteFile(secondPath);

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

    // Listing skips .git, custom configDir own plugin dir, and legacy plugin dir
    await fs.promises.mkdir(path.join(tmpRoot, ".git"), { recursive: true });
    await fs.promises.writeFile(path.join(tmpRoot, ".git", "HEAD"), "ref");
    await fs.promises.mkdir(
      path.join(tmpRoot, ".custom-obsidian", "plugins", "encrypted-drive-sync"),
      { recursive: true }
    );
    await fs.promises.writeFile(
      path.join(
        tmpRoot,
        ".custom-obsidian",
        "plugins",
        "encrypted-drive-sync",
        "data.json"
      ),
      "{}"
    );
    await fs.promises.mkdir(
      path.join(tmpRoot, ".custom-obsidian", "plugins", "gdrive-e2ee-sync"),
      { recursive: true }
    );
    await fs.promises.writeFile(
      path.join(
        tmpRoot,
        ".custom-obsidian",
        "plugins",
        "gdrive-e2ee-sync",
        "data.json"
      ),
      "{}"
    );

    const listed = await adapter.listFiles();
    expect(listed.map((f) => f.path)).toEqual([targetPath]);

    // Rename & delete
    await adapter.renameFile(targetPath, "moved/renamed.bin");
    expect(await adapter.stat(targetPath)).toBeNull();
    expect((await adapter.stat("moved/renamed.bin"))?.size).toBe(
      data.byteLength
    );

    await adapter.deleteFile("moved/renamed.bin");
    expect(await adapter.stat("moved/renamed.bin")).toBeNull();
  });

  it("supports resumable .ogdpart pause/resume/truncate via DataAdapter, abort, deletePart, and hides .ogdpart from listFiles", async () => {
    Platform.isDesktop = true;
    Platform.isDesktopApp = true;
    Platform.isMobile = false;
    Platform.isMobileApp = false;

    const tmpRoot = await fs.promises.mkdtemp(
      path.join(os.tmpdir(), "gdrive-e2ee-part-")
    );
    tempDirs.push(tmpRoot);

    const { adapter: dataAdapter } = makeNodeBackedDataAdapter(tmpRoot);
    const app = makeMockApp(dataAdapter);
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

    // Resume from 262144 (truncates dirty tail), append next 200000 bytes, pause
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

    // pause() -> deletePart() removes .ogdpart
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

  it("works identically on mobile DataAdapter using writeBinary and appendBinary", async () => {
    Platform.isDesktop = false;
    Platform.isDesktopApp = false;
    Platform.isMobile = true;
    Platform.isMobileApp = true;

    const store = new Map<string, { data: ArrayBuffer; mtime: number }>();
    const dirs = new Set<string>();

    const mockMobileAdapter: DataAdapter = {
      getName: () => "CapacitorAdapter",
      exists: async (p: string) => store.has(p) || dirs.has(p),
      stat: async (p: string) => {
        const entry = store.get(p);
        if (!entry) return null;
        return {
          type: "file",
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
      write: async (p: string, text: string, opts?: DataWriteOptions) => {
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
        opts?: DataWriteOptions
      ) => {
        store.set(p, {
          data: data.slice(0),
          mtime: opts?.mtime ?? Date.now(),
        });
      },
      append: async (p: string, text: string, opts?: DataWriteOptions) => {
        const prev = store.get(p)?.data ?? new ArrayBuffer(0);
        const add = new TextEncoder().encode(text);
        const combined = new Uint8Array(prev.byteLength + add.byteLength);
        combined.set(new Uint8Array(prev), 0);
        combined.set(add, prev.byteLength);
        store.set(p, {
          data: combined.buffer,
          mtime: opts?.mtime ?? store.get(p)?.mtime ?? Date.now(),
        });
      },
      appendBinary: async (
        p: string,
        data: ArrayBuffer,
        opts?: DataWriteOptions
      ) => {
        const existing = store.get(p);
        if (!existing) {
          throw new Error(`Missing target for appendBinary: ${p}`);
        }
        const combined = new Uint8Array(
          existing.data.byteLength + data.byteLength
        );
        combined.set(new Uint8Array(existing.data), 0);
        combined.set(new Uint8Array(data), existing.data.byteLength);
        store.set(p, {
          data: combined.buffer,
          mtime: opts?.mtime ?? existing.mtime,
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
      process: async (p: string, fn: (data: string) => string) => {
        const current = new TextDecoder().decode(store.get(p)!.data);
        const updated = fn(current);
        const bytes = new TextEncoder().encode(updated);
        store.set(p, {
          data: bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength
          ) as ArrayBuffer,
          mtime: Date.now(),
        });
        return updated;
      },
      getResourcePath: (p: string) => p,
      trashSystem: async (p: string) => {
        store.delete(p);
        return true;
      },
      trashLocal: async (p: string) => {
        store.delete(p);
      },
      rmdir: async (p: string) => {
        dirs.delete(p);
      },
      copy: async (oldP: string, newP: string) => {
        const entry = store.get(oldP)!;
        store.set(newP, { data: entry.data.slice(0), mtime: entry.mtime });
      },
    };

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
    await mw1.writeChunk(new Uint8Array([0xff, 0xff]));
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
