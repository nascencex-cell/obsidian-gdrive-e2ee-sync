import { App, FileSystemAdapter, Platform } from "obsidian";
import {
  BeginWriteOptions,
  ChunkFileAdapter,
  LocalFileStat,
  PLUGIN_ID,
  PQC_KEYRING_FILENAME,
  StagedFileWriter,
} from "../types";
import { normalizeVaultPath } from "../utils/pathFilter";

const WEBCRYPTO_HASH_THRESHOLD_BYTES = 32 * 1024 * 1024;
const STREAM_HASH_CHUNK_BYTES = 4 * 1024 * 1024;

interface NodeDirentLike {
  name: string;
  isDirectory(): boolean;
  isFile(): boolean;
  isSymbolicLink(): boolean;
}

interface NodeStatLike {
  mtimeMs: number;
  size: number;
  isFile(): boolean;
  isDirectory(): boolean;
}

interface NodeFileHandleLike {
  read(
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number | null
  ): Promise<{ bytesRead: number }>;
  write(
    buffer: Uint8Array,
    offset?: number,
    length?: number,
    position?: number | null
  ): Promise<{ bytesWritten: number }>;
  truncate(len?: number): Promise<void>;
  close(): Promise<void>;
}

interface NodeFsLike {
  promises: {
    open(path: string, flags: string): Promise<NodeFileHandleLike>;
    stat(path: string): Promise<NodeStatLike>;
    readdir(
      path: string,
      options: { withFileTypes: true }
    ): Promise<NodeDirentLike[]>;
    readFile(path: string): Promise<Uint8Array>;
    mkdir(path: string, options?: { recursive?: boolean }): Promise<string | undefined>;
    rename(oldPath: string, newPath: string): Promise<void>;
    unlink(path: string): Promise<void>;
    utimes(path: string, atime: number, mtime: number): Promise<void>;
  };
}

function getDesktopFs(app: App): NodeFsLike | null {
  if (Platform.isDesktopApp && app.vault.adapter instanceof FileSystemAdapter) {
    // Dynamic desktop-only require guarded strictly by Platform.isDesktopApp
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    return require("fs") as NodeFsLike;
  }
  return null;
}

function assertSafeVaultPath(vaultPath: string): string {
  const norm = normalizeVaultPath(vaultPath);
  if (!norm) {
    throw new Error("Vault path must not be empty");
  }
  const segments = norm.split("/");
  if (segments.includes("..")) {
    throw new Error(`Invalid vault path traversal segment: ${vaultPath}`);
  }
  return norm;
}

function parentDirOf(normPath: string): string {
  const idx = normPath.lastIndexOf("/");
  return idx >= 0 ? normPath.slice(0, idx) : "";
}

function partPathOf(normPath: string): string {
  return `${normPath}.ogdpart`;
}

function isStagingFileName(nameOrPath: string): boolean {
  return (
    nameOrPath.endsWith(".ogdtmp") ||
    nameOrPath.endsWith(".ogdpart") ||
    nameOrPath === PQC_KEYRING_FILENAME ||
    nameOrPath.endsWith(`/${PQC_KEYRING_FILENAME}`)
  );
}

function parseBeginWriteOptions(
  arg?: number | BeginWriteOptions
): { resumable: boolean; resumeOffset: number } {
  if (typeof arg === "object" && arg !== null) {
    const resumable = Boolean(arg.resumable);
    const resumeOffset = arg.resumeOffset ?? 0;
    if (!Number.isFinite(resumeOffset) || resumeOffset < 0) {
      throw new Error(`Invalid resumeOffset: ${resumeOffset}`);
    }
    return { resumable, resumeOffset };
  }
  return { resumable: false, resumeOffset: 0 };
}

function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength
  ) as ArrayBuffer;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/**
 * Pure TypeScript incremental FIPS 180-4 SHA-256 hasher for O(1)-memory
 * streaming of very large files without importing Node's `crypto` module.
 */
export class IncrementalSha256 {
  private readonly h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
  ]);
  private readonly w = new Uint32Array(64);
  private readonly buffer = new Uint8Array(64);
  private bufferLen = 0;
  private totalBytes = 0n;

  update(chunk: Uint8Array): void {
    let offset = 0;
    const len = chunk.byteLength;
    this.totalBytes += BigInt(len);

    if (this.bufferLen > 0) {
      const need = 64 - this.bufferLen;
      if (len < need) {
        this.buffer.set(chunk, this.bufferLen);
        this.bufferLen += len;
        return;
      }
      this.buffer.set(chunk.subarray(0, need), this.bufferLen);
      this.compress(this.buffer, 0);
      this.bufferLen = 0;
      offset = need;
    }

    while (offset + 64 <= len) {
      this.compress(chunk, offset);
      offset += 64;
    }

    if (offset < len) {
      const rem = len - offset;
      this.buffer.set(chunk.subarray(offset), 0);
      this.bufferLen = rem;
    }
  }

  digestHex(): string {
    const padBlock = new Uint8Array(64);
    padBlock.set(this.buffer.subarray(0, this.bufferLen), 0);
    padBlock[this.bufferLen] = 0x80;

    if (this.bufferLen >= 56) {
      this.compress(padBlock, 0);
      padBlock.fill(0);
    }

    const totalBits = this.totalBytes * 8n;
    const hi = Number((totalBits >> 32n) & 0xffffffffn);
    const lo = Number(totalBits & 0xffffffffn);
    const view = new DataView(padBlock.buffer);
    view.setUint32(56, hi, false);
    view.setUint32(60, lo, false);
    this.compress(padBlock, 0);

    let out = "";
    for (let i = 0; i < 8; i++) {
      out += this.h[i].toString(16).padStart(8, "0");
    }
    return out;
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] =
        ((block[p] << 24) |
          (block[p + 1] << 16) |
          (block[p + 2] << 8) |
          block[p + 3]) >>>
        0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 =
        rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    let e = this.h[4];
    let f = this.h[5];
    let g = this.h[6];
    let h = this.h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }
}

async function computeSha256Bytes(bytes: Uint8Array): Promise<string> {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      toExactArrayBuffer(bytes)
    );
    return bytesToHex(new Uint8Array(digest));
  }
  const hasher = new IncrementalSha256();
  hasher.update(bytes);
  return hasher.digestHex();
}

function isEnoent(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ENOENT"
  );
}

/**
 * Cross-platform Obsidian file chunk adapter.
 * - Desktop (`Platform.isDesktopApp && FileSystemAdapter`): uses dynamically
 *   loaded Node `fs.promises.open` for low-memory chunk reads and `.ogdtmp`
 *   atomic staged writes.
 * - Mobile (iOS/Android): falls back to `app.vault.adapter.readBinary` and
 *   `writeBinary` with exact `ArrayBuffer` slicing.
 */
export class ObsidianChunkFileAdapter implements ChunkFileAdapter {
  private readonly app: App;
  private readonly pluginId: string;

  constructor(app: App, pluginId: string = PLUGIN_ID) {
    this.app = app;
    this.pluginId = normalizeVaultPath(pluginId || PLUGIN_ID);
  }

  get isMobile(): boolean {
    return (
      Boolean(Platform.isMobileApp) ||
      !(
        Platform.isDesktopApp &&
        this.app.vault.adapter instanceof FileSystemAdapter
      )
    );
  }

  private resolveDesktopPath(normPath: string): string {
    const adapter = this.app.vault.adapter as FileSystemAdapter;
    const base = adapter.getBasePath().replace(/[\\/]+$/, "");
    if (!normPath) {
      return base;
    }
    const sep = base.includes("\\") ? "\\" : "/";
    const rel = sep === "\\" ? normPath.replace(/\//g, "\\") : normPath;
    return `${base}${sep}${rel}`;
  }

  private shouldSkipInternalDir(normRelPath: string): boolean {
    const selfPluginDir = `.obsidian/plugins/${this.pluginId}`;
    return (
      normRelPath === ".git" ||
      normRelPath.startsWith(".git/") ||
      normRelPath === selfPluginDir ||
      normRelPath.startsWith(`${selfPluginDir}/`)
    );
  }

  async listFiles(): Promise<LocalFileStat[]> {
    const results: LocalFileStat[] = [];
    const fs = getDesktopFs(this.app);

    if (fs) {
      const walkDisk = async (relDir: string): Promise<void> => {
        const absDir = this.resolveDesktopPath(relDir);
        let entries: NodeDirentLike[];
        try {
          entries = await fs.promises.readdir(absDir, { withFileTypes: true });
        } catch (err) {
          if (isEnoent(err)) {
            return;
          }
          throw err;
        }
        for (const entry of entries) {
          if (entry.isSymbolicLink()) {
            continue;
          }
          const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
          if (entry.isDirectory()) {
            if (this.shouldSkipInternalDir(relPath)) {
              continue;
            }
            await walkDisk(relPath);
          } else if (entry.isFile()) {
            if (isStagingFileName(entry.name)) {
              continue;
            }
            try {
              const st = await fs.promises.stat(
                this.resolveDesktopPath(relPath)
              );
              results.push({
                path: relPath,
                mtime: Math.floor(st.mtimeMs),
                size: st.size,
              });
            } catch (err) {
              if (!isEnoent(err)) {
                throw err;
              }
            }
          }
        }
      };

      await walkDisk("");
      results.sort((a, b) => a.path.localeCompare(b.path));
      return results;
    }

    const adapter = this.app.vault.adapter;
    const walkAdapter = async (relDir: string): Promise<void> => {
      const listed = await adapter.list(relDir);
      for (const rawFile of listed.files) {
        const normFile = normalizeVaultPath(rawFile);
        if (
          !normFile ||
          isStagingFileName(normFile) ||
          this.shouldSkipInternalDir(normFile)
        ) {
          continue;
        }
        const st = await adapter.stat(normFile);
        if (st && st.type === "file") {
          results.push({
            path: normFile,
            mtime: Math.floor(st.mtime),
            size: st.size,
          });
        }
      }
      for (const rawFolder of listed.folders) {
        const normFolder = normalizeVaultPath(rawFolder);
        if (!normFolder || this.shouldSkipInternalDir(normFolder)) {
          continue;
        }
        await walkAdapter(normFolder);
      }
    };

    await walkAdapter("");
    results.sort((a, b) => a.path.localeCompare(b.path));
    return results;
  }

  async stat(path: string): Promise<LocalFileStat | null> {
    const norm = assertSafeVaultPath(path);
    const fs = getDesktopFs(this.app);

    if (fs) {
      try {
        const st = await fs.promises.stat(this.resolveDesktopPath(norm));
        if (!st.isFile()) {
          return null;
        }
        return {
          path: norm,
          mtime: Math.floor(st.mtimeMs),
          size: st.size,
        };
      } catch (err) {
        if (isEnoent(err)) {
          return null;
        }
        throw err;
      }
    }

    const st = await this.app.vault.adapter.stat(norm);
    if (!st || st.type !== "file") {
      return null;
    }
    return {
      path: norm,
      mtime: Math.floor(st.mtime),
      size: st.size,
    };
  }

  async readChunk(
    path: string,
    offset: number,
    length: number
  ): Promise<Uint8Array> {
    const norm = assertSafeVaultPath(path);
    if (offset < 0 || length < 0) {
      throw new Error(`Invalid readChunk range: offset=${offset}, length=${length}`);
    }
    if (length === 0) {
      return new Uint8Array(0);
    }

    const fs = getDesktopFs(this.app);
    if (fs) {
      const fullPath = this.resolveDesktopPath(norm);
      const fh = await fs.promises.open(fullPath, "r");
      try {
        const buf = new Uint8Array(length);
        let totalRead = 0;
        while (totalRead < length) {
          const { bytesRead } = await fh.read(
            buf,
            totalRead,
            length - totalRead,
            offset + totalRead
          );
          if (bytesRead === 0) {
            break;
          }
          totalRead += bytesRead;
        }
        if (totalRead === length) {
          return buf;
        }
        return buf.slice(0, totalRead);
      } finally {
        await fh.close();
      }
    }

    const ab = await this.app.vault.adapter.readBinary(norm);
    const start = Math.min(offset, ab.byteLength);
    const end = Math.min(offset + length, ab.byteLength);
    return new Uint8Array(ab.slice(start, end));
  }

  async readAll(path: string): Promise<Uint8Array> {
    const norm = assertSafeVaultPath(path);
    const fs = getDesktopFs(this.app);

    if (fs) {
      const raw = await fs.promises.readFile(this.resolveDesktopPath(norm));
      return new Uint8Array(toExactArrayBuffer(raw));
    }

    const ab = await this.app.vault.adapter.readBinary(norm);
    return new Uint8Array(ab.slice(0));
  }

  async statPart(path: string): Promise<number | null> {
    const norm = assertSafeVaultPath(path);
    const partNorm = partPathOf(norm);
    const fs = getDesktopFs(this.app);

    if (fs) {
      try {
        const st = await fs.promises.stat(this.resolveDesktopPath(partNorm));
        return st.isFile() ? st.size : null;
      } catch (err) {
        if (isEnoent(err)) {
          return null;
        }
        throw err;
      }
    }

    const st = await this.app.vault.adapter.stat(partNorm);
    if (!st || st.type !== "file") {
      return null;
    }
    return st.size;
  }

  async deletePart(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    const partNorm = partPathOf(norm);
    const fs = getDesktopFs(this.app);

    if (fs) {
      try {
        await fs.promises.unlink(this.resolveDesktopPath(partNorm));
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }
      return;
    }

    if (await this.app.vault.adapter.exists(partNorm)) {
      await this.app.vault.adapter.remove(partNorm);
    }
  }

  async beginWrite(
    path: string,
    totalExpectedBytesOrOptions?: number | BeginWriteOptions
  ): Promise<StagedFileWriter> {
    const norm = assertSafeVaultPath(path);
    const { resumable, resumeOffset } = parseBeginWriteOptions(
      totalExpectedBytesOrOptions
    );
    await this.ensureParentFolders(norm);
    const fs = getDesktopFs(this.app);

    if (fs) {
      const fullPath = this.resolveDesktopPath(norm);
      const partNorm = partPathOf(norm);
      const stagePath = resumable
        ? this.resolveDesktopPath(partNorm)
        : `${fullPath}.${Date.now()}-${Math.random().toString(36).slice(2, 10)}.ogdtmp`;

      let fh: NodeFileHandleLike | null = null;
      let writePos = 0;

      if (resumable && resumeOffset > 0) {
        let st: NodeStatLike;
        try {
          st = await fs.promises.stat(stagePath);
        } catch (err) {
          if (isEnoent(err)) {
            throw new Error(
              `Cannot resume write for ${norm}: missing part file ${partNorm}`
            );
          }
          throw err;
        }
        if (!st.isFile() || st.size < resumeOffset) {
          throw new Error(
            `Cannot resume write for ${norm}: part file size ${st.size} is smaller than resumeOffset ${resumeOffset}`
          );
        }
        fh = await fs.promises.open(stagePath, "r+");
        try {
          if (st.size !== resumeOffset) {
            await fh.truncate(resumeOffset);
          }
        } catch (err) {
          await fh.close().catch(() => {});
          throw err;
        }
        writePos = resumeOffset;
      } else {
        fh = await fs.promises.open(stagePath, "w");
        writePos = 0;
      }

      let finished = false;

      const abortImpl = async (): Promise<void> => {
        if (finished) {
          return;
        }
        finished = true;
        if (fh) {
          await fh.close().catch(() => {});
          fh = null;
        }
        await fs.promises.unlink(stagePath).catch(() => {});
      };

      return {
        writeChunk: async (chunk: Uint8Array): Promise<void> => {
          if (finished || !fh) {
            throw new Error(`Writer already closed for ${norm}`);
          }
          let written = 0;
          while (written < chunk.byteLength) {
            const { bytesWritten } = await fh.write(
              chunk,
              written,
              chunk.byteLength - written,
              writePos
            );
            if (bytesWritten <= 0) {
              throw new Error(`Short write while writing ${norm}`);
            }
            written += bytesWritten;
            writePos += bytesWritten;
          }
        },
        commit: async (mtime?: number): Promise<void> => {
          if (finished) {
            return;
          }
          finished = true;
          try {
            if (fh) {
              await fh.close();
              fh = null;
            }
            if (mtime !== undefined && Number.isFinite(mtime)) {
              const sec = mtime / 1000;
              await fs.promises.utimes(stagePath, sec, sec).catch(() => {});
            }
            try {
              await fs.promises.rename(stagePath, fullPath);
            } catch (renameErr) {
              // On Windows, replacing an existing file can occasionally hit EPERM/EEXIST
              await fs.promises.unlink(fullPath).catch(() => {});
              await fs.promises.rename(stagePath, fullPath).catch(() => {
                throw renameErr;
              });
            }
          } catch (err) {
            if (!resumable) {
              await fs.promises.unlink(stagePath).catch(() => {});
            }
            throw err;
          }
        },
        abort: abortImpl,
        pause: async (): Promise<void> => {
          if (!resumable) {
            await abortImpl();
            return;
          }
          if (finished) {
            return;
          }
          finished = true;
          if (fh) {
            await fh.close();
            fh = null;
          }
        },
      };
    }

    const partNorm = partPathOf(norm);
    const chunks: Uint8Array[] = [];
    let totalLen = 0;

    if (resumable && resumeOffset > 0) {
      const st = await this.app.vault.adapter.stat(partNorm);
      if (!st || st.type !== "file" || st.size < resumeOffset) {
        throw new Error(
          `Cannot resume write for ${norm}: part file size ${st?.size ?? 0} is smaller than resumeOffset ${resumeOffset}`
        );
      }
      const existingAb = await this.app.vault.adapter.readBinary(partNorm);
      if (existingAb.byteLength < resumeOffset) {
        throw new Error(
          `Cannot resume write for ${norm}: part file bytes ${existingAb.byteLength} < resumeOffset ${resumeOffset}`
        );
      }
      const prefix = new Uint8Array(existingAb.slice(0, resumeOffset));
      chunks.push(prefix);
      totalLen = prefix.byteLength;
    }

    let finished = false;

    const combine = (): Uint8Array => {
      const combined = new Uint8Array(totalLen);
      let offset = 0;
      for (const part of chunks) {
        combined.set(part, offset);
        offset += part.byteLength;
      }
      chunks.length = 0;
      return combined;
    };

    const abortImpl = async (): Promise<void> => {
      if (finished) {
        return;
      }
      finished = true;
      chunks.length = 0;
      totalLen = 0;
      if (resumable) {
        await this.deletePart(norm);
      }
    };

    return {
      writeChunk: async (chunk: Uint8Array): Promise<void> => {
        if (finished) {
          throw new Error(`Writer already closed for ${norm}`);
        }
        const copy = new Uint8Array(chunk.byteLength);
        copy.set(chunk);
        chunks.push(copy);
        totalLen += copy.byteLength;
      },
      commit: async (mtime?: number): Promise<void> => {
        if (finished) {
          return;
        }
        finished = true;
        const combined = combine();
        await this.app.vault.adapter.writeBinary(
          norm,
          toExactArrayBuffer(combined),
          mtime !== undefined && Number.isFinite(mtime) ? { mtime } : undefined
        );
        if (resumable) {
          await this.deletePart(norm);
        }
      },
      abort: abortImpl,
      pause: async (): Promise<void> => {
        if (!resumable) {
          await abortImpl();
          return;
        }
        if (finished) {
          return;
        }
        finished = true;
        const combined = combine();
        await this.app.vault.adapter.writeBinary(
          partNorm,
          toExactArrayBuffer(combined)
        );
      },
    };
  }

  async deleteFile(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    const fs = getDesktopFs(this.app);

    if (fs) {
      try {
        await fs.promises.unlink(this.resolveDesktopPath(norm));
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }
      return;
    }

    if (await this.app.vault.adapter.exists(norm)) {
      await this.app.vault.adapter.remove(norm);
    }
  }

  async renameFile(oldPath: string, newPath: string): Promise<void> {
    const oldNorm = assertSafeVaultPath(oldPath);
    const newNorm = assertSafeVaultPath(newPath);
    await this.ensureParentFolders(newNorm);

    const fs = getDesktopFs(this.app);
    if (fs) {
      await fs.promises.rename(
        this.resolveDesktopPath(oldNorm),
        this.resolveDesktopPath(newNorm)
      );
      return;
    }

    await this.app.vault.adapter.rename(oldNorm, newNorm);
  }

  async ensureParentFolders(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    const parent = parentDirOf(norm);
    if (!parent) {
      return;
    }

    const fs = getDesktopFs(this.app);
    if (fs) {
      await fs.promises.mkdir(this.resolveDesktopPath(parent), {
        recursive: true,
      });
      return;
    }

    const parts = parent.split("/");
    let current = "";
    for (const part of parts) {
      current = current ? `${current}/${part}` : part;
      if (!(await this.app.vault.adapter.exists(current))) {
        await this.app.vault.adapter.mkdir(current);
      }
    }
  }

  async computeSha256Hex(path: string): Promise<string> {
    const norm = assertSafeVaultPath(path);
    const st = await this.stat(norm);
    if (!st) {
      throw new Error(`Cannot compute SHA-256 for missing file: ${norm}`);
    }

    if (st.size <= WEBCRYPTO_HASH_THRESHOLD_BYTES) {
      const bytes = await this.readAll(norm);
      return computeSha256Bytes(bytes);
    }

    const hasher = new IncrementalSha256();
    let offset = 0;
    while (offset < st.size) {
      const len = Math.min(STREAM_HASH_CHUNK_BYTES, st.size - offset);
      const chunk = await this.readChunk(norm, offset, len);
      if (chunk.byteLength === 0) {
        break;
      }
      hasher.update(chunk);
      offset += chunk.byteLength;
    }
    return hasher.digestHex();
  }
}

interface InMemoryEntry {
  bytes: Uint8Array;
  mtime: number;
}

/**
 * Pure in-memory ChunkFileAdapter for fast, deterministic multi-device tests.
 */
export class InMemoryChunkFileAdapter implements ChunkFileAdapter {
  readonly isMobile: boolean;
  private readonly files = new Map<string, InMemoryEntry>();
  private readonly encoder = new TextEncoder();

  constructor(options?: { isMobile?: boolean }) {
    this.isMobile = Boolean(options?.isMobile);
  }

  seedFile(
    path: string,
    bytes: Uint8Array | string,
    mtime: number = Date.now()
  ): void {
    const norm = assertSafeVaultPath(path);
    const data =
      typeof bytes === "string"
        ? this.encoder.encode(bytes)
        : new Uint8Array(bytes);
    this.files.set(norm, {
      bytes: data,
      mtime: Math.floor(mtime),
    });
  }

  getRawFile(path: string): { bytes: Uint8Array; mtime: number } | undefined {
    const norm = assertSafeVaultPath(path);
    const entry = this.files.get(norm);
    if (!entry) {
      return undefined;
    }
    return {
      bytes: new Uint8Array(entry.bytes),
      mtime: entry.mtime,
    };
  }

  async listFiles(): Promise<LocalFileStat[]> {
    const list: LocalFileStat[] = [];
    for (const [path, entry] of this.files.entries()) {
      if (isStagingFileName(path)) {
        continue;
      }
      list.push({
        path,
        mtime: entry.mtime,
        size: entry.bytes.byteLength,
      });
    }
    list.sort((a, b) => a.path.localeCompare(b.path));
    return list;
  }

  async stat(path: string): Promise<LocalFileStat | null> {
    const norm = assertSafeVaultPath(path);
    const entry = this.files.get(norm);
    if (!entry) {
      return null;
    }
    return {
      path: norm,
      mtime: entry.mtime,
      size: entry.bytes.byteLength,
    };
  }

  async readChunk(
    path: string,
    offset: number,
    length: number
  ): Promise<Uint8Array> {
    const norm = assertSafeVaultPath(path);
    if (offset < 0 || length < 0) {
      throw new Error(`Invalid readChunk range: offset=${offset}, length=${length}`);
    }
    const entry = this.files.get(norm);
    if (!entry) {
      throw new Error(`File not found: ${norm}`);
    }
    if (length === 0 || offset >= entry.bytes.byteLength) {
      return new Uint8Array(0);
    }
    const end = Math.min(offset + length, entry.bytes.byteLength);
    return entry.bytes.slice(offset, end);
  }

  async readAll(path: string): Promise<Uint8Array> {
    const norm = assertSafeVaultPath(path);
    const entry = this.files.get(norm);
    if (!entry) {
      throw new Error(`File not found: ${norm}`);
    }
    return new Uint8Array(entry.bytes);
  }

  async statPart(path: string): Promise<number | null> {
    const norm = assertSafeVaultPath(path);
    const entry = this.files.get(partPathOf(norm));
    return entry ? entry.bytes.byteLength : null;
  }

  async deletePart(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    this.files.delete(partPathOf(norm));
  }

  async beginWrite(
    path: string,
    totalExpectedBytesOrOptions?: number | BeginWriteOptions
  ): Promise<StagedFileWriter> {
    const norm = assertSafeVaultPath(path);
    const { resumable, resumeOffset } = parseBeginWriteOptions(
      totalExpectedBytesOrOptions
    );
    const partNorm = partPathOf(norm);
    const chunks: Uint8Array[] = [];
    let totalLen = 0;

    if (resumable && resumeOffset > 0) {
      const existing = this.files.get(partNorm);
      if (!existing || existing.bytes.byteLength < resumeOffset) {
        throw new Error(
          `Cannot resume write for ${norm}: part file size ${existing?.bytes.byteLength ?? 0} is smaller than resumeOffset ${resumeOffset}`
        );
      }
      const prefix = existing.bytes.slice(0, resumeOffset);
      chunks.push(prefix);
      totalLen = prefix.byteLength;
    }

    let finished = false;

    const combine = (): Uint8Array => {
      const combined = new Uint8Array(totalLen);
      let offset = 0;
      for (const part of chunks) {
        combined.set(part, offset);
        offset += part.byteLength;
      }
      chunks.length = 0;
      return combined;
    };

    const abortImpl = async (): Promise<void> => {
      if (finished) {
        return;
      }
      finished = true;
      chunks.length = 0;
      totalLen = 0;
      if (resumable) {
        this.files.delete(partNorm);
      }
    };

    return {
      writeChunk: async (chunk: Uint8Array): Promise<void> => {
        if (finished) {
          throw new Error(`Writer already closed for ${norm}`);
        }
        const copy = new Uint8Array(chunk.byteLength);
        copy.set(chunk);
        chunks.push(copy);
        totalLen += copy.byteLength;
      },
      commit: async (mtime?: number): Promise<void> => {
        if (finished) {
          return;
        }
        finished = true;
        const combined = combine();
        this.files.set(norm, {
          bytes: combined,
          mtime:
            mtime !== undefined && Number.isFinite(mtime)
              ? Math.floor(mtime)
              : Date.now(),
        });
        if (resumable) {
          this.files.delete(partNorm);
        }
      },
      abort: abortImpl,
      pause: async (): Promise<void> => {
        if (!resumable) {
          await abortImpl();
          return;
        }
        if (finished) {
          return;
        }
        finished = true;
        const combined = combine();
        this.files.set(partNorm, {
          bytes: combined,
          mtime: Date.now(),
        });
      },
    };
  }

  async deleteFile(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    this.files.delete(norm);
  }

  async renameFile(oldPath: string, newPath: string): Promise<void> {
    const oldNorm = assertSafeVaultPath(oldPath);
    const newNorm = assertSafeVaultPath(newPath);
    const entry = this.files.get(oldNorm);
    if (!entry) {
      throw new Error(`File not found: ${oldNorm}`);
    }
    this.files.delete(oldNorm);
    this.files.set(newNorm, entry);
  }

  async ensureParentFolders(_path: string): Promise<void> {
    // Directories are implicit in the in-memory map
  }

  async computeSha256Hex(path: string): Promise<string> {
    const norm = assertSafeVaultPath(path);
    const entry = this.files.get(norm);
    if (!entry) {
      throw new Error(`File not found: ${norm}`);
    }
    return computeSha256Bytes(entry.bytes);
  }
}
