import { App, DataAdapter, Platform } from "obsidian";
import {
  BeginWriteOptions,
  ChunkFileAdapter,
  LEGACY_PLUGIN_ID,
  LocalFileStat,
  PLUGIN_ID,
  PQC_KEYRING_FILENAME,
  StagedFileWriter,
} from "../types";
import { normalizeVaultPath } from "../utils/pathFilter";

const WEBCRYPTO_HASH_THRESHOLD_BYTES = 32 * 1024 * 1024;
const STREAM_HASH_CHUNK_BYTES = 4 * 1024 * 1024;

interface ActiveReadCache {
  path: string;
  mtime: number;
  size: number;
  data: ArrayBuffer;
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

function randomStagingToken(): string {
  if (typeof window !== "undefined" && window.crypto?.getRandomValues) {
    const bytes = new Uint8Array(4);
    window.crypto.getRandomValues(bytes);
    return bytesToHex(bytes);
  }
  return Math.random().toString(36).slice(2, 10);
}

async function removeIfExists(
  adapter: DataAdapter,
  normPath: string
): Promise<void> {
  try {
    if (await adapter.exists(normPath)) {
      await adapter.remove(normPath);
    }
  } catch {
    // Best-effort cleanup of staging file
  }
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
  if (typeof window !== "undefined" && window.crypto?.subtle) {
    const digest = await window.crypto.subtle.digest(
      "SHA-256",
      toExactArrayBuffer(bytes)
    );
    return bytesToHex(new Uint8Array(digest));
  }
  const hasher = new IncrementalSha256();
  hasher.update(bytes);
  return hasher.digestHex();
}

/**
 * Cross-platform Obsidian file chunk adapter built exclusively on Obsidian's
 * `Vault#adapter` (`DataAdapter`), using `appendBinary` for streaming staged
 * `.ogdtmp` / `.ogdpart` writes and a single-active-file slice cache keyed by
 * `(normalizedPath, mtime, size)` for fast multi-chunk upload reads.
 */
export class ObsidianChunkFileAdapter implements ChunkFileAdapter {
  private readonly app: App;
  private readonly pluginId: string;
  private activeReadCache: ActiveReadCache | null = null;

  constructor(app: App, pluginId: string = PLUGIN_ID) {
    this.app = app;
    this.pluginId = normalizeVaultPath(pluginId || PLUGIN_ID);
  }

  get isMobile(): boolean {
    return (
      Boolean(Platform.isMobileApp || Platform.isMobile) ||
      !(Platform.isDesktopApp || Platform.isDesktop)
    );
  }

  clearReadCache(): void {
    this.activeReadCache = null;
  }

  private invalidateReadCacheFor(normPath: string): void {
    if (this.activeReadCache && this.activeReadCache.path === normPath) {
      this.activeReadCache = null;
    }
  }

  private getNormalizedConfigDir(): string {
    return normalizeVaultPath(this.app.vault.configDir || "");
  }

  private shouldSkipInternalDir(normRelPath: string): boolean {
    if (normRelPath === ".git" || normRelPath.startsWith(".git/")) {
      return true;
    }

    const configDir = this.getNormalizedConfigDir();
    const pluginIds =
      this.pluginId === LEGACY_PLUGIN_ID
        ? [this.pluginId]
        : [this.pluginId, LEGACY_PLUGIN_ID];

    if (configDir) {
      for (const id of pluginIds) {
        const pluginDir = `${configDir}/plugins/${id}`;
        if (normRelPath === pluginDir || normRelPath.startsWith(`${pluginDir}/`)) {
          return true;
        }
      }
      return false;
    }

    const segments = normRelPath.split("/");
    return (
      segments.length >= 3 &&
      segments[0].startsWith(".") &&
      segments[0].length > 1 &&
      segments[1] === "plugins" &&
      pluginIds.includes(segments[2])
    );
  }

  async listFiles(): Promise<LocalFileStat[]> {
    this.clearReadCache();
    const results: LocalFileStat[] = [];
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

  private async loadCachedBinary(norm: string): Promise<ArrayBuffer> {
    if (this.activeReadCache && this.activeReadCache.path !== norm) {
      this.activeReadCache = null;
    }

    const st = await this.app.vault.adapter.stat(norm);
    if (!st || st.type !== "file") {
      this.invalidateReadCacheFor(norm);
      throw new Error(`File not found: ${norm}`);
    }

    const mtime = Math.floor(st.mtime);
    const size = st.size;

    if (
      this.activeReadCache &&
      this.activeReadCache.path === norm &&
      this.activeReadCache.mtime === mtime &&
      this.activeReadCache.size === size
    ) {
      return this.activeReadCache.data;
    }

    this.activeReadCache = null;
    const ab = await this.app.vault.adapter.readBinary(norm);
    this.activeReadCache = {
      path: norm,
      mtime,
      size,
      data: ab,
    };
    return ab;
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

    const ab = await this.loadCachedBinary(norm);
    if (offset >= ab.byteLength) {
      return new Uint8Array(0);
    }
    const end = Math.min(offset + length, ab.byteLength);
    return new Uint8Array(ab.slice(offset, end));
  }

  async readSlice(
    path: string,
    offset: number,
    length: number
  ): Promise<Uint8Array> {
    return this.readChunk(path, offset, length);
  }

  async readAll(path: string): Promise<Uint8Array> {
    const norm = assertSafeVaultPath(path);
    const ab = await this.app.vault.adapter.readBinary(norm);
    return new Uint8Array(ab.slice(0));
  }

  async statPart(path: string): Promise<number | null> {
    const norm = assertSafeVaultPath(path);
    const partNorm = partPathOf(norm);
    const st = await this.app.vault.adapter.stat(partNorm);
    if (!st || st.type !== "file") {
      return null;
    }
    return st.size;
  }

  async deletePart(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    const partNorm = partPathOf(norm);
    await removeIfExists(this.app.vault.adapter, partNorm);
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

    const adapter = this.app.vault.adapter;
    const stageNorm = resumable
      ? partPathOf(norm)
      : `${norm}.${Date.now()}-${randomStagingToken()}.ogdtmp`;

    let stageInitialized = false;

    if (resumable && resumeOffset > 0) {
      const st = await adapter.stat(stageNorm);
      if (!st || st.type !== "file" || st.size < resumeOffset) {
        throw new Error(
          `Cannot resume write for ${norm}: part file size ${st?.size ?? 0} is smaller than resumeOffset ${resumeOffset}`
        );
      }
      if (st.size > resumeOffset) {
        const existingAb = await adapter.readBinary(stageNorm);
        if (existingAb.byteLength < resumeOffset) {
          throw new Error(
            `Cannot resume write for ${norm}: part file bytes ${existingAb.byteLength} < resumeOffset ${resumeOffset}`
          );
        }
        await adapter.writeBinary(stageNorm, existingAb.slice(0, resumeOffset));
      }
      stageInitialized = true;
    }

    let finished = false;

    const abortImpl = async (): Promise<void> => {
      if (finished) {
        return;
      }
      finished = true;
      await removeIfExists(adapter, stageNorm);
    };

    return {
      writeChunk: async (chunk: Uint8Array): Promise<void> => {
        if (finished) {
          throw new Error(`Writer already closed for ${norm}`);
        }
        if (!stageInitialized) {
          await adapter.writeBinary(stageNorm, toExactArrayBuffer(chunk));
          stageInitialized = true;
        } else if (chunk.byteLength > 0) {
          await adapter.appendBinary(stageNorm, toExactArrayBuffer(chunk));
        }
      },
      commit: async (mtime?: number): Promise<void> => {
        if (finished) {
          return;
        }
        finished = true;
        this.invalidateReadCacheFor(norm);

        const writeOpts =
          mtime !== undefined && Number.isFinite(mtime)
            ? { mtime: Math.floor(mtime) }
            : undefined;

        try {
          if (!stageInitialized) {
            await adapter.writeBinary(stageNorm, new ArrayBuffer(0), writeOpts);
            stageInitialized = true;
          } else if (writeOpts) {
            await adapter.appendBinary(stageNorm, new ArrayBuffer(0), writeOpts);
          }

          if (await adapter.exists(norm)) {
            await adapter.remove(norm);
          }
          await adapter.rename(stageNorm, norm);
        } catch (err) {
          if (!resumable) {
            await removeIfExists(adapter, stageNorm);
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
        if (!stageInitialized) {
          await adapter.writeBinary(stageNorm, new ArrayBuffer(0));
          stageInitialized = true;
        }
      },
    };
  }

  async deleteFile(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    this.invalidateReadCacheFor(norm);
    await removeIfExists(this.app.vault.adapter, norm);
  }

  async renameFile(oldPath: string, newPath: string): Promise<void> {
    const oldNorm = assertSafeVaultPath(oldPath);
    const newNorm = assertSafeVaultPath(newPath);
    if (oldNorm === newNorm) {
      return;
    }
    this.invalidateReadCacheFor(oldNorm);
    this.invalidateReadCacheFor(newNorm);
    await this.ensureParentFolders(newNorm);
    if (await this.app.vault.adapter.exists(newNorm)) {
      await this.app.vault.adapter.remove(newNorm);
    }
    await this.app.vault.adapter.rename(oldNorm, newNorm);
  }

  async ensureParentFolders(path: string): Promise<void> {
    const norm = assertSafeVaultPath(path);
    const parent = parentDirOf(norm);
    if (!parent) {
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

  async ensureParentFolders(path: string): Promise<void> {
    assertSafeVaultPath(path);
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
