import {
  DRIVE_CHUNK_ALIGNMENT,
  DecodedFileContext,
  EncodedFileContext,
  EncryptionMode,
  PayloadCodec,
} from "../types";
import { decryptVaultPath, encryptVaultPath } from "./filenameCrypto";

export const OGDV1_HEADER_BYTES = 64;
export const GCM_TAG_BYTES = 16;

const OGDV1_MAGIC = new Uint8Array([0x4f, 0x47, 0x44, 0x56, 0x31, 0x00]); // "OGDV1\0"
const OGDV1_VERSION = 0x01;
const OGDV1_FLAGS = 0x00;
const FILE_SALT_BYTES = 16;
const IV_PREFIX_BYTES = 8;
const GCM_IV_BYTES = 12;
const VAULT_SALT_BYTES = 16;
const PBKDF2_ITERATIONS = 210_000;

const textEncoder = new TextEncoder();

const HKDF_INFO_FN_SIV = textEncoder.encode("OGDV1-FN-SIV");
const HKDF_INFO_FN_AES = textEncoder.encode("OGDV1-FN-AES");
const HKDF_INFO_KEYCHECK_KEY = textEncoder.encode("OGDV1-KEYCHECK-KEY");
const HKDF_INFO_FILE_AES = textEncoder.encode("OGDV1-FILE-AES");
const KEYCHECK_MESSAGE = textEncoder.encode("OGDV1-KEYCHECK");

const B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const B64_LOOKUP = ((): Int16Array => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    table[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

export interface DerivedVaultKeys {
  masterBits: Uint8Array;
  filenameSivKey: CryptoKey;
  filenameAesKey: CryptoKey;
  keyCheckKey: CryptoKey;
}

function getWebCrypto(): Crypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    throw new Error("WebCrypto API (globalThis.crypto.subtle) is unavailable.");
  }
  return cryptoObj;
}

function toExactArrayBuffer(u8: Uint8Array): ArrayBuffer {
  if (u8.buffer instanceof ArrayBuffer) {
    return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  }
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy.buffer;
}

function normalizePathSlashes(input: string): string {
  return input
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

function assertValidChunkSize(chunkSizeBytes: number): void {
  if (
    !Number.isSafeInteger(chunkSizeBytes) ||
    chunkSizeBytes < DRIVE_CHUNK_ALIGNMENT ||
    chunkSizeBytes % DRIVE_CHUNK_ALIGNMENT !== 0
  ) {
    throw new Error(
      `Invalid chunkSizeBytes (${chunkSizeBytes}): must be >= ${DRIVE_CHUNK_ALIGNMENT} and divisible by ${DRIVE_CHUNK_ALIGNMENT}.`,
    );
  }
}

function assertNonNegativeSafeInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid ${label}: expected non-negative safe integer, got ${value}.`);
  }
}

function assertValidFrameIndex(frameIndex: number): void {
  if (!Number.isInteger(frameIndex) || frameIndex < 0 || frameIndex > 0xffffffff) {
    throw new Error(`Invalid frameIndex (${frameIndex}): expected uint32.`);
  }
}

export function uint8ToBase64(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  if (len === 0) {
    return "";
  }
  const chunks: string[] = [];
  const tripletsPerChunk = 8192; // 24,576 bytes per chunk
  let i = 0;

  while (i < len) {
    const end = Math.min(len, i + tripletsPerChunk * 3);
    let out = "";

    for (; i + 2 < end; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out +=
        B64_ALPHABET[(n >>> 18) & 63] +
        B64_ALPHABET[(n >>> 12) & 63] +
        B64_ALPHABET[(n >>> 6) & 63] +
        B64_ALPHABET[n & 63];
    }

    if (i < end && end === len) {
      const rem = len - i;
      if (rem === 1) {
        const n = bytes[i] << 16;
        out +=
          B64_ALPHABET[(n >>> 18) & 63] +
          B64_ALPHABET[(n >>> 12) & 63] +
          "==";
        i += 1;
      } else if (rem === 2) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out +=
          B64_ALPHABET[(n >>> 18) & 63] +
          B64_ALPHABET[(n >>> 12) & 63] +
          B64_ALPHABET[(n >>> 6) & 63] +
          "=";
        i += 2;
      }
    }

    chunks.push(out);
  }

  return chunks.join("");
}

export function base64ToUint8(b64: string): Uint8Array {
  const cleaned = b64.replace(/[\r\n\t ]+/g, "");
  const len = cleaned.length;
  if (len === 0) {
    return new Uint8Array(0);
  }
  if (len % 4 !== 0) {
    throw new Error("Invalid base64 string length.");
  }

  let padding = 0;
  if (cleaned.charCodeAt(len - 1) === 61) {
    padding++;
    if (cleaned.charCodeAt(len - 2) === 61) {
      padding++;
    }
  }

  const outLen = (len / 4) * 3 - padding;
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < len; i += 4) {
    const isLast = i + 4 === len;
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    const c3 = cleaned.charCodeAt(i + 3);

    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    if (v0 < 0 || v1 < 0) {
      throw new Error("Invalid base64 character.");
    }

    const v2 = isLast && padding === 2 ? 0 : c2 < 128 ? B64_LOOKUP[c2] : -1;
    const v3 = isLast && padding >= 1 ? 0 : c3 < 128 ? B64_LOOKUP[c3] : -1;
    if (v2 < 0 || v3 < 0) {
      throw new Error("Invalid base64 character.");
    }

    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (n >>> 16) & 0xff;
    if (outIdx < outLen) {
      out[outIdx++] = (n >>> 8) & 0xff;
    }
    if (outIdx < outLen) {
      out[outIdx++] = n & 0xff;
    }
  }

  return out;
}

export function uint8ToBase64Url(bytes: Uint8Array): string {
  return uint8ToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function base64UrlToUint8(b64url: string): Uint8Array {
  const cleaned = b64url.replace(/[\r\n\t ]+/g, "");
  if (cleaned.length === 0) {
    return new Uint8Array(0);
  }
  if (/[^A-Za-z0-9\-_=]/.test(cleaned)) {
    throw new Error("Invalid base64url character.");
  }
  const unpadded = cleaned.replace(/=+$/, "");
  const mod = unpadded.length % 4;
  if (mod === 1) {
    throw new Error("Invalid base64url string length.");
  }
  const standard =
    unpadded.replace(/-/g, "+").replace(/_/g, "/") +
    (mod === 0 ? "" : "=".repeat(4 - mod));
  return base64ToUint8(standard);
}

export function generateVaultSaltBase64(): string {
  const salt = new Uint8Array(VAULT_SALT_BYTES);
  getWebCrypto().getRandomValues(salt);
  return uint8ToBase64(salt);
}

export async function deriveVaultKeys(
  passphrase: string,
  vaultSaltBase64: string,
): Promise<DerivedVaultKeys> {
  if (!passphrase) {
    throw new Error("Passphrase must not be empty.");
  }

  const saltBytes = base64ToUint8(vaultSaltBase64);
  if (saltBytes.byteLength === 0) {
    throw new Error("Vault salt must not be empty.");
  }

  const { subtle } = getWebCrypto();
  const passphraseBytes = textEncoder.encode(passphrase);

  const pbkdf2Key = await subtle.importKey(
    "raw",
    toExactArrayBuffer(passphraseBytes),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );

  const masterBuf = await subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: toExactArrayBuffer(saltBytes),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    pbkdf2Key,
    256,
  );
  const masterBits = new Uint8Array(masterBuf);

  const hkdfBaseKey = await subtle.importKey(
    "raw",
    toExactArrayBuffer(masterBits),
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );

  const saltArrayBuffer = toExactArrayBuffer(saltBytes);

  const [filenameSivKey, filenameAesKey, keyCheckKey] = await Promise.all([
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltArrayBuffer,
        info: toExactArrayBuffer(HKDF_INFO_FN_SIV),
      },
      hkdfBaseKey,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      false,
      ["sign", "verify"],
    ),
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltArrayBuffer,
        info: toExactArrayBuffer(HKDF_INFO_FN_AES),
      },
      hkdfBaseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltArrayBuffer,
        info: toExactArrayBuffer(HKDF_INFO_KEYCHECK_KEY),
      },
      hkdfBaseKey,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      false,
      ["sign", "verify"],
    ),
  ]);

  return {
    masterBits,
    filenameSivKey,
    filenameAesKey,
    keyCheckKey,
  };
}

export async function computeKeyCheckHex16(
  keys: DerivedVaultKeys,
): Promise<string> {
  const { subtle } = getWebCrypto();
  const macBuf = await subtle.sign(
    "HMAC",
    keys.keyCheckKey,
    toExactArrayBuffer(KEYCHECK_MESSAGE),
  );
  const macBytes = new Uint8Array(macBuf);
  let hex = "";
  for (let i = 0; i < 8; i++) {
    hex += macBytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function createPlaintextCodec(): PayloadCodec {
  const mode: EncryptionMode = "plain";

  return {
    mode,
    encryptFilenames: false,

    computeEncodedSize(plaintextSize: number, chunkSizeBytes: number): number {
      assertNonNegativeSafeInt(plaintextSize, "plaintextSize");
      if (!Number.isSafeInteger(chunkSizeBytes) || chunkSizeBytes <= 0) {
        throw new Error(`Invalid chunkSizeBytes (${chunkSizeBytes}): must be a positive integer.`);
      }
      return plaintextSize;
    },

    getPlaintextChunkLength(frameIndex: number, chunkSizeBytes: number): number {
      assertValidFrameIndex(frameIndex);
      if (!Number.isSafeInteger(chunkSizeBytes) || chunkSizeBytes <= 0) {
        throw new Error(`Invalid chunkSizeBytes (${chunkSizeBytes}): must be a positive integer.`);
      }
      return chunkSizeBytes;
    },

    async encodeFrame(
      plaintextChunk: Uint8Array,
      frameIndex: number,
      _isFinal: boolean,
      totalPlaintextSize: number,
      fileContext?: EncodedFileContext,
    ): Promise<{ frame: Uint8Array; context: EncodedFileContext }> {
      assertValidFrameIndex(frameIndex);
      assertNonNegativeSafeInt(totalPlaintextSize, "totalPlaintextSize");
      const frame = plaintextChunk.slice();
      const context: EncodedFileContext = fileContext
        ? {
            fileSalt: fileContext.fileSalt.slice(),
            ivPrefix: fileContext.ivPrefix.slice(),
            totalPlaintextSize,
          }
        : {
            fileSalt: new Uint8Array(0),
            ivPrefix: new Uint8Array(0),
            totalPlaintextSize,
          };
      return { frame, context };
    },

    async decodeFrame(
      encodedChunk: Uint8Array,
      frameIndex: number,
      _isFinal: boolean,
      fileContext?: DecodedFileContext,
    ): Promise<{ plaintext: Uint8Array; context: DecodedFileContext }> {
      assertValidFrameIndex(frameIndex);
      const plaintext = encodedChunk.slice();
      const context: DecodedFileContext = fileContext
        ? {
            fileSalt: fileContext.fileSalt.slice(),
            ivPrefix: fileContext.ivPrefix.slice(),
            totalPlaintextSize: fileContext.totalPlaintextSize,
          }
        : {
            fileSalt: new Uint8Array(0),
            ivPrefix: new Uint8Array(0),
            totalPlaintextSize: encodedChunk.byteLength,
          };
      return { plaintext, context };
    },

    async encodePath(vaultPath: string): Promise<string> {
      return normalizePathSlashes(vaultPath);
    },

    async decodePath(remotePath: string): Promise<string> {
      return normalizePathSlashes(remotePath);
    },
  };
}

function buildFrame0Header(
  fileSalt: Uint8Array,
  ivPrefix: Uint8Array,
  totalPlaintextSize: number,
): Uint8Array {
  if (fileSalt.byteLength !== FILE_SALT_BYTES) {
    throw new Error(`Invalid fileSalt length: expected ${FILE_SALT_BYTES}, got ${fileSalt.byteLength}.`);
  }
  if (ivPrefix.byteLength !== IV_PREFIX_BYTES) {
    throw new Error(`Invalid ivPrefix length: expected ${IV_PREFIX_BYTES}, got ${ivPrefix.byteLength}.`);
  }
  assertNonNegativeSafeInt(totalPlaintextSize, "totalPlaintextSize");

  const header = new Uint8Array(OGDV1_HEADER_BYTES); // zero-initialized (bytes 40..63 are 0x00)
  header.set(OGDV1_MAGIC, 0); // bytes 0..5
  header[6] = OGDV1_VERSION; // byte 6
  header[7] = OGDV1_FLAGS; // byte 7
  header.set(fileSalt, 8); // bytes 8..23
  header.set(ivPrefix, 24); // bytes 24..31

  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  view.setBigUint64(32, BigInt(totalPlaintextSize), false); // bytes 32..39 (BigUint64BE)

  return header;
}

function parseFrame0Header(header: Uint8Array): DecodedFileContext {
  if (header.byteLength !== OGDV1_HEADER_BYTES) {
    throw new Error(`Invalid OGDV1 header size: expected ${OGDV1_HEADER_BYTES}, got ${header.byteLength}.`);
  }

  for (let i = 0; i < OGDV1_MAGIC.byteLength; i++) {
    if (header[i] !== OGDV1_MAGIC[i]) {
      throw new Error("Invalid OGDV1 header magic.");
    }
  }

  if (header[6] !== OGDV1_VERSION) {
    throw new Error(`Unsupported OGDV1 version: ${header[6]}.`);
  }

  if (header[7] !== OGDV1_FLAGS) {
    throw new Error(`Unsupported OGDV1 flags: ${header[7]}.`);
  }

  for (let i = 40; i < OGDV1_HEADER_BYTES; i++) {
    if (header[i] !== 0) {
      throw new Error("Corrupted OGDV1 header: non-zero reserved bytes.");
    }
  }

  const fileSalt = header.slice(8, 24);
  const ivPrefix = header.slice(24, 32);
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const sizeBigInt = view.getBigUint64(32, false);
  if (sizeBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("OGDV1 totalPlaintextSize exceeds safe integer range.");
  }

  return {
    fileSalt,
    ivPrefix,
    totalPlaintextSize: Number(sizeBigInt),
  };
}

function buildFrameIv(ivPrefix: Uint8Array, frameIndex: number): Uint8Array {
  if (ivPrefix.byteLength !== IV_PREFIX_BYTES) {
    throw new Error(`Invalid ivPrefix length: expected ${IV_PREFIX_BYTES}, got ${ivPrefix.byteLength}.`);
  }
  assertValidFrameIndex(frameIndex);

  const iv = new Uint8Array(GCM_IV_BYTES);
  iv.set(ivPrefix, 0);
  const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  view.setUint32(8, frameIndex, false);
  return iv;
}

function buildFrame0Aad(header: Uint8Array, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(OGDV1_HEADER_BYTES + 4 + 1);
  aad.set(header, 0);
  // bytes 64..67 are uint32BE(0), already zero-initialized
  aad[OGDV1_HEADER_BYTES + 4] = isFinal ? 1 : 0;
  return aad;
}

function buildContinuationFrameAad(frameIndex: number, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(6 + 1 + 4 + 1);
  aad.set(OGDV1_MAGIC, 0); // bytes 0..5
  aad[6] = OGDV1_VERSION; // byte 6
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  view.setUint32(7, frameIndex, false); // bytes 7..10
  aad[11] = isFinal ? 1 : 0; // byte 11
  return aad;
}

export async function createE2EECodec(options: {
  passphrase: string;
  vaultSaltBase64: string;
  encryptFilenames: boolean;
}): Promise<{ codec: PayloadCodec; keyCheckHex16: string; keys: DerivedVaultKeys }> {
  const keys = await deriveVaultKeys(options.passphrase, options.vaultSaltBase64);
  const keyCheckHex16 = await computeKeyCheckHex16(keys);

  const webCrypto = getWebCrypto();
  const { subtle } = webCrypto;

  const masterHkdfKey = await subtle.importKey(
    "raw",
    toExactArrayBuffer(keys.masterBits),
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );

  const fileKeyCache = new Map<string, CryptoKey>();

  async function deriveFileAesKey(fileSalt: Uint8Array): Promise<CryptoKey> {
    if (fileSalt.byteLength !== FILE_SALT_BYTES) {
      throw new Error(`Invalid fileSalt length: expected ${FILE_SALT_BYTES}, got ${fileSalt.byteLength}.`);
    }
    const cacheKey = uint8ToBase64(fileSalt);
    const cached = fileKeyCache.get(cacheKey);
    if (cached) {
      return cached;
    }

    const derivedKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toExactArrayBuffer(fileSalt),
        info: toExactArrayBuffer(HKDF_INFO_FILE_AES),
      },
      masterHkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );

    if (fileKeyCache.size >= 32) {
      const oldest = fileKeyCache.keys().next().value;
      if (oldest !== undefined) {
        fileKeyCache.delete(oldest);
      }
    }
    fileKeyCache.set(cacheKey, derivedKey);
    return derivedKey;
  }

  const mode: EncryptionMode = "e2ee";
  const encryptFilenames = Boolean(options.encryptFilenames);

  const codec: PayloadCodec = {
    mode,
    encryptFilenames,

    computeEncodedSize(plaintextSize: number, chunkSizeBytes: number): number {
      assertValidChunkSize(chunkSizeBytes);
      assertNonNegativeSafeInt(plaintextSize, "plaintextSize");

      const frame0PlainCap = chunkSizeBytes - OGDV1_HEADER_BYTES - GCM_TAG_BYTES;
      if (plaintextSize <= frame0PlainCap) {
        return OGDV1_HEADER_BYTES + plaintextSize + GCM_TAG_BYTES;
      }

      const nextPlainCap = chunkSizeBytes - GCM_TAG_BYTES;
      const remaining = plaintextSize - frame0PlainCap;
      const fullExtraFrames = Math.floor(remaining / nextPlainCap);
      const tailPlaintext = remaining % nextPlainCap;

      if (tailPlaintext === 0) {
        return (1 + fullExtraFrames) * chunkSizeBytes;
      }
      return (1 + fullExtraFrames) * chunkSizeBytes + tailPlaintext + GCM_TAG_BYTES;
    },

    getPlaintextChunkLength(frameIndex: number, chunkSizeBytes: number): number {
      assertValidChunkSize(chunkSizeBytes);
      assertValidFrameIndex(frameIndex);
      if (frameIndex === 0) {
        return chunkSizeBytes - OGDV1_HEADER_BYTES - GCM_TAG_BYTES;
      }
      return chunkSizeBytes - GCM_TAG_BYTES;
    },

    async encodeFrame(
      plaintextChunk: Uint8Array,
      frameIndex: number,
      isFinal: boolean,
      totalPlaintextSize: number,
      fileContext?: EncodedFileContext,
    ): Promise<{ frame: Uint8Array; context: EncodedFileContext }> {
      assertValidFrameIndex(frameIndex);
      assertNonNegativeSafeInt(totalPlaintextSize, "totalPlaintextSize");

      let fileSalt: Uint8Array;
      let ivPrefix: Uint8Array;

      if (fileContext) {
        if (fileContext.fileSalt.byteLength !== FILE_SALT_BYTES) {
          throw new Error(
            `Invalid fileContext.fileSalt length: expected ${FILE_SALT_BYTES}, got ${fileContext.fileSalt.byteLength}.`,
          );
        }
        if (fileContext.ivPrefix.byteLength !== IV_PREFIX_BYTES) {
          throw new Error(
            `Invalid fileContext.ivPrefix length: expected ${IV_PREFIX_BYTES}, got ${fileContext.ivPrefix.byteLength}.`,
          );
        }
        fileSalt = fileContext.fileSalt.slice();
        ivPrefix = fileContext.ivPrefix.slice();
      } else {
        if (frameIndex !== 0) {
          throw new Error("EncodedFileContext is required when encoding frameIndex >= 1.");
        }
        fileSalt = new Uint8Array(FILE_SALT_BYTES);
        ivPrefix = new Uint8Array(IV_PREFIX_BYTES);
        webCrypto.getRandomValues(fileSalt);
        webCrypto.getRandomValues(ivPrefix);
      }

      const context: EncodedFileContext = {
        fileSalt,
        ivPrefix,
        totalPlaintextSize,
      };

      const fileKey = await deriveFileAesKey(fileSalt);
      const iv = buildFrameIv(ivPrefix, frameIndex);

      if (frameIndex === 0) {
        const header = buildFrame0Header(fileSalt, ivPrefix, totalPlaintextSize);
        const aad = buildFrame0Aad(header, isFinal);
        const cipherBuf = await subtle.encrypt(
          {
            name: "AES-GCM",
            iv: toExactArrayBuffer(iv),
            additionalData: toExactArrayBuffer(aad),
            tagLength: 128,
          },
          fileKey,
          toExactArrayBuffer(plaintextChunk),
        );
        const cipherBytes = new Uint8Array(cipherBuf);
        const frame = new Uint8Array(OGDV1_HEADER_BYTES + cipherBytes.byteLength);
        frame.set(header, 0);
        frame.set(cipherBytes, OGDV1_HEADER_BYTES);
        return { frame, context };
      }

      const aad = buildContinuationFrameAad(frameIndex, isFinal);
      const cipherBuf = await subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toExactArrayBuffer(iv),
          additionalData: toExactArrayBuffer(aad),
          tagLength: 128,
        },
        fileKey,
        toExactArrayBuffer(plaintextChunk),
      );
      return {
        frame: new Uint8Array(cipherBuf),
        context,
      };
    },

    async decodeFrame(
      encodedChunk: Uint8Array,
      frameIndex: number,
      isFinal: boolean,
      fileContext?: DecodedFileContext,
    ): Promise<{ plaintext: Uint8Array; context: DecodedFileContext }> {
      assertValidFrameIndex(frameIndex);

      if (frameIndex === 0) {
        if (encodedChunk.byteLength < OGDV1_HEADER_BYTES + GCM_TAG_BYTES) {
          throw new Error(
            `Invalid OGDV1 frame 0 length (${encodedChunk.byteLength}): expected at least ${OGDV1_HEADER_BYTES + GCM_TAG_BYTES} bytes.`,
          );
        }

        const header = encodedChunk.subarray(0, OGDV1_HEADER_BYTES);
        const ciphertextWithTag = encodedChunk.subarray(OGDV1_HEADER_BYTES);
        const parsedContext = parseFrame0Header(header);

        const fileKey = await deriveFileAesKey(parsedContext.fileSalt);
        const iv = buildFrameIv(parsedContext.ivPrefix, 0);
        const aad = buildFrame0Aad(header, isFinal);

        let plainBuf: ArrayBuffer;
        try {
          plainBuf = await subtle.decrypt(
            {
              name: "AES-GCM",
              iv: toExactArrayBuffer(iv),
              additionalData: toExactArrayBuffer(aad),
              tagLength: 128,
            },
            fileKey,
            toExactArrayBuffer(ciphertextWithTag),
          );
        } catch {
          throw new Error(
            "OGDV1 frame 0 decryption failed: authentication tag mismatch (wrong passphrase, tampered header/ciphertext, or truncated stream).",
          );
        }

        const plaintext = new Uint8Array(plainBuf);
        if (isFinal && plaintext.byteLength !== parsedContext.totalPlaintextSize) {
          throw new Error(
            `OGDV1 single-frame length mismatch: header declares ${parsedContext.totalPlaintextSize} bytes, decrypted ${plaintext.byteLength} bytes.`,
          );
        }

        return { plaintext, context: parsedContext };
      }

      if (!fileContext) {
        throw new Error("DecodedFileContext is required when decoding frameIndex >= 1.");
      }
      if (encodedChunk.byteLength < GCM_TAG_BYTES) {
        throw new Error(
          `Invalid OGDV1 frame ${frameIndex} length (${encodedChunk.byteLength}): expected at least ${GCM_TAG_BYTES} bytes.`,
        );
      }

      const fileKey = await deriveFileAesKey(fileContext.fileSalt);
      const iv = buildFrameIv(fileContext.ivPrefix, frameIndex);
      const aad = buildContinuationFrameAad(frameIndex, isFinal);

      let plainBuf: ArrayBuffer;
      try {
        plainBuf = await subtle.decrypt(
          {
            name: "AES-GCM",
            iv: toExactArrayBuffer(iv),
            additionalData: toExactArrayBuffer(aad),
            tagLength: 128,
          },
          fileKey,
          toExactArrayBuffer(encodedChunk),
        );
      } catch {
        throw new Error(
          `OGDV1 frame ${frameIndex} decryption failed: authentication tag mismatch (wrong passphrase, reordered/tampered frame, or truncated stream).`,
        );
      }

      return {
        plaintext: new Uint8Array(plainBuf),
        context: {
          fileSalt: fileContext.fileSalt.slice(),
          ivPrefix: fileContext.ivPrefix.slice(),
          totalPlaintextSize: fileContext.totalPlaintextSize,
        },
      };
    },

    async encodePath(vaultPath: string): Promise<string> {
      if (!encryptFilenames) {
        return normalizePathSlashes(vaultPath);
      }
      return encryptVaultPath(vaultPath, keys);
    },

    async decodePath(remotePath: string): Promise<string> {
      if (!encryptFilenames) {
        return normalizePathSlashes(remotePath);
      }
      return decryptVaultPath(remotePath, keys);
    },
  };

  return { codec, keyCheckHex16, keys };
}
