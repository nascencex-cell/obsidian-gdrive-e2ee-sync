import { beforeAll, describe, expect, it } from "vitest";
import {
  DRIVE_CHUNK_ALIGNMENT,
  DecodedFileContext,
  EncodedFileContext,
  PayloadCodec,
} from "../src/types";
import {
  DerivedVaultKeys,
  GCM_TAG_BYTES,
  OGDV1_HEADER_BYTES,
  base64ToUint8,
  base64UrlToUint8,
  computeKeyCheckHex16,
  createE2EECodec,
  createPlaintextCodec,
  deriveVaultKeys,
  generateVaultSaltBase64,
  uint8ToBase64,
  uint8ToBase64Url,
} from "../src/crypto/e2ee";
import {
  decryptPathSegment,
  decryptVaultPath,
  encryptPathSegment,
  encryptVaultPath,
} from "../src/crypto/filenameCrypto";

function makeDeterministicBytes(length: number, seed = 0x5a): Uint8Array {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    // Fast xorshift32 PRNG for deterministic multi-MiB test buffers
    state ^= (state << 13) >>> 0;
    state ^= state >>> 17;
    state ^= (state << 5) >>> 0;
    out[i] = state & 0xff;
  }
  return out;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) {
    total += c.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

function assertBytesEqual(actual: Uint8Array, expected: Uint8Array): void {
  expect(actual.byteLength).toBe(expected.byteLength);
  for (let i = 0; i < actual.byteLength; i++) {
    if (actual[i] !== expected[i]) {
      throw new Error(
        `Byte mismatch at index ${i}: actual=${actual[i]}, expected=${expected[i]}`,
      );
    }
  }
}

async function encodeEntireBuffer(
  codec: PayloadCodec,
  plaintext: Uint8Array,
  chunkSizeBytes: number,
  presetContext?: EncodedFileContext,
): Promise<{ frames: Uint8Array[]; context: EncodedFileContext }> {
  const frames: Uint8Array[] = [];
  let offset = 0;
  let frameIndex = 0;
  let context: EncodedFileContext | undefined = presetContext;

  if (plaintext.byteLength === 0) {
    const res = await codec.encodeFrame(
      new Uint8Array(0),
      0,
      true,
      0,
      context,
    );
    return { frames: [res.frame], context: res.context };
  }

  while (offset < plaintext.byteLength) {
    const cap = codec.getPlaintextChunkLength(frameIndex, chunkSizeBytes);
    const end = Math.min(plaintext.byteLength, offset + cap);
    const slice = plaintext.subarray(offset, end);
    const isFinal = end === plaintext.byteLength;
    const res = await codec.encodeFrame(
      slice,
      frameIndex,
      isFinal,
      plaintext.byteLength,
      context,
    );
    frames.push(res.frame);
    context = res.context;
    offset = end;
    frameIndex++;
  }

  if (!context) {
    throw new Error("Expected EncodedFileContext to be produced.");
  }
  return { frames, context };
}

async function decodeEntireFrames(
  codec: PayloadCodec,
  frames: Uint8Array[],
): Promise<{ plaintext: Uint8Array; context: DecodedFileContext }> {
  const decryptedChunks: Uint8Array[] = [];
  let context: DecodedFileContext | undefined;

  for (let i = 0; i < frames.length; i++) {
    const isFinal = i === frames.length - 1;
    const res = await codec.decodeFrame(frames[i], i, isFinal, context);
    decryptedChunks.push(res.plaintext);
    context = res.context;
  }

  if (!context) {
    throw new Error("Expected DecodedFileContext to be produced.");
  }
  return { plaintext: concatBytes(decryptedChunks), context };
}

describe("Base64 & Base64Url Web helpers", () => {
  it("round-trips empty, short, unaligned, and large 512 KiB buffers", () => {
    const sizes = [0, 1, 2, 3, 4, 15, 16, 17, 255, 65537, 512 * 1024 + 13];
    for (const size of sizes) {
      const original = makeDeterministicBytes(size, 0x101 + size);
      const b64 = uint8ToBase64(original);
      const decoded = base64ToUint8(b64);
      assertBytesEqual(decoded, original);

      const b64url = uint8ToBase64Url(original);
      expect(b64url).not.toMatch(/[+/=]/);
      const decodedUrl = base64UrlToUint8(b64url);
      assertBytesEqual(decodedUrl, original);
    }
  });

  it("rejects malformed base64 and base64url strings", () => {
    expect(() => base64ToUint8("abc")).toThrow();
    expect(() => base64ToUint8("ab!d")).toThrow();
    expect(() => base64UrlToUint8("a")).toThrow();
    expect(() => base64UrlToUint8("ab+c")).toThrow();
    expect(() => base64UrlToUint8("ab/c")).toThrow();
  });
});

describe("Plaintext codec passthrough", () => {
  it("passes frames, sizes, and normalized paths through without transformation", async () => {
    const codec = createPlaintextCodec();
    expect(codec.mode).toBe("plain");
    expect(codec.encryptFilenames).toBe(false);

    expect(codec.computeEncodedSize(0, DRIVE_CHUNK_ALIGNMENT)).toBe(0);
    expect(codec.computeEncodedSize(12345, DRIVE_CHUNK_ALIGNMENT)).toBe(12345);
    expect(codec.getPlaintextChunkLength(0, 4 * 1024 * 1024)).toBe(4 * 1024 * 1024);
    expect(codec.getPlaintextChunkLength(5, 4 * 1024 * 1024)).toBe(4 * 1024 * 1024);

    const payload = makeDeterministicBytes(4096, 42);
    const enc = await codec.encodeFrame(payload, 0, true, payload.byteLength);
    assertBytesEqual(enc.frame, payload);

    // Ensure returned frame is an independent copy
    payload[0] ^= 0xff;
    expect(enc.frame[0]).not.toBe(payload[0]);

    const dec = await codec.decodeFrame(enc.frame, 0, true);
    assertBytesEqual(dec.plaintext, enc.frame);

    expect(await codec.encodePath("\\folder\\sub//note.md/")).toBe("folder/sub/note.md");
    expect(await codec.decodePath("/folder//sub\\note.md")).toBe("folder/sub/note.md");
  });
});

describe("E2EE OGDV1 STREAM codec & filename encryption", () => {
  const PASSPHRASE = "correct horse battery staple - 密钥测试!2026";
  let vaultSaltBase64: string;
  let sharedCodec: PayloadCodec;
  let sharedPlainNameCodec: PayloadCodec;
  let sharedKeys: DerivedVaultKeys;
  let sharedKeyCheck: string;

  beforeAll(async () => {
    vaultSaltBase64 = generateVaultSaltBase64();
    const e2eeWithFn = await createE2EECodec({
      passphrase: PASSPHRASE,
      vaultSaltBase64,
      encryptFilenames: true,
    });
    sharedCodec = e2eeWithFn.codec;
    sharedKeys = e2eeWithFn.keys;
    sharedKeyCheck = e2eeWithFn.keyCheckHex16;

    const e2eePlainNames = await createE2EECodec({
      passphrase: PASSPHRASE,
      vaultSaltBase64,
      encryptFilenames: false,
    });
    sharedPlainNameCodec = e2eePlainNames.codec;
  });

  it("generates random 16-byte salts and deterministic 16-hex keycheck values", async () => {
    const s1 = generateVaultSaltBase64();
    const s2 = generateVaultSaltBase64();
    expect(base64ToUint8(s1).byteLength).toBe(16);
    expect(base64ToUint8(s2).byteLength).toBe(16);
    expect(s1).not.toBe(s2);

    expect(sharedKeyCheck).toMatch(/^[0-9a-f]{16}$/);
    const recomputed = await computeKeyCheckHex16(sharedKeys);
    expect(recomputed).toBe(sharedKeyCheck);

    const otherKeys = await deriveVaultKeys("different-passphrase", vaultSaltBase64);
    const otherCheck = await computeKeyCheckHex16(otherKeys);
    expect(otherCheck).toMatch(/^[0-9a-f]{16}$/);
    expect(otherCheck).not.toBe(sharedKeyCheck);
  });

  it("validates chunkSizeBytes alignment to 256 KiB", () => {
    expect(() => sharedCodec.computeEncodedSize(10, 0)).toThrow();
    expect(() => sharedCodec.computeEncodedSize(10, 1024)).toThrow();
    expect(() => sharedCodec.computeEncodedSize(10, DRIVE_CHUNK_ALIGNMENT + 1)).toThrow();
    expect(() => sharedCodec.getPlaintextChunkLength(0, 100000)).toThrow();
  });

  it("matches computeEncodedSize against actual encoded bytes across all edge sizes and enforces 256 KiB alignment", async () => {
    const cases: Array<{ size: number; chunkSize: number; expectedFrames: number }> = [
      { size: 0, chunkSize: 262144, expectedFrames: 1 },
      { size: 1, chunkSize: 262144, expectedFrames: 1 },
      { size: 262144 - 80, chunkSize: 262144, expectedFrames: 1 },
      { size: 262144 - 79, chunkSize: 262144, expectedFrames: 2 },
      { size: 262144 * 2, chunkSize: 262144, expectedFrames: 3 },
      { size: 4194304 - 80, chunkSize: 4194304, expectedFrames: 1 },
      { size: 4194304 - 79, chunkSize: 4194304, expectedFrames: 2 },
    ];

    for (const { size, chunkSize, expectedFrames } of cases) {
      const plaintext = makeDeterministicBytes(size, 0x333 + size);
      const predictedSize = sharedCodec.computeEncodedSize(size, chunkSize);

      const { frames } = await encodeEntireBuffer(sharedCodec, plaintext, chunkSize);
      expect(frames.length).toBe(expectedFrames);

      let actualEncodedTotal = 0;
      for (let i = 0; i < frames.length; i++) {
        actualEncodedTotal += frames[i].byteLength;
        if (i < frames.length - 1) {
          expect(frames[i].byteLength).toBe(chunkSize);
          expect(frames[i].byteLength % DRIVE_CHUNK_ALIGNMENT).toBe(0);
        }
      }

      expect(actualEncodedTotal).toBe(predictedSize);

      if (size === 0) {
        expect(predictedSize).toBe(OGDV1_HEADER_BYTES + GCM_TAG_BYTES);
        expect(frames[0].byteLength).toBe(80);
      }
      if (size === chunkSize - 80) {
        expect(predictedSize).toBe(chunkSize);
        expect(frames[0].byteLength).toBe(chunkSize);
      }

      const { plaintext: decoded, context } = await decodeEntireFrames(sharedCodec, frames);
      expect(context.totalPlaintextSize).toBe(size);
      assertBytesEqual(decoded, plaintext);
    }
  });

  it("encrypts and decrypts a 3-frame ~9 MiB buffer with exact 256 KiB-aligned non-final frames", async () => {
    const chunkSize = 4 * 1024 * 1024; // 4 MiB
    const size = 9 * 1024 * 1024; // 9 MiB -> 3 frames (4 MiB, 4 MiB, ~1 MiB)
    const plaintext = makeDeterministicBytes(size, 0x9999);

    const predicted = sharedCodec.computeEncodedSize(size, chunkSize);
    const { frames } = await encodeEntireBuffer(sharedCodec, plaintext, chunkSize);

    expect(frames.length).toBe(3);
    expect(frames[0].byteLength).toBe(chunkSize);
    expect(frames[0].byteLength % DRIVE_CHUNK_ALIGNMENT).toBe(0);
    expect(frames[1].byteLength).toBe(chunkSize);
    expect(frames[1].byteLength % DRIVE_CHUNK_ALIGNMENT).toBe(0);
    expect(frames[2].byteLength).toBeLessThanOrEqual(chunkSize);

    const totalEncoded = frames.reduce((sum, f) => sum + f.byteLength, 0);
    expect(totalEncoded).toBe(predicted);

    // Also test decoding via subarray slices with non-zero byteOffset
    const combined = concatBytes(frames);
    const slicedFrames: Uint8Array[] = [
      combined.subarray(0, frames[0].byteLength),
      combined.subarray(frames[0].byteLength, frames[0].byteLength + frames[1].byteLength),
      combined.subarray(frames[0].byteLength + frames[1].byteLength),
    ];

    const { plaintext: decoded, context } = await decodeEntireFrames(
      sharedCodec,
      slicedFrames,
    );
    expect(context.totalPlaintextSize).toBe(size);
    assertBytesEqual(decoded, plaintext);
  });

  it("rejects wrong passphrase, tampered header, swapped frames, and truncated isFinal mismatches", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT; // 256 KiB
    const plaintext = makeDeterministicBytes(chunkSize * 2 + 1234, 0x777);
    const { frames } = await encodeEntireBuffer(sharedCodec, plaintext, chunkSize);
    expect(frames.length).toBe(3);

    // 1. Wrong passphrase
    const wrong = await createE2EECodec({
      passphrase: "wrong-passphrase",
      vaultSaltBase64,
      encryptFilenames: true,
    });
    await expect(wrong.codec.decodeFrame(frames[0], 0, false)).rejects.toThrow();

    // 2. Flipped bit in header (magic, fileSalt, totalPlaintextSize, and reserved zero bytes)
    for (const bytePos of [0, 6, 12, 35, 50]) {
      const tamperedFrame0 = frames[0].slice();
      tamperedFrame0[bytePos] ^= 0x01;
      await expect(sharedCodec.decodeFrame(tamperedFrame0, 0, false)).rejects.toThrow();
    }

    // 3. Flipped bit in ciphertext payload
    const tamperedBody = frames[1].slice();
    tamperedBody[100] ^= 0x80;
    const dec0 = await sharedCodec.decodeFrame(frames[0], 0, false);
    await expect(
      sharedCodec.decodeFrame(tamperedBody, 1, false, dec0.context),
    ).rejects.toThrow();

    // 4. Swapped frame 1 and frame 2
    await expect(
      sharedCodec.decodeFrame(frames[2], 1, false, dec0.context),
    ).rejects.toThrow();
    await expect(
      sharedCodec.decodeFrame(frames[1], 2, true, dec0.context),
    ).rejects.toThrow();

    // 5. Truncated stream (isFinal mismatch on frame 0 and frame 1)
    await expect(sharedCodec.decodeFrame(frames[0], 0, true)).rejects.toThrow();
    await expect(
      sharedCodec.decodeFrame(frames[1], 1, true, dec0.context),
    ).rejects.toThrow();

    // 6. Extended/non-final mismatch on true final frame 2
    await expect(
      sharedCodec.decodeFrame(frames[2], 2, false, dec0.context),
    ).rejects.toThrow();
  });

  it("supports deterministic resumable re-encryption using persisted EncodedFileContext", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const plaintext = makeDeterministicBytes(chunkSize * 2 + 500, 0xabcd);

    // Initial upload encodes all 3 frames
    const firstAttempt = await encodeEntireBuffer(sharedCodec, plaintext, chunkSize);
    expect(firstAttempt.frames.length).toBe(3);

    // Persist fileSalt and ivPrefix as base64 (as ResumableSessionState does)
    const fileSaltBase64 = uint8ToBase64(firstAttempt.context.fileSalt);
    const ivPrefixBase64 = uint8ToBase64(firstAttempt.context.ivPrefix);

    // Simulate process restart and resuming upload from persisted context
    const restoredContext: EncodedFileContext = {
      fileSalt: base64ToUint8(fileSaltBase64),
      ivPrefix: base64ToUint8(ivPrefixBase64),
      totalPlaintextSize: plaintext.byteLength,
    };

    const resumedAttempt = await encodeEntireBuffer(
      sharedCodec,
      plaintext,
      chunkSize,
      restoredContext,
    );

    // Every single frame must be bit-for-bit identical
    expect(resumedAttempt.frames.length).toBe(firstAttempt.frames.length);
    for (let i = 0; i < firstAttempt.frames.length; i++) {
      assertBytesEqual(resumedAttempt.frames[i], firstAttempt.frames[i]);
    }

    // Mix frame 0 from initial upload + frames 1 & 2 encoded directly on resume
    const frame0Cap = sharedCodec.getPlaintextChunkLength(0, chunkSize);
    const frame1Cap = sharedCodec.getPlaintextChunkLength(1, chunkSize);

    const resumedFrame1 = await sharedCodec.encodeFrame(
      plaintext.subarray(frame0Cap, frame0Cap + frame1Cap),
      1,
      false,
      plaintext.byteLength,
      restoredContext,
    );
    const resumedFrame2 = await sharedCodec.encodeFrame(
      plaintext.subarray(frame0Cap + frame1Cap),
      2,
      true,
      plaintext.byteLength,
      restoredContext,
    );

    const { plaintext: decrypted } = await decodeEntireFrames(sharedCodec, [
      firstAttempt.frames[0],
      resumedFrame1.frame,
      resumedFrame2.frame,
    ]);
    assertBytesEqual(decrypted, plaintext);
  });

  it("encrypts and decrypts deep CJK paths and binds parent context so identical filenames differ across folders", async () => {
    const cjkPath = "Dario_Amodei_视频策划案/子目录/笔记.md";
    const encrypted = await encryptVaultPath(cjkPath, sharedKeys);
    const segments = encrypted.split("/");
    expect(segments.length).toBe(3);
    for (const seg of segments) {
      expect(seg.endsWith(".ogd")).toBe(true);
      expect(seg).not.toContain("Dario");
      expect(seg).not.toContain("笔记");
    }

    // Deterministic for same path
    const encryptedAgain = await sharedCodec.encodePath(cjkPath);
    expect(encryptedAgain).toBe(encrypted);

    // Round-trip decryption
    expect(await decryptVaultPath(encrypted, sharedKeys)).toBe(cjkPath);
    expect(await sharedCodec.decodePath(encrypted)).toBe(cjkPath);

    // Sibling file shares identical encrypted directory path prefix
    const siblingEnc = await encryptVaultPath(
      "Dario_Amodei_视频策划案/子目录/另一篇.md",
      sharedKeys,
    );
    const siblingSegs = siblingEnc.split("/");
    expect(siblingSegs[0]).toBe(segments[0]);
    expect(siblingSegs[1]).toBe(segments[1]);
    expect(siblingSegs[2]).not.toBe(segments[2]);

    // Identical filenames in different directories produce different ciphertexts
    const pathA = await encryptVaultPath("folderA/shared-name.md", sharedKeys);
    const pathB = await encryptVaultPath("folderB/shared-name.md", sharedKeys);
    const leafA = pathA.split("/")[1];
    const leafB = pathB.split("/")[1];
    expect(leafA).not.toBe(leafB);

    // Moving encrypted leaf from folderA into folderB must fail decryption (AAD + SIV parent binding)
    const movedPath = `${pathB.split("/")[0]}/${leafA}`;
    await expect(decryptVaultPath(movedPath, sharedKeys)).rejects.toThrow();

    // Direct segment API & wrong parentContext rejection
    const encSeg = await encryptPathSegment("secret.md", "parent/dir", sharedKeys);
    expect(await decryptPathSegment(encSeg, "parent/dir", sharedKeys)).toBe("secret.md");
    await expect(
      decryptPathSegment(encSeg, "other/dir", sharedKeys),
    ).rejects.toThrow();

    // Wrong key fails filename decryption
    const wrongKeys = await deriveVaultKeys("wrong-passphrase", vaultSaltBase64);
    await expect(decryptVaultPath(encrypted, wrongKeys)).rejects.toThrow();

    // E2EE codec with encryptFilenames: false passes normalized paths through
    expect(await sharedPlainNameCodec.encodePath(`/${cjkPath}`)).toBe(cjkPath);
    expect(await sharedPlainNameCodec.decodePath(cjkPath)).toBe(cjkPath);
  });
});
