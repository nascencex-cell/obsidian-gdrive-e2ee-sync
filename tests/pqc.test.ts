import { beforeAll, describe, expect, it } from "vitest";
import {
  DRIVE_CHUNK_ALIGNMENT,
  DecodedFileContext,
  EncodedFileContext,
  PayloadCodec,
  PqcVaultKeyringEnvelope,
} from "../src/types";
import {
  GCM_TAG_BYTES,
  base64ToUint8,
  uint8ToBase64,
} from "../src/crypto/e2ee";
import {
  Argon2CostParams,
  DEFAULT_ARGON2_PARAMS,
  OGDV2_HEADER_BYTES,
  UnlockedPqcKeyring,
  createPqcFileUploadContext,
  createPqcHybridCodec,
  generatePqcVaultKeyring,
  parsePqcKeyring,
  rotatePqcVaultKeyringPassphrase,
  serializePqcKeyring,
  unlockPqcVaultKeyring,
} from "../src/crypto/pqc";

const FAST_TEST_ARGON2: Argon2CostParams = { m: 64, t: 1, p: 1 };

function makeDeterministicBytes(length: number, seed = 0x5a5a): Uint8Array {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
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

describe("OGDV2 Post-Quantum Hybrid Keyring (Argon2id + ML-KEM-1024 + X25519)", () => {
  it("generates, serializes, parses, and unlocks a keyring using real OWASP DEFAULT_ARGON2_PARAMS", async () => {
    const passphrase = "owasp-pqc-passphrase-量子抗性-2026!";
    const generated = await generatePqcVaultKeyring(
      passphrase,
      DEFAULT_ARGON2_PARAMS,
    );

    expect(generated.envelope.version).toBe(2);
    expect(generated.envelope.suite).toBe(
      "ML-KEM-1024+X25519+AES-256-GCM+HKDF-SHA384+ARGON2ID",
    );
    expect(generated.envelope.kdf.algorithm).toBe("argon2id");
    expect(generated.envelope.kdf.m).toBe(19456);
    expect(generated.envelope.kdf.t).toBe(2);
    expect(generated.envelope.kdf.p).toBe(1);
    expect(generated.keyId).toMatch(/^[0-9a-f]{16}$/);
    expect(generated.keyCheckHex24).toMatch(/^[0-9a-f]{24}$/);
    expect(generated.mlKemPublicKey.byteLength).toBe(1568);
    expect(generated.mlKemSecretKey.byteLength).toBe(3168);
    expect(generated.x25519PublicKey.byteLength).toBe(32);
    expect(generated.x25519SecretKey.byteLength).toBe(32);
    expect(generated.vaultMasterFilenameSecret.byteLength).toBe(32);

    const json = serializePqcKeyring(generated.envelope);
    const parsed = parsePqcKeyring(json);
    const unlocked = await unlockPqcVaultKeyring(parsed, passphrase);

    expect(unlocked.keyId).toBe(generated.keyId);
    expect(unlocked.keyCheckHex24).toBe(generated.keyCheckHex24);
    assertBytesEqual(unlocked.mlKemPublicKey, generated.mlKemPublicKey);
    assertBytesEqual(unlocked.mlKemSecretKey, generated.mlKemSecretKey);
    assertBytesEqual(unlocked.x25519PublicKey, generated.x25519PublicKey);
    assertBytesEqual(unlocked.x25519SecretKey, generated.x25519SecretKey);
    assertBytesEqual(
      unlocked.vaultMasterFilenameSecret,
      generated.vaultMasterFilenameSecret,
    );
  });

  it("rejects wrong passphrase with code === PASSPHRASE_MISMATCH and rejects tampered public keys via AAD", async () => {
    const passphrase = "vault-secret-passphrase";
    const keyring = await generatePqcVaultKeyring(passphrase, FAST_TEST_ARGON2);

    // Wrong passphrase -> PASSPHRASE_MISMATCH
    let caughtWrong: (Error & { code?: string }) | undefined;
    try {
      await unlockPqcVaultKeyring(keyring.envelope, "wrong-passphrase");
    } catch (err) {
      caughtWrong = err as Error & { code?: string };
    }
    expect(caughtWrong).toBeInstanceOf(Error);
    expect(caughtWrong?.code).toBe("PASSPHRASE_MISMATCH");

    // Tampered mlKemPublicKey in envelope -> fails GCM AAD check even with correct passphrase
    const badMlKemPub = keyring.mlKemPublicKey.slice();
    badMlKemPub[10] ^= 0x01;
    const tamperedMlKemEnvelope: PqcVaultKeyringEnvelope = {
      ...keyring.envelope,
      mlKemPublicKeyBase64: uint8ToBase64(badMlKemPub),
    };
    let caughtMlKem: (Error & { code?: string }) | undefined;
    try {
      await unlockPqcVaultKeyring(tamperedMlKemEnvelope, passphrase);
    } catch (err) {
      caughtMlKem = err as Error & { code?: string };
    }
    expect(caughtMlKem).toBeInstanceOf(Error);
    expect(caughtMlKem?.code).toBe("PASSPHRASE_MISMATCH");

    // Tampered x25519PublicKey in envelope -> fails GCM AAD check even with correct passphrase
    const badX25519Pub = keyring.x25519PublicKey.slice();
    badX25519Pub[0] ^= 0x80;
    const tamperedX25519Envelope: PqcVaultKeyringEnvelope = {
      ...keyring.envelope,
      x25519PublicKeyBase64: uint8ToBase64(badX25519Pub),
    };
    let caughtX25519: (Error & { code?: string }) | undefined;
    try {
      await unlockPqcVaultKeyring(tamperedX25519Envelope, passphrase);
    } catch (err) {
      caughtX25519 = err as Error & { code?: string };
    }
    expect(caughtX25519).toBeInstanceOf(Error);
    expect(caughtX25519?.code).toBe("PASSPHRASE_MISMATCH");
  });

  it("rotates keyring passphrase while keeping existing files and encrypted filenames decryptable with zero re-encryption", async () => {
    const oldPass = "old-passphrase-1";
    const newPass = "new-passphrase-2-rotated";
    const originalKeyring = await generatePqcVaultKeyring(
      oldPass,
      FAST_TEST_ARGON2,
    );
    const oldCodec = await createPqcHybridCodec({
      keyring: originalKeyring,
      encryptFilenames: true,
    });

    const samplePlaintext = makeDeterministicBytes(
      DRIVE_CHUNK_ALIGNMENT + 5000,
      0x1234,
    );
    const { frames } = await encodeEntireBuffer(
      oldCodec,
      samplePlaintext,
      DRIVE_CHUNK_ALIGNMENT,
    );
    const originalPath = "Dario_Amodei_视频策划案/长期归档.md";
    const encryptedPath = await oldCodec.encodePath(originalPath);

    // Wrong old passphrase must fail rotation with PASSPHRASE_MISMATCH
    let caughtRotateErr: (Error & { code?: string }) | undefined;
    try {
      await rotatePqcVaultKeyringPassphrase(
        originalKeyring.envelope,
        "wrong-old-pass",
        newPass,
        FAST_TEST_ARGON2,
      );
    } catch (err) {
      caughtRotateErr = err as Error & { code?: string };
    }
    expect(caughtRotateErr?.code).toBe("PASSPHRASE_MISMATCH");

    // Perform rotation
    const rotated = await rotatePqcVaultKeyringPassphrase(
      originalKeyring.envelope,
      oldPass,
      newPass,
      FAST_TEST_ARGON2,
    );

    // Public identity & underlying vault secrets must remain unchanged
    expect(rotated.keyId).toBe(originalKeyring.keyId);
    expect(rotated.envelope.mlKemPublicKeyBase64).toBe(
      originalKeyring.envelope.mlKemPublicKeyBase64,
    );
    expect(rotated.envelope.x25519PublicKeyBase64).toBe(
      originalKeyring.envelope.x25519PublicKeyBase64,
    );
    // Salt, IV, wrapped ciphertext, and keyCheckHex24 must rotate
    expect(rotated.envelope.kdf.saltBase64).not.toBe(
      originalKeyring.envelope.kdf.saltBase64,
    );
    expect(rotated.envelope.wrappedSecretsIvBase64).not.toBe(
      originalKeyring.envelope.wrappedSecretsIvBase64,
    );
    expect(rotated.envelope.wrappedSecretsCiphertextBase64).not.toBe(
      originalKeyring.envelope.wrappedSecretsCiphertextBase64,
    );
    expect(rotated.keyCheckHex24).not.toBe(originalKeyring.keyCheckHex24);

    // Old passphrase must no longer unlock rotated envelope
    await expect(
      unlockPqcVaultKeyring(rotated.envelope, oldPass),
    ).rejects.toMatchObject({ code: "PASSPHRASE_MISMATCH" });

    // New passphrase unlocks rotated envelope and decrypts existing files + filenames with ZERO re-encryption
    const unlockedAfterRotation = await unlockPqcVaultKeyring(
      parsePqcKeyring(serializePqcKeyring(rotated.envelope)),
      newPass,
    );
    const newCodec = await createPqcHybridCodec({
      keyring: unlockedAfterRotation,
      encryptFilenames: true,
    });

    const { plaintext: decrypted } = await decodeEntireFrames(newCodec, frames);
    assertBytesEqual(decrypted, samplePlaintext);
    expect(await newCodec.decodePath(encryptedPath)).toBe(originalPath);
    expect(await newCodec.encodePath(originalPath)).toBe(encryptedPath);
  });
});

describe("OGDV2 Hybrid STREAM Codec (ML-KEM-1024 + X25519 + AES-256-GCM)", () => {
  let sharedKeyring: UnlockedPqcKeyring;
  let sharedCodec: PayloadCodec;
  let sharedPlainNameCodec: PayloadCodec;

  beforeAll(async () => {
    sharedKeyring = await generatePqcVaultKeyring(
      "stream-test-passphrase",
      FAST_TEST_ARGON2,
    );
    sharedCodec = await createPqcHybridCodec({
      keyring: sharedKeyring,
      encryptFilenames: true,
    });
    sharedPlainNameCodec = await createPqcHybridCodec({
      keyring: sharedKeyring,
      encryptFilenames: false,
    });
  });

  it("validates mode and chunkSizeBytes alignment to 256 KiB", () => {
    expect(sharedCodec.mode).toBe("pqc");
    expect(sharedCodec.encryptFilenames).toBe(true);
    expect(sharedPlainNameCodec.encryptFilenames).toBe(false);

    expect(OGDV2_HEADER_BYTES).toBe(1648);
    expect(sharedCodec.getPlaintextChunkLength(0, DRIVE_CHUNK_ALIGNMENT)).toBe(
      DRIVE_CHUNK_ALIGNMENT - 1664,
    );
    expect(sharedCodec.getPlaintextChunkLength(1, DRIVE_CHUNK_ALIGNMENT)).toBe(
      DRIVE_CHUNK_ALIGNMENT - 16,
    );

    expect(() => sharedCodec.computeEncodedSize(10, 0)).toThrow();
    expect(() => sharedCodec.computeEncodedSize(10, 4096)).toThrow();
    expect(() =>
      sharedCodec.computeEncodedSize(10, DRIVE_CHUNK_ALIGNMENT + 1),
    ).toThrow();
    expect(() => sharedCodec.getPlaintextChunkLength(0, 100000)).toThrow();
  });

  it("matches computeEncodedSize against actual encoded lengths across boundary sizes and 3-frame buffers", async () => {
    const cases: Array<{
      size: number;
      chunkSize: number;
      expectedFrames: number;
    }> = [
      { size: 0, chunkSize: 262144, expectedFrames: 1 },
      { size: 1, chunkSize: 262144, expectedFrames: 1 },
      { size: 262144 - 1664, chunkSize: 262144, expectedFrames: 1 },
      { size: 262144 - 1663, chunkSize: 262144, expectedFrames: 2 },
      { size: 524288, chunkSize: 262144, expectedFrames: 3 },
      { size: 262144 * 2 + 50_000, chunkSize: 262144, expectedFrames: 3 },
    ];

    for (const { size, chunkSize, expectedFrames } of cases) {
      const plaintext = makeDeterministicBytes(size, 0x4000 + size);
      const predictedSize = sharedCodec.computeEncodedSize(size, chunkSize);

      const { frames, context } = await encodeEntireBuffer(
        sharedCodec,
        plaintext,
        chunkSize,
      );
      expect(frames.length).toBe(expectedFrames);
      expect(context.pqcHeaderBytes?.byteLength).toBe(OGDV2_HEADER_BYTES);

      let actualTotal = 0;
      for (let i = 0; i < frames.length; i++) {
        actualTotal += frames[i].byteLength;
        if (i < frames.length - 1) {
          expect(frames[i].byteLength).toBe(chunkSize);
          expect(frames[i].byteLength % DRIVE_CHUNK_ALIGNMENT).toBe(0);
        }
      }
      expect(actualTotal).toBe(predictedSize);

      if (size === 0) {
        expect(predictedSize).toBe(OGDV2_HEADER_BYTES + GCM_TAG_BYTES);
        expect(frames[0].byteLength).toBe(1664);
      }
      if (size === 262144 - 1664) {
        expect(predictedSize).toBe(262144);
        expect(frames[0].byteLength).toBe(262144);
      }

      const { plaintext: decoded, context: decCtx } = await decodeEntireFrames(
        sharedCodec,
        frames,
      );
      expect(decCtx.totalPlaintextSize).toBe(size);
      expect(decCtx.pqcHeaderBytes?.byteLength).toBe(OGDV2_HEADER_BYTES);
      assertBytesEqual(decoded, plaintext);
    }
  });

  it("rejects tampered mlKemCipherText, tampered ephemeralX25519Pub, wrong keyring, swapped frames, and truncated final frames", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const plaintext = makeDeterministicBytes(chunkSize * 2 + 2048, 0x7007);
    const { frames } = await encodeEntireBuffer(
      sharedCodec,
      plaintext,
      chunkSize,
    );
    expect(frames.length).toBe(3);

    const dec0 = await sharedCodec.decodeFrame(frames[0], 0, false);

    // 1. Tampered mlKem1024CipherText (bytes 80..1647)
    const tamperedKemCt = frames[0].slice();
    tamperedKemCt[120] ^= 0x01;
    await expect(
      sharedCodec.decodeFrame(tamperedKemCt, 0, false),
    ).rejects.toThrow();

    // 2. Tampered ephemeralX25519PublicKey (bytes 48..79)
    const tamperedX25519 = frames[0].slice();
    tamperedX25519[55] ^= 0x04;
    await expect(
      sharedCodec.decodeFrame(tamperedX25519, 0, false),
    ).rejects.toThrow();

    // 3. Low-order (all-zero) ephemeralX25519PublicKey -> explicitly rejected
    const zeroX25519 = frames[0].slice();
    zeroX25519.fill(0, 48, 80);
    await expect(
      sharedCodec.decodeFrame(zeroX25519, 0, false),
    ).rejects.toThrow();

    // 4. Tampered magic / version / suite / keyId / totalPlaintextSize
    for (const offset of [0, 6, 7, 10, 47]) {
      const tamperedHeader = frames[0].slice();
      tamperedHeader[offset] ^= 0x01;
      await expect(
        sharedCodec.decodeFrame(tamperedHeader, 0, false),
      ).rejects.toThrow();
    }

    // 5. Different vault keyring (keyId mismatch)
    const otherKeyring = await generatePqcVaultKeyring(
      "other-vault-pass",
      FAST_TEST_ARGON2,
    );
    const otherCodec = await createPqcHybridCodec({
      keyring: otherKeyring,
      encryptFilenames: true,
    });
    await expect(otherCodec.decodeFrame(frames[0], 0, false)).rejects.toThrow();

    // 6. Swapped Frame 1 and Frame 2
    await expect(
      sharedCodec.decodeFrame(frames[2], 1, false, dec0.context),
    ).rejects.toThrow();
    await expect(
      sharedCodec.decodeFrame(frames[1], 2, true, dec0.context),
    ).rejects.toThrow();

    // 7. Truncated final frame (isFinal mismatch)
    await expect(sharedCodec.decodeFrame(frames[0], 0, true)).rejects.toThrow();
    await expect(
      sharedCodec.decodeFrame(frames[1], 1, true, dec0.context),
    ).rejects.toThrow();
    await expect(
      sharedCodec.decodeFrame(frames[2], 2, false, dec0.context),
    ).rejects.toThrow();
  });

  it("supports deterministic resumable upload and cross-session download from persisted pqcHeaderBytes without storing symmetric DEK", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const plaintext = makeDeterministicBytes(chunkSize * 2 + 4321, 0xbeef);

    // Pre-create upload context via createPqcFileUploadContext
    const uploadCtx = await createPqcFileUploadContext(
      sharedKeyring,
      plaintext.byteLength,
    );
    expect(uploadCtx.pqcHeaderBytes?.byteLength).toBe(OGDV2_HEADER_BYTES);

    // Initial upload attempt
    const firstAttempt = await encodeEntireBuffer(
      sharedCodec,
      plaintext,
      chunkSize,
      uploadCtx,
    );
    expect(firstAttempt.frames.length).toBe(3);

    // Persist ONLY pqcHeaderBytes (+ salt/ivPrefix) as base64 (zero symmetric DEK persisted!)
    const persistedHeaderBase64 = uint8ToBase64(uploadCtx.pqcHeaderBytes!);
    const persistedSaltBase64 = uint8ToBase64(uploadCtx.fileSalt);
    const persistedIvBase64 = uint8ToBase64(uploadCtx.ivPrefix);

    // Fresh codec instance simulating app restart (cold LRU cache)
    const restartedCodec = await createPqcHybridCodec({
      keyring: sharedKeyring,
      encryptFilenames: true,
    });

    const restoredEncodeCtx: EncodedFileContext = {
      fileSalt: base64ToUint8(persistedSaltBase64),
      ivPrefix: base64ToUint8(persistedIvBase64),
      totalPlaintextSize: plaintext.byteLength,
      pqcHeaderBytes: base64ToUint8(persistedHeaderBase64),
    };

    // Re-encoding all frames with restored context produces bit-identical frames
    const resumedAttempt = await encodeEntireBuffer(
      restartedCodec,
      plaintext,
      chunkSize,
      restoredEncodeCtx,
    );
    expect(resumedAttempt.frames.length).toBe(3);
    for (let i = 0; i < 3; i++) {
      assertBytesEqual(resumedAttempt.frames[i], firstAttempt.frames[i]);
    }

    // Cross-session resumable download: decode Frame 0 in session 1, then decode Frames 1 & 2
    // in a brand-new codec instance using only persisted pqcHeaderBytes
    const dec0 = await sharedCodec.decodeFrame(firstAttempt.frames[0], 0, false);
    const downloadRestartedCodec = await createPqcHybridCodec({
      keyring: sharedKeyring,
      encryptFilenames: true,
    });
    const restoredDecodeCtx: DecodedFileContext = {
      fileSalt: dec0.context.fileSalt.slice(),
      ivPrefix: dec0.context.ivPrefix.slice(),
      totalPlaintextSize: dec0.context.totalPlaintextSize,
      pqcHeaderBytes: base64ToUint8(uint8ToBase64(dec0.context.pqcHeaderBytes!)),
    };

    const dec1 = await downloadRestartedCodec.decodeFrame(
      resumedAttempt.frames[1],
      1,
      false,
      restoredDecodeCtx,
    );
    const dec2 = await downloadRestartedCodec.decodeFrame(
      resumedAttempt.frames[2],
      2,
      true,
      dec1.context,
    );

    assertBytesEqual(
      concatBytes([dec0.plaintext, dec1.plaintext, dec2.plaintext]),
      plaintext,
    );
  });

  it("encrypts and decrypts CJK filenames deterministically with parent-context binding", async () => {
    const cjkPath = "Dario_Amodei_视频策划案/研究笔记.md";
    const encrypted = await sharedCodec.encodePath(cjkPath);
    const segments = encrypted.split("/");
    expect(segments.length).toBe(2);
    for (const seg of segments) {
      expect(seg.endsWith(".ogd")).toBe(true);
      expect(seg).not.toContain("Dario");
      expect(seg).not.toContain("研究笔记");
    }

    // Deterministic & round-trips cleanly
    expect(await sharedCodec.encodePath(cjkPath)).toBe(encrypted);
    expect(await sharedCodec.decodePath(encrypted)).toBe(cjkPath);

    // Identical filenames in different directories yield different ciphertexts
    const encA = await sharedCodec.encodePath("dirA/研究笔记.md");
    const encB = await sharedCodec.encodePath("dirB/研究笔记.md");
    expect(encA.split("/")[1]).not.toBe(encB.split("/")[1]);

    // Moving encrypted leaf across parent directories fails authentication
    const moved = `${encB.split("/")[0]}/${encA.split("/")[1]}`;
    await expect(sharedCodec.decodePath(moved)).rejects.toThrow();

    // encryptFilenames: false passes normalized path through
    expect(await sharedPlainNameCodec.encodePath(`\\${cjkPath}`)).toBe(cjkPath);
    expect(await sharedPlainNameCodec.decodePath(cjkPath)).toBe(cjkPath);
  });
});
