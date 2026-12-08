import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import {
  DRIVE_CHUNK_ALIGNMENT,
  DecodedFileContext,
  EncodedFileContext,
  EncryptionMode,
  PayloadCodec,
  PqcKdfParams,
  PqcVaultKeyringEnvelope,
} from "../types";
import {
  GCM_TAG_BYTES,
  base64ToUint8,
  base64UrlToUint8,
  uint8ToBase64,
  uint8ToBase64Url,
} from "./e2ee";

export const OGDV2_HEADER_BYTES = 1648;

export interface Argon2CostParams {
  m: number;
  t: number;
  p: number;
}

export const DEFAULT_ARGON2_PARAMS: Argon2CostParams = {
  m: 19456,
  t: 2,
  p: 1,
};

export interface UnlockedPqcKeyring {
  keyId: string;
  keyIdBytes: Uint8Array;
  mlKemPublicKey: Uint8Array;
  mlKemSecretKey: Uint8Array;
  x25519PublicKey: Uint8Array;
  x25519SecretKey: Uint8Array;
  vaultMasterFilenameSecret: Uint8Array;
  keyCheckHex24: string;
  envelope: PqcVaultKeyringEnvelope;
}

const PQC_SUITE_ID =
  "ML-KEM-1024+X25519+AES-256-GCM+HKDF-SHA384+ARGON2ID" as const;
const OGDV2_MAGIC = new Uint8Array([0x4f, 0x47, 0x44, 0x56, 0x32, 0x00]); // "OGDV2\0"
const OGDV2_VERSION = 0x02;
const OGDV2_SUITE_BYTE = 0x01;

const KEY_ID_BYTES = 8;
const HKDF_SALT_BYTES = 16;
const IV_PREFIX_BYTES = 8;
const GCM_IV_BYTES = 12;
const ARGON2_SALT_BYTES = 16;
const ARGON2_DK_LEN = 32;

const ML_KEM_1024_PUBLIC_KEY_BYTES = 1568;
const ML_KEM_1024_SECRET_KEY_BYTES = 3168;
const ML_KEM_1024_CIPHERTEXT_BYTES = 1568;
const ML_KEM_1024_SHARED_SECRET_BYTES = 32;
const X25519_KEY_BYTES = 32;
const FILENAME_SECRET_BYTES = 32;
const WRAPPED_SECRETS_PLAIN_BYTES =
  ML_KEM_1024_SECRET_KEY_BYTES + X25519_KEY_BYTES + FILENAME_SECRET_BYTES; // 3232

const ENCRYPTED_SEGMENT_SUFFIX = ".ogd";
const SIV_IV_BYTES = 12;
const FILE_KEY_CACHE_LIMIT = 32;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const HKDF_INFO_KEYRING_KEK = textEncoder.encode("OGDV2-KEYRING-KEK");
const HKDF_INFO_KEYRING_KEYCHECK = textEncoder.encode("OGDV2-KEYRING-KEYCHECK");
const KEYRING_KEYCHECK_MESSAGE = textEncoder.encode("OGDV2-KEYRING-CHECK-V2");
const HKDF_INFO_HYBRID_FILE_AES = textEncoder.encode(
  "OGDV2-HYBRID-FILE-AES-256-GCM",
);
const HKDF_INFO_FN_SIV = textEncoder.encode("OGDV2-FN-SIV-SHA384");
const HKDF_INFO_FN_AES = textEncoder.encode("OGDV2-FN-AES-256-GCM");

type PassphraseMismatchError = Error & { code: "PASSPHRASE_MISMATCH" };

function createPassphraseMismatchError(message: string): PassphraseMismatchError {
  const err = new Error(message) as PassphraseMismatchError;
  err.code = "PASSPHRASE_MISMATCH";
  return err;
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

function bytesToHexLower(bytes: Uint8Array, byteCount = bytes.byteLength): string {
  let hex = "";
  for (let i = 0; i < byteCount; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex: string, expectedBytes: number, label: string): Uint8Array {
  if (typeof hex !== "string" || hex.length !== expectedBytes * 2 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error(`Invalid ${label}: expected ${expectedBytes * 2} lowercase hex characters.`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function assertNonZeroBytes(bytes: Uint8Array, label: string): void {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc |= bytes[i];
  }
  if (acc === 0) {
    throw new Error(`Invalid ${label}: all-zero output rejected.`);
  }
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

function validateArgon2Cost(cost: Argon2CostParams): Argon2CostParams {
  if (
    !Number.isInteger(cost.p) ||
    cost.p < 1 ||
    cost.p > 16 ||
    !Number.isInteger(cost.t) ||
    cost.t < 1 ||
    cost.t > 64 ||
    !Number.isInteger(cost.m) ||
    cost.m < 8 * cost.p ||
    cost.m > 512 * 1024
  ) {
    throw new Error(
      `Invalid Argon2id cost parameters: m=${cost.m}, t=${cost.t}, p=${cost.p}.`,
    );
  }
  return { m: cost.m, t: cost.t, p: cost.p };
}

function buildKeyringWrapAad(params: {
  version: number;
  suite: string;
  keyIdBytes: Uint8Array;
  mlKemPublicKey: Uint8Array;
  x25519PublicKey: Uint8Array;
}): Uint8Array {
  const suiteBytes = textEncoder.encode(params.suite);
  const totalLen =
    1 +
    2 +
    suiteBytes.byteLength +
    params.keyIdBytes.byteLength +
    params.mlKemPublicKey.byteLength +
    params.x25519PublicKey.byteLength;

  const aad = new Uint8Array(totalLen);
  let offset = 0;
  aad[offset++] = params.version & 0xff;
  aad[offset++] = (suiteBytes.byteLength >>> 8) & 0xff;
  aad[offset++] = suiteBytes.byteLength & 0xff;
  aad.set(suiteBytes, offset);
  offset += suiteBytes.byteLength;
  aad.set(params.keyIdBytes, offset);
  offset += params.keyIdBytes.byteLength;
  aad.set(params.mlKemPublicKey, offset);
  offset += params.mlKemPublicKey.byteLength;
  aad.set(params.x25519PublicKey, offset);

  return aad;
}

async function deriveKeyringWrappingKeys(
  passphrase: string,
  saltBytes: Uint8Array,
  cost: Argon2CostParams,
): Promise<{ kekAesKey: CryptoKey; keyCheckHex24: string }> {
  const validatedCost = validateArgon2Cost(cost);
  const passphraseBytes = textEncoder.encode(passphrase);

  const argon2Secret = await argon2idAsync(passphraseBytes, saltBytes, {
    m: validatedCost.m,
    t: validatedCost.t,
    p: validatedCost.p,
    dkLen: ARGON2_DK_LEN,
    asyncTick: 10,
  });

  try {
    const { subtle } = getWebCrypto();
    const hkdfBaseKey = await subtle.importKey(
      "raw",
      toExactArrayBuffer(argon2Secret),
      { name: "HKDF" },
      false,
      ["deriveKey"],
    );

    const saltBuf = toExactArrayBuffer(saltBytes);
    const [kekAesKey, keyCheckKey] = await Promise.all([
      subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-384",
          salt: saltBuf,
          info: toExactArrayBuffer(HKDF_INFO_KEYRING_KEK),
        },
        hkdfBaseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      ),
      subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-384",
          salt: saltBuf,
          info: toExactArrayBuffer(HKDF_INFO_KEYRING_KEYCHECK),
        },
        hkdfBaseKey,
        { name: "HMAC", hash: "SHA-384", length: 384 },
        false,
        ["sign", "verify"],
      ),
    ]);

    const macBuf = await subtle.sign(
      "HMAC",
      keyCheckKey,
      toExactArrayBuffer(KEYRING_KEYCHECK_MESSAGE),
    );
    const keyCheckHex24 = bytesToHexLower(new Uint8Array(macBuf), 12);

    return { kekAesKey, keyCheckHex24 };
  } finally {
    argon2Secret.fill(0);
  }
}

async function wrapKeyringSecrets(params: {
  passphrase: string;
  kdfCost: Argon2CostParams;
  keyId: string;
  keyIdBytes: Uint8Array;
  mlKemPublicKey: Uint8Array;
  mlKemSecretKey: Uint8Array;
  x25519PublicKey: Uint8Array;
  x25519SecretKey: Uint8Array;
  vaultMasterFilenameSecret: Uint8Array;
}): Promise<UnlockedPqcKeyring> {
  if (!params.passphrase) {
    throw new Error("Passphrase must not be empty.");
  }

  const webCrypto = getWebCrypto();
  const validatedCost = validateArgon2Cost(params.kdfCost);

  const kdfSalt = new Uint8Array(ARGON2_SALT_BYTES);
  const wrapIv = new Uint8Array(GCM_IV_BYTES);
  webCrypto.getRandomValues(kdfSalt);
  webCrypto.getRandomValues(wrapIv);

  const { kekAesKey, keyCheckHex24 } = await deriveKeyringWrappingKeys(
    params.passphrase,
    kdfSalt,
    validatedCost,
  );

  const plainSecrets = new Uint8Array(WRAPPED_SECRETS_PLAIN_BYTES);
  plainSecrets.set(params.mlKemSecretKey, 0);
  plainSecrets.set(params.x25519SecretKey, ML_KEM_1024_SECRET_KEY_BYTES);
  plainSecrets.set(
    params.vaultMasterFilenameSecret,
    ML_KEM_1024_SECRET_KEY_BYTES + X25519_KEY_BYTES,
  );

  let wrappedCipherBytes: Uint8Array;
  try {
    const wrapAad = buildKeyringWrapAad({
      version: OGDV2_VERSION,
      suite: PQC_SUITE_ID,
      keyIdBytes: params.keyIdBytes,
      mlKemPublicKey: params.mlKemPublicKey,
      x25519PublicKey: params.x25519PublicKey,
    });

    const cipherBuf = await webCrypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toExactArrayBuffer(wrapIv),
        additionalData: toExactArrayBuffer(wrapAad),
        tagLength: 128,
      },
      kekAesKey,
      toExactArrayBuffer(plainSecrets),
    );
    wrappedCipherBytes = new Uint8Array(cipherBuf);
  } finally {
    plainSecrets.fill(0);
  }

  const kdf: PqcKdfParams = {
    algorithm: "argon2id",
    saltBase64: uint8ToBase64(kdfSalt),
    m: validatedCost.m,
    t: validatedCost.t,
    p: validatedCost.p,
  };

  const envelope: PqcVaultKeyringEnvelope = {
    version: 2,
    suite: PQC_SUITE_ID,
    keyId: params.keyId,
    kdf,
    mlKemPublicKeyBase64: uint8ToBase64(params.mlKemPublicKey),
    x25519PublicKeyBase64: uint8ToBase64(params.x25519PublicKey),
    wrappedSecretsIvBase64: uint8ToBase64(wrapIv),
    wrappedSecretsCiphertextBase64: uint8ToBase64(wrappedCipherBytes),
    keyCheckHex24,
  };

  return {
    keyId: params.keyId,
    keyIdBytes: params.keyIdBytes.slice(),
    mlKemPublicKey: params.mlKemPublicKey.slice(),
    mlKemSecretKey: params.mlKemSecretKey.slice(),
    x25519PublicKey: params.x25519PublicKey.slice(),
    x25519SecretKey: params.x25519SecretKey.slice(),
    vaultMasterFilenameSecret: params.vaultMasterFilenameSecret.slice(),
    keyCheckHex24,
    envelope,
  };
}

interface DecodedEnvelopeFields {
  envelope: PqcVaultKeyringEnvelope;
  keyIdBytes: Uint8Array;
  kdfSalt: Uint8Array;
  kdfCost: Argon2CostParams;
  mlKemPublicKey: Uint8Array;
  x25519PublicKey: Uint8Array;
  wrapIv: Uint8Array;
  wrappedCiphertext: Uint8Array;
  keyCheckBytes: Uint8Array;
}

function validateAndDecodeEnvelope(raw: unknown): DecodedEnvelopeFields {
  if (!raw || typeof raw !== "object") {
    throw new Error("Invalid PQC keyring envelope: expected JSON object.");
  }

  const obj = raw as Record<string, unknown>;
  if (obj.version !== 2) {
    throw new Error(`Unsupported PQC keyring version: ${String(obj.version)}.`);
  }
  if (obj.suite !== PQC_SUITE_ID) {
    throw new Error(`Unsupported PQC keyring suite: ${String(obj.suite)}.`);
  }

  if (typeof obj.keyId !== "string") {
    throw new Error("Invalid PQC keyring keyId.");
  }
  const keyIdBytes = hexToBytes(obj.keyId, KEY_ID_BYTES, "keyId");

  if (!obj.kdf || typeof obj.kdf !== "object") {
    throw new Error("Invalid PQC keyring kdf parameters.");
  }
  const kdfObj = obj.kdf as Record<string, unknown>;
  if (kdfObj.algorithm !== "argon2id") {
    throw new Error(`Unsupported PQC keyring KDF algorithm: ${String(kdfObj.algorithm)}.`);
  }
  if (typeof kdfObj.saltBase64 !== "string") {
    throw new Error("Invalid PQC keyring kdf.saltBase64.");
  }
  const kdfSalt = base64ToUint8(kdfObj.saltBase64);
  if (kdfSalt.byteLength < 8) {
    throw new Error("Invalid PQC keyring salt length: expected at least 8 bytes.");
  }
  const kdfCost = validateArgon2Cost({
    m: Number(kdfObj.m),
    t: Number(kdfObj.t),
    p: Number(kdfObj.p),
  });

  if (
    typeof obj.mlKemPublicKeyBase64 !== "string" ||
    typeof obj.x25519PublicKeyBase64 !== "string" ||
    typeof obj.wrappedSecretsIvBase64 !== "string" ||
    typeof obj.wrappedSecretsCiphertextBase64 !== "string" ||
    typeof obj.keyCheckHex24 !== "string"
  ) {
    throw new Error("Invalid PQC keyring envelope: missing required base64/hex fields.");
  }

  const mlKemPublicKey = base64ToUint8(obj.mlKemPublicKeyBase64);
  if (mlKemPublicKey.byteLength !== ML_KEM_1024_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid ML-KEM-1024 public key length: expected ${ML_KEM_1024_PUBLIC_KEY_BYTES}, got ${mlKemPublicKey.byteLength}.`,
    );
  }

  const x25519PublicKey = base64ToUint8(obj.x25519PublicKeyBase64);
  if (x25519PublicKey.byteLength !== X25519_KEY_BYTES) {
    throw new Error(
      `Invalid X25519 public key length: expected ${X25519_KEY_BYTES}, got ${x25519PublicKey.byteLength}.`,
    );
  }

  const wrapIv = base64ToUint8(obj.wrappedSecretsIvBase64);
  if (wrapIv.byteLength !== GCM_IV_BYTES) {
    throw new Error(
      `Invalid wrappedSecretsIv length: expected ${GCM_IV_BYTES}, got ${wrapIv.byteLength}.`,
    );
  }

  const wrappedCiphertext = base64ToUint8(obj.wrappedSecretsCiphertextBase64);
  if (wrappedCiphertext.byteLength !== WRAPPED_SECRETS_PLAIN_BYTES + GCM_TAG_BYTES) {
    throw new Error(
      `Invalid wrappedSecretsCiphertext length: expected ${WRAPPED_SECRETS_PLAIN_BYTES + GCM_TAG_BYTES}, got ${wrappedCiphertext.byteLength}.`,
    );
  }

  const keyCheckBytes = hexToBytes(obj.keyCheckHex24, 12, "keyCheckHex24");

  const envelope: PqcVaultKeyringEnvelope = {
    version: 2,
    suite: PQC_SUITE_ID,
    keyId: obj.keyId,
    kdf: {
      algorithm: "argon2id",
      saltBase64: kdfObj.saltBase64,
      m: kdfCost.m,
      t: kdfCost.t,
      p: kdfCost.p,
    },
    mlKemPublicKeyBase64: obj.mlKemPublicKeyBase64,
    x25519PublicKeyBase64: obj.x25519PublicKeyBase64,
    wrappedSecretsIvBase64: obj.wrappedSecretsIvBase64,
    wrappedSecretsCiphertextBase64: obj.wrappedSecretsCiphertextBase64,
    keyCheckHex24: obj.keyCheckHex24,
  };

  return {
    envelope,
    keyIdBytes,
    kdfSalt,
    kdfCost,
    mlKemPublicKey,
    x25519PublicKey,
    wrapIv,
    wrappedCiphertext,
    keyCheckBytes,
  };
}

export function serializePqcKeyring(envelope: PqcVaultKeyringEnvelope): string {
  const validated = validateAndDecodeEnvelope(envelope);
  return JSON.stringify(validated.envelope, null, 2);
}

export function parsePqcKeyring(raw: string): PqcVaultKeyringEnvelope {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid PQC keyring JSON.");
  }
  return validateAndDecodeEnvelope(parsed).envelope;
}

export async function generatePqcVaultKeyring(
  passphrase: string,
  kdfCost: Argon2CostParams = DEFAULT_ARGON2_PARAMS,
): Promise<UnlockedPqcKeyring> {
  if (!passphrase) {
    throw new Error("Passphrase must not be empty.");
  }

  const webCrypto = getWebCrypto();
  const mlKemPair = ml_kem1024.keygen();
  const x25519Pair = x25519.keygen();

  const vaultMasterFilenameSecret = new Uint8Array(FILENAME_SECRET_BYTES);
  const keyIdBytes = new Uint8Array(KEY_ID_BYTES);
  webCrypto.getRandomValues(vaultMasterFilenameSecret);
  webCrypto.getRandomValues(keyIdBytes);
  const keyId = bytesToHexLower(keyIdBytes);

  return wrapKeyringSecrets({
    passphrase,
    kdfCost,
    keyId,
    keyIdBytes,
    mlKemPublicKey: mlKemPair.publicKey,
    mlKemSecretKey: mlKemPair.secretKey,
    x25519PublicKey: x25519Pair.publicKey,
    x25519SecretKey: x25519Pair.secretKey,
    vaultMasterFilenameSecret,
  });
}

export async function unlockPqcVaultKeyring(
  envelope: PqcVaultKeyringEnvelope,
  passphrase: string,
): Promise<UnlockedPqcKeyring> {
  const decoded = validateAndDecodeEnvelope(envelope);
  if (!passphrase) {
    throw createPassphraseMismatchError("Passphrase must not be empty.");
  }

  const { kekAesKey, keyCheckHex24 } = await deriveKeyringWrappingKeys(
    passphrase,
    decoded.kdfSalt,
    decoded.kdfCost,
  );

  const computedCheckBytes = hexToBytes(keyCheckHex24, 12, "keyCheckHex24");
  if (!constantTimeEqual(computedCheckBytes, decoded.keyCheckBytes)) {
    throw createPassphraseMismatchError(
      "Incorrect passphrase for PQC vault keyring (keyCheckHex24 mismatch).",
    );
  }

  const wrapAad = buildKeyringWrapAad({
    version: OGDV2_VERSION,
    suite: PQC_SUITE_ID,
    keyIdBytes: decoded.keyIdBytes,
    mlKemPublicKey: decoded.mlKemPublicKey,
    x25519PublicKey: decoded.x25519PublicKey,
  });

  const { subtle } = getWebCrypto();
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toExactArrayBuffer(decoded.wrapIv),
        additionalData: toExactArrayBuffer(wrapAad),
        tagLength: 128,
      },
      kekAesKey,
      toExactArrayBuffer(decoded.wrappedCiphertext),
    );
  } catch {
    throw createPassphraseMismatchError(
      "Failed to unlock PQC vault keyring (wrong passphrase or tampered envelope AAD/ciphertext).",
    );
  }

  const plainBytes = new Uint8Array(plainBuf);
  try {
    if (plainBytes.byteLength !== WRAPPED_SECRETS_PLAIN_BYTES) {
      throw new Error(
        `Unexpected decrypted keyring secret length: expected ${WRAPPED_SECRETS_PLAIN_BYTES}, got ${plainBytes.byteLength}.`,
      );
    }

    const mlKemSecretKey = plainBytes.slice(0, ML_KEM_1024_SECRET_KEY_BYTES);
    const x25519SecretKey = plainBytes.slice(
      ML_KEM_1024_SECRET_KEY_BYTES,
      ML_KEM_1024_SECRET_KEY_BYTES + X25519_KEY_BYTES,
    );
    const vaultMasterFilenameSecret = plainBytes.slice(
      ML_KEM_1024_SECRET_KEY_BYTES + X25519_KEY_BYTES,
      WRAPPED_SECRETS_PLAIN_BYTES,
    );

    const derivedMlKemPub = ml_kem1024.getPublicKey(mlKemSecretKey);
    const derivedX25519Pub = x25519.getPublicKey(x25519SecretKey);
    if (
      !constantTimeEqual(derivedMlKemPub, decoded.mlKemPublicKey) ||
      !constantTimeEqual(derivedX25519Pub, decoded.x25519PublicKey)
    ) {
      throw createPassphraseMismatchError(
        "Unlocked PQC keyring private keys do not match envelope public keys.",
      );
    }

    return {
      keyId: decoded.envelope.keyId,
      keyIdBytes: decoded.keyIdBytes.slice(),
      mlKemPublicKey: decoded.mlKemPublicKey.slice(),
      mlKemSecretKey,
      x25519PublicKey: decoded.x25519PublicKey.slice(),
      x25519SecretKey,
      vaultMasterFilenameSecret,
      keyCheckHex24: decoded.envelope.keyCheckHex24,
      envelope: decoded.envelope,
    };
  } finally {
    plainBytes.fill(0);
  }
}

export async function rotatePqcVaultKeyringPassphrase(
  envelope: PqcVaultKeyringEnvelope,
  oldPassphrase: string,
  newPassphrase: string,
  kdfCost?: Argon2CostParams,
): Promise<UnlockedPqcKeyring> {
  if (!newPassphrase) {
    throw new Error("New passphrase must not be empty.");
  }

  const unlocked = await unlockPqcVaultKeyring(envelope, oldPassphrase);
  const nextCost: Argon2CostParams = kdfCost ?? {
    m: unlocked.envelope.kdf.m,
    t: unlocked.envelope.kdf.t,
    p: unlocked.envelope.kdf.p,
  };

  return wrapKeyringSecrets({
    passphrase: newPassphrase,
    kdfCost: nextCost,
    keyId: unlocked.keyId,
    keyIdBytes: unlocked.keyIdBytes,
    mlKemPublicKey: unlocked.mlKemPublicKey,
    mlKemSecretKey: unlocked.mlKemSecretKey,
    x25519PublicKey: unlocked.x25519PublicKey,
    x25519SecretKey: unlocked.x25519SecretKey,
    vaultMasterFilenameSecret: unlocked.vaultMasterFilenameSecret,
  });
}

interface ParsedOgdv2Header {
  keyIdBytes: Uint8Array;
  hkdfSalt: Uint8Array;
  ivPrefix: Uint8Array;
  totalPlaintextSize: number;
  ephemeralX25519PublicKey: Uint8Array;
  mlKem1024CipherText: Uint8Array;
}

function buildOgdv2Header(params: ParsedOgdv2Header): Uint8Array {
  if (params.keyIdBytes.byteLength !== KEY_ID_BYTES) {
    throw new Error(`Invalid keyIdBytes length: expected ${KEY_ID_BYTES}.`);
  }
  if (params.hkdfSalt.byteLength !== HKDF_SALT_BYTES) {
    throw new Error(`Invalid hkdfSalt length: expected ${HKDF_SALT_BYTES}.`);
  }
  if (params.ivPrefix.byteLength !== IV_PREFIX_BYTES) {
    throw new Error(`Invalid ivPrefix length: expected ${IV_PREFIX_BYTES}.`);
  }
  assertNonNegativeSafeInt(params.totalPlaintextSize, "totalPlaintextSize");
  if (params.ephemeralX25519PublicKey.byteLength !== X25519_KEY_BYTES) {
    throw new Error(`Invalid ephemeralX25519PublicKey length: expected ${X25519_KEY_BYTES}.`);
  }
  if (params.mlKem1024CipherText.byteLength !== ML_KEM_1024_CIPHERTEXT_BYTES) {
    throw new Error(
      `Invalid mlKem1024CipherText length: expected ${ML_KEM_1024_CIPHERTEXT_BYTES}.`,
    );
  }

  const header = new Uint8Array(OGDV2_HEADER_BYTES);
  header.set(OGDV2_MAGIC, 0); // 0..5
  header[6] = OGDV2_VERSION; // 6
  header[7] = OGDV2_SUITE_BYTE; // 7
  header.set(params.keyIdBytes, 8); // 8..15
  header.set(params.hkdfSalt, 16); // 16..31
  header.set(params.ivPrefix, 32); // 32..39
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  view.setBigUint64(40, BigInt(params.totalPlaintextSize), false); // 40..47
  header.set(params.ephemeralX25519PublicKey, 48); // 48..79
  header.set(params.mlKem1024CipherText, 80); // 80..1647

  return header;
}

function parseOgdv2Header(header: Uint8Array): ParsedOgdv2Header {
  if (header.byteLength !== OGDV2_HEADER_BYTES) {
    throw new Error(
      `Invalid OGDV2 header size: expected ${OGDV2_HEADER_BYTES}, got ${header.byteLength}.`,
    );
  }

  for (let i = 0; i < OGDV2_MAGIC.byteLength; i++) {
    if (header[i] !== OGDV2_MAGIC[i]) {
      throw new Error("Invalid OGDV2 header magic.");
    }
  }
  if (header[6] !== OGDV2_VERSION) {
    throw new Error(`Unsupported OGDV2 version: ${header[6]}.`);
  }
  if (header[7] !== OGDV2_SUITE_BYTE) {
    throw new Error(`Unsupported OGDV2 cipher suite: ${header[7]}.`);
  }

  const keyIdBytes = header.slice(8, 16);
  const hkdfSalt = header.slice(16, 32);
  const ivPrefix = header.slice(32, 40);
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const sizeBigInt = view.getBigUint64(40, false);
  if (sizeBigInt > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("OGDV2 totalPlaintextSize exceeds safe integer range.");
  }
  const ephemeralX25519PublicKey = header.slice(48, 80);
  const mlKem1024CipherText = header.slice(80, 1648);

  return {
    keyIdBytes,
    hkdfSalt,
    ivPrefix,
    totalPlaintextSize: Number(sizeBigInt),
    ephemeralX25519PublicKey,
    mlKem1024CipherText,
  };
}

function buildFrameIv(ivPrefix: Uint8Array, frameIndex: number): Uint8Array {
  if (ivPrefix.byteLength !== IV_PREFIX_BYTES) {
    throw new Error(`Invalid ivPrefix length: expected ${IV_PREFIX_BYTES}.`);
  }
  assertValidFrameIndex(frameIndex);

  const iv = new Uint8Array(GCM_IV_BYTES);
  iv.set(ivPrefix, 0);
  const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  view.setUint32(8, frameIndex, false);
  return iv;
}

function buildFrame0Aad(header: Uint8Array, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(OGDV2_HEADER_BYTES + 4 + 1);
  aad.set(header, 0);
  // bytes 1648..1651 are uint32BE(0), already zero-initialized
  aad[OGDV2_HEADER_BYTES + 4] = isFinal ? 1 : 0;
  return aad;
}

function buildContinuationFrameAad(
  keyIdBytes: Uint8Array,
  frameIndex: number,
  isFinal: boolean,
): Uint8Array {
  // "OGDV2\0" (6B) || uint8(2) (1B) || keyIdBytes (8B) || uint32BE(i) (4B) || uint8(isFinal ? 1 : 0) (1B) = 20B
  const aad = new Uint8Array(6 + 1 + KEY_ID_BYTES + 4 + 1);
  aad.set(OGDV2_MAGIC, 0); // 0..5
  aad[6] = OGDV2_VERSION; // 6
  aad.set(keyIdBytes, 7); // 7..14
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  view.setUint32(15, frameIndex, false); // 15..18
  aad[19] = isFinal ? 1 : 0; // 19
  return aad;
}

async function deriveHybridFileAesKey(params: {
  pqSharedSecret: Uint8Array;
  x25519SharedSecret: Uint8Array;
  ephemeralX25519PublicKey: Uint8Array;
  recipientX25519PublicKey: Uint8Array;
  hkdfSalt: Uint8Array;
}): Promise<CryptoKey> {
  if (params.pqSharedSecret.byteLength !== ML_KEM_1024_SHARED_SECRET_BYTES) {
    throw new Error("Invalid ML-KEM-1024 shared secret length.");
  }
  if (params.x25519SharedSecret.byteLength !== X25519_KEY_BYTES) {
    throw new Error("Invalid X25519 shared secret length.");
  }
  assertNonZeroBytes(params.x25519SharedSecret, "X25519 shared secret");

  const ikm = new Uint8Array(
    ML_KEM_1024_SHARED_SECRET_BYTES +
      X25519_KEY_BYTES +
      X25519_KEY_BYTES +
      X25519_KEY_BYTES,
  );
  ikm.set(params.pqSharedSecret, 0);
  ikm.set(params.x25519SharedSecret, 32);
  ikm.set(params.ephemeralX25519PublicKey, 64);
  ikm.set(params.recipientX25519PublicKey, 96);

  try {
    const { subtle } = getWebCrypto();
    const hkdfKey = await subtle.importKey(
      "raw",
      toExactArrayBuffer(ikm),
      { name: "HKDF" },
      false,
      ["deriveKey"],
    );

    return await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-384",
        salt: toExactArrayBuffer(params.hkdfSalt),
        info: toExactArrayBuffer(HKDF_INFO_HYBRID_FILE_AES),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    ikm.fill(0);
  }
}

export async function createPqcFileUploadContext(
  keyring: UnlockedPqcKeyring,
  totalPlaintextSize: number,
): Promise<EncodedFileContext> {
  assertNonNegativeSafeInt(totalPlaintextSize, "totalPlaintextSize");

  const webCrypto = getWebCrypto();
  const kemEncap = ml_kem1024.encapsulate(keyring.mlKemPublicKey);
  const ephX25519 = x25519.keygen();

  let x25519Ss: Uint8Array | undefined;
  try {
    x25519Ss = x25519.getSharedSecret(
      ephX25519.secretKey,
      keyring.x25519PublicKey,
    );
    assertNonZeroBytes(x25519Ss, "X25519 shared secret");

    const hkdfSalt = new Uint8Array(HKDF_SALT_BYTES);
    const ivPrefix = new Uint8Array(IV_PREFIX_BYTES);
    webCrypto.getRandomValues(hkdfSalt);
    webCrypto.getRandomValues(ivPrefix);

    const pqcHeaderBytes = buildOgdv2Header({
      keyIdBytes: keyring.keyIdBytes,
      hkdfSalt,
      ivPrefix,
      totalPlaintextSize,
      ephemeralX25519PublicKey: ephX25519.publicKey,
      mlKem1024CipherText: kemEncap.cipherText,
    });

    return {
      fileSalt: hkdfSalt,
      ivPrefix,
      totalPlaintextSize,
      pqcHeaderBytes,
    };
  } finally {
    kemEncap.sharedSecret.fill(0);
    ephX25519.secretKey.fill(0);
    x25519Ss?.fill(0);
  }
}

interface PqcFilenameKeys {
  sivKey: CryptoKey;
  aesKey: CryptoKey;
}

async function derivePqcFilenameKeys(
  keyring: UnlockedPqcKeyring,
): Promise<PqcFilenameKeys> {
  const { subtle } = getWebCrypto();
  const hkdfBaseKey = await subtle.importKey(
    "raw",
    toExactArrayBuffer(keyring.vaultMasterFilenameSecret),
    { name: "HKDF" },
    false,
    ["deriveKey"],
  );
  const saltBuf = toExactArrayBuffer(keyring.keyIdBytes);

  const [sivKey, aesKey] = await Promise.all([
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-384",
        salt: saltBuf,
        info: toExactArrayBuffer(HKDF_INFO_FN_SIV),
      },
      hkdfBaseKey,
      { name: "HMAC", hash: "SHA-384", length: 384 },
      false,
      ["sign", "verify"],
    ),
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-384",
        salt: saltBuf,
        info: toExactArrayBuffer(HKDF_INFO_FN_AES),
      },
      hkdfBaseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
  ]);

  return { sivKey, aesKey };
}

async function computePqcSegmentIv(
  segment: string,
  parentContext: string,
  sivKey: CryptoKey,
): Promise<Uint8Array> {
  const { subtle } = getWebCrypto();
  const sivInput = textEncoder.encode(`${parentContext}/${segment}`);
  const macBuf = await subtle.sign("HMAC", sivKey, toExactArrayBuffer(sivInput));
  return new Uint8Array(macBuf).slice(0, SIV_IV_BYTES);
}

async function encryptPqcPathSegment(
  segment: string,
  parentContext: string,
  fnKeys: PqcFilenameKeys,
): Promise<string> {
  if (!segment || segment.includes("/") || segment.includes("\\")) {
    throw new Error(`Invalid path segment for encryption: "${segment}".`);
  }

  const { subtle } = getWebCrypto();
  const iv = await computePqcSegmentIv(segment, parentContext, fnKeys.sivKey);
  const plainBytes = textEncoder.encode(segment);
  const aadBytes = textEncoder.encode(parentContext);

  const cipherBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toExactArrayBuffer(iv),
      additionalData: toExactArrayBuffer(aadBytes),
      tagLength: 128,
    },
    fnKeys.aesKey,
    toExactArrayBuffer(plainBytes),
  );

  const cipherBytes = new Uint8Array(cipherBuf);
  const combined = new Uint8Array(SIV_IV_BYTES + cipherBytes.byteLength);
  combined.set(iv, 0);
  combined.set(cipherBytes, SIV_IV_BYTES);

  return `${uint8ToBase64Url(combined)}${ENCRYPTED_SEGMENT_SUFFIX}`;
}

async function decryptPqcPathSegment(
  encodedSegment: string,
  parentContext: string,
  fnKeys: PqcFilenameKeys,
): Promise<string> {
  if (!encodedSegment.endsWith(ENCRYPTED_SEGMENT_SUFFIX)) {
    throw new Error(
      `Invalid encrypted path segment "${encodedSegment}": missing "${ENCRYPTED_SEGMENT_SUFFIX}" suffix.`,
    );
  }

  const payloadB64Url = encodedSegment.slice(0, -ENCRYPTED_SEGMENT_SUFFIX.length);
  const combined = base64UrlToUint8(payloadB64Url);
  if (combined.byteLength < SIV_IV_BYTES + GCM_TAG_BYTES) {
    throw new Error("Invalid encrypted path segment: payload too short.");
  }

  const iv = combined.subarray(0, SIV_IV_BYTES);
  const ciphertextWithTag = combined.subarray(SIV_IV_BYTES);
  const aadBytes = textEncoder.encode(parentContext);

  const { subtle } = getWebCrypto();
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toExactArrayBuffer(iv),
        additionalData: toExactArrayBuffer(aadBytes),
        tagLength: 128,
      },
      fnKeys.aesKey,
      toExactArrayBuffer(ciphertextWithTag),
    );
  } catch {
    throw new Error(
      "Failed to decrypt PQC path segment: authentication tag mismatch.",
    );
  }

  const segment = textDecoder.decode(new Uint8Array(plainBuf));
  if (!segment || segment.includes("/") || segment.includes("\\")) {
    throw new Error("Decrypted PQC path segment is invalid.");
  }

  const expectedIv = await computePqcSegmentIv(
    segment,
    parentContext,
    fnKeys.sivKey,
  );
  if (!constantTimeEqual(iv, expectedIv)) {
    throw new Error("Encrypted PQC path segment failed deterministic SIV check.");
  }

  return segment;
}

async function encryptPqcVaultPath(
  vaultPath: string,
  fnKeys: PqcFilenameKeys,
): Promise<string> {
  const normalized = normalizePathSlashes(vaultPath);
  if (normalized === "") {
    return "";
  }

  const segments = normalized.split("/");
  const encryptedSegments: string[] = [];
  let parentContext = "";

  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      throw new Error(`Invalid vault path segment "${segment}" in "${vaultPath}".`);
    }
    const encrypted = await encryptPqcPathSegment(segment, parentContext, fnKeys);
    encryptedSegments.push(encrypted);
    parentContext = parentContext === "" ? segment : `${parentContext}/${segment}`;
  }

  return encryptedSegments.join("/");
}

async function decryptPqcVaultPath(
  remotePath: string,
  fnKeys: PqcFilenameKeys,
): Promise<string> {
  const normalized = normalizePathSlashes(remotePath);
  if (normalized === "") {
    return "";
  }

  const encodedSegments = normalized.split("/");
  const plainSegments: string[] = [];
  let parentContext = "";

  for (const encodedSegment of encodedSegments) {
    const plain = await decryptPqcPathSegment(
      encodedSegment,
      parentContext,
      fnKeys,
    );
    plainSegments.push(plain);
    parentContext = parentContext === "" ? plain : `${parentContext}/${plain}`;
  }

  return plainSegments.join("/");
}

interface CachedFileKeyEntry {
  key: CryptoKey;
  headerSnapshot: Uint8Array;
}

export async function createPqcHybridCodec(options: {
  keyring: UnlockedPqcKeyring;
  encryptFilenames: boolean;
}): Promise<PayloadCodec> {
  const { keyring } = options;
  const encryptFilenames = Boolean(options.encryptFilenames);
  const mode: EncryptionMode = "pqc";
  const webCrypto = getWebCrypto();
  const { subtle } = webCrypto;

  const fnKeys = await derivePqcFilenameKeys(keyring);
  const fileKeyCache = new Map<string, CachedFileKeyEntry>();

  function buildCacheKey(hkdfSalt: Uint8Array, ivPrefix: Uint8Array): string {
    const combined = new Uint8Array(HKDF_SALT_BYTES + IV_PREFIX_BYTES);
    combined.set(hkdfSalt, 0);
    combined.set(ivPrefix, HKDF_SALT_BYTES);
    return uint8ToBase64(combined);
  }

  function storeCachedFileKey(
    cacheKey: string,
    key: CryptoKey,
    header: Uint8Array,
  ): void {
    if (fileKeyCache.has(cacheKey)) {
      fileKeyCache.delete(cacheKey);
    } else if (fileKeyCache.size >= FILE_KEY_CACHE_LIMIT) {
      const oldest = fileKeyCache.keys().next().value;
      if (oldest !== undefined) {
        fileKeyCache.delete(oldest);
      }
    }
    fileKeyCache.set(cacheKey, {
      key,
      headerSnapshot: header.slice(),
    });
  }

  async function decapsulateHeaderFileKey(
    header: Uint8Array,
    parsed: ParsedOgdv2Header,
  ): Promise<CryptoKey> {
    if (!constantTimeEqual(parsed.keyIdBytes, keyring.keyIdBytes)) {
      throw new Error(
        `OGDV2 keyId mismatch: file uses "${bytesToHexLower(parsed.keyIdBytes)}", unlocked keyring is "${keyring.keyId}".`,
      );
    }

    const cacheKey = buildCacheKey(parsed.hkdfSalt, parsed.ivPrefix);
    const cached = fileKeyCache.get(cacheKey);
    if (cached && constantTimeEqual(cached.headerSnapshot, header)) {
      // Refresh LRU position
      fileKeyCache.delete(cacheKey);
      fileKeyCache.set(cacheKey, cached);
      return cached.key;
    }

    const pqSharedSecret = ml_kem1024.decapsulate(
      parsed.mlKem1024CipherText,
      keyring.mlKemSecretKey,
    );
    let x25519SharedSecret: Uint8Array | undefined;
    try {
      x25519SharedSecret = x25519.getSharedSecret(
        keyring.x25519SecretKey,
        parsed.ephemeralX25519PublicKey,
      );
      assertNonZeroBytes(x25519SharedSecret, "X25519 shared secret");

      const fileKey = await deriveHybridFileAesKey({
        pqSharedSecret,
        x25519SharedSecret,
        ephemeralX25519PublicKey: parsed.ephemeralX25519PublicKey,
        recipientX25519PublicKey: keyring.x25519PublicKey,
        hkdfSalt: parsed.hkdfSalt,
      });

      storeCachedFileKey(cacheKey, fileKey, header);
      return fileKey;
    } finally {
      pqSharedSecret.fill(0);
      x25519SharedSecret?.fill(0);
    }
  }

  return {
    mode,
    encryptFilenames,

    computeEncodedSize(plaintextSize: number, chunkSizeBytes: number): number {
      assertValidChunkSize(chunkSizeBytes);
      assertNonNegativeSafeInt(plaintextSize, "plaintextSize");

      const frame0PlainCap = chunkSizeBytes - OGDV2_HEADER_BYTES - GCM_TAG_BYTES;
      if (plaintextSize <= frame0PlainCap) {
        return OGDV2_HEADER_BYTES + plaintextSize + GCM_TAG_BYTES;
      }

      const nextPlainCap = chunkSizeBytes - GCM_TAG_BYTES;
      const remaining = plaintextSize - frame0PlainCap;
      const fullExtraFrames = Math.floor(remaining / nextPlainCap);
      const tailPlaintext = remaining % nextPlainCap;

      if (tailPlaintext === 0) {
        return (1 + fullExtraFrames) * chunkSizeBytes;
      }
      return (
        (1 + fullExtraFrames) * chunkSizeBytes + tailPlaintext + GCM_TAG_BYTES
      );
    },

    getPlaintextChunkLength(frameIndex: number, chunkSizeBytes: number): number {
      assertValidChunkSize(chunkSizeBytes);
      assertValidFrameIndex(frameIndex);
      if (frameIndex === 0) {
        return chunkSizeBytes - OGDV2_HEADER_BYTES - GCM_TAG_BYTES;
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

      let headerBytes: Uint8Array;
      let parsedHeader: ParsedOgdv2Header;
      let fileKey: CryptoKey;

      if (fileContext?.pqcHeaderBytes) {
        headerBytes = fileContext.pqcHeaderBytes.slice();
        parsedHeader = parseOgdv2Header(headerBytes);
        if (parsedHeader.totalPlaintextSize !== totalPlaintextSize) {
          throw new Error(
            `OGDV2 header totalPlaintextSize (${parsedHeader.totalPlaintextSize}) does not match encodeFrame totalPlaintextSize (${totalPlaintextSize}).`,
          );
        }
        fileKey = await decapsulateHeaderFileKey(headerBytes, parsedHeader);
      } else {
        if (frameIndex !== 0) {
          throw new Error(
            "EncodedFileContext with pqcHeaderBytes is required when encoding frameIndex >= 1.",
          );
        }

        const freshCtx = await createPqcFileUploadContext(
          keyring,
          totalPlaintextSize,
        );
        if (!freshCtx.pqcHeaderBytes) {
          throw new Error("Failed to construct OGDV2 pqcHeaderBytes.");
        }
        headerBytes = freshCtx.pqcHeaderBytes;
        parsedHeader = parseOgdv2Header(headerBytes);
        fileKey = await decapsulateHeaderFileKey(headerBytes, parsedHeader);
      }

      const context: EncodedFileContext = {
        fileSalt: parsedHeader.hkdfSalt.slice(),
        ivPrefix: parsedHeader.ivPrefix.slice(),
        totalPlaintextSize: parsedHeader.totalPlaintextSize,
        pqcHeaderBytes: headerBytes.slice(),
      };

      const iv = buildFrameIv(parsedHeader.ivPrefix, frameIndex);

      if (frameIndex === 0) {
        const aad = buildFrame0Aad(headerBytes, isFinal);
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
        const frame = new Uint8Array(OGDV2_HEADER_BYTES + cipherBytes.byteLength);
        frame.set(headerBytes, 0);
        frame.set(cipherBytes, OGDV2_HEADER_BYTES);
        return { frame, context };
      }

      const aad = buildContinuationFrameAad(
        parsedHeader.keyIdBytes,
        frameIndex,
        isFinal,
      );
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
        if (encodedChunk.byteLength < OGDV2_HEADER_BYTES + GCM_TAG_BYTES) {
          throw new Error(
            `Invalid OGDV2 frame 0 length (${encodedChunk.byteLength}): expected at least ${OGDV2_HEADER_BYTES + GCM_TAG_BYTES} bytes.`,
          );
        }

        const header = encodedChunk.subarray(0, OGDV2_HEADER_BYTES);
        const ciphertextWithTag = encodedChunk.subarray(OGDV2_HEADER_BYTES);
        const parsed = parseOgdv2Header(header);

        const fileKey = await decapsulateHeaderFileKey(header, parsed);
        const iv = buildFrameIv(parsed.ivPrefix, 0);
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
            "OGDV2 frame 0 decryption failed: authentication tag mismatch (wrong key, tampered KEM ciphertext/header, or truncated stream).",
          );
        }

        const plaintext = new Uint8Array(plainBuf);
        if (isFinal && plaintext.byteLength !== parsed.totalPlaintextSize) {
          throw new Error(
            `OGDV2 single-frame length mismatch: header declares ${parsed.totalPlaintextSize} bytes, decrypted ${plaintext.byteLength} bytes.`,
          );
        }

        return {
          plaintext,
          context: {
            fileSalt: parsed.hkdfSalt.slice(),
            ivPrefix: parsed.ivPrefix.slice(),
            totalPlaintextSize: parsed.totalPlaintextSize,
            pqcHeaderBytes: header.slice(),
          },
        };
      }

      if (!fileContext?.pqcHeaderBytes) {
        throw new Error(
          "DecodedFileContext with pqcHeaderBytes is required when decoding frameIndex >= 1.",
        );
      }
      if (encodedChunk.byteLength < GCM_TAG_BYTES) {
        throw new Error(
          `Invalid OGDV2 frame ${frameIndex} length (${encodedChunk.byteLength}): expected at least ${GCM_TAG_BYTES} bytes.`,
        );
      }

      const header = fileContext.pqcHeaderBytes;
      const parsed = parseOgdv2Header(header);
      const fileKey = await decapsulateHeaderFileKey(header, parsed);
      const iv = buildFrameIv(parsed.ivPrefix, frameIndex);
      const aad = buildContinuationFrameAad(
        parsed.keyIdBytes,
        frameIndex,
        isFinal,
      );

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
          `OGDV2 frame ${frameIndex} decryption failed: authentication tag mismatch (tampered/swapped frame or truncated stream).`,
        );
      }

      return {
        plaintext: new Uint8Array(plainBuf),
        context: {
          fileSalt: parsed.hkdfSalt.slice(),
          ivPrefix: parsed.ivPrefix.slice(),
          totalPlaintextSize: parsed.totalPlaintextSize,
          pqcHeaderBytes: header.slice(),
        },
      };
    },

    async encodePath(vaultPath: string): Promise<string> {
      if (!encryptFilenames) {
        return normalizePathSlashes(vaultPath);
      }
      return encryptPqcVaultPath(vaultPath, fnKeys);
    },

    async decodePath(remotePath: string): Promise<string> {
      if (!encryptFilenames) {
        return normalizePathSlashes(remotePath);
      }
      return decryptPqcVaultPath(remotePath, fnKeys);
    },
  };
}
