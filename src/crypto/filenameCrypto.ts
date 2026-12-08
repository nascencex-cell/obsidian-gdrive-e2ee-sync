import {
  DerivedVaultKeys,
  GCM_TAG_BYTES,
  base64UrlToUint8,
  uint8ToBase64Url,
} from "./e2ee";

const ENCRYPTED_SEGMENT_SUFFIX = ".ogd";
const SIV_IV_BYTES = 12;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto API (globalThis.crypto.subtle) is unavailable.");
  }
  return subtle;
}

function toExactArrayBuffer(u8: Uint8Array): ArrayBuffer {
  if (u8.buffer instanceof ArrayBuffer) {
    return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  }
  const copy = new Uint8Array(u8.byteLength);
  copy.set(u8);
  return copy.buffer;
}

function normalizeSlashPath(input: string): string {
  return input
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

async function computeDeterministicIv(
  segment: string,
  parentContext: string,
  keys: DerivedVaultKeys,
): Promise<Uint8Array> {
  const subtle = getSubtleCrypto();
  const sivInput = textEncoder.encode(`${parentContext}/${segment}`);
  const macBuf = await subtle.sign(
    "HMAC",
    keys.filenameSivKey,
    toExactArrayBuffer(sivInput),
  );
  return new Uint8Array(macBuf).slice(0, SIV_IV_BYTES);
}

export async function encryptPathSegment(
  segment: string,
  parentContext: string,
  keys: DerivedVaultKeys,
): Promise<string> {
  if (!segment || segment.includes("/") || segment.includes("\\")) {
    throw new Error(`Invalid path segment for encryption: "${segment}".`);
  }

  const subtle = getSubtleCrypto();
  const iv = await computeDeterministicIv(segment, parentContext, keys);
  const plaintextBytes = textEncoder.encode(segment);
  const aadBytes = textEncoder.encode(parentContext);

  const cipherBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toExactArrayBuffer(iv),
      additionalData: toExactArrayBuffer(aadBytes),
      tagLength: 128,
    },
    keys.filenameAesKey,
    toExactArrayBuffer(plaintextBytes),
  );

  const cipherBytes = new Uint8Array(cipherBuf);
  const combined = new Uint8Array(SIV_IV_BYTES + cipherBytes.byteLength);
  combined.set(iv, 0);
  combined.set(cipherBytes, SIV_IV_BYTES);

  return `${uint8ToBase64Url(combined)}${ENCRYPTED_SEGMENT_SUFFIX}`;
}

export async function decryptPathSegment(
  encodedSegment: string,
  parentContext: string,
  keys: DerivedVaultKeys,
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

  const subtle = getSubtleCrypto();
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toExactArrayBuffer(iv),
        additionalData: toExactArrayBuffer(aadBytes),
        tagLength: 128,
      },
      keys.filenameAesKey,
      toExactArrayBuffer(ciphertextWithTag),
    );
  } catch {
    throw new Error(
      "Failed to decrypt path segment: authentication tag mismatch (wrong key or parent directory context).",
    );
  }

  const segment = textDecoder.decode(new Uint8Array(plainBuf));
  if (!segment || segment.includes("/") || segment.includes("\\")) {
    throw new Error("Decrypted path segment is invalid.");
  }

  const expectedIv = await computeDeterministicIv(segment, parentContext, keys);
  let diff = 0;
  for (let i = 0; i < SIV_IV_BYTES; i++) {
    diff |= iv[i] ^ expectedIv[i];
  }
  if (diff !== 0) {
    throw new Error("Encrypted path segment failed deterministic SIV verification.");
  }

  return segment;
}

export async function encryptVaultPath(
  vaultPath: string,
  keys: DerivedVaultKeys,
): Promise<string> {
  const normalized = normalizeSlashPath(vaultPath);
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
    const encrypted = await encryptPathSegment(segment, parentContext, keys);
    encryptedSegments.push(encrypted);
    parentContext = parentContext === "" ? segment : `${parentContext}/${segment}`;
  }

  return encryptedSegments.join("/");
}

export async function decryptVaultPath(
  remotePath: string,
  keys: DerivedVaultKeys,
): Promise<string> {
  const normalized = normalizeSlashPath(remotePath);
  if (normalized === "") {
    return "";
  }

  const encodedSegments = normalized.split("/");
  const plainSegments: string[] = [];
  let parentContext = "";

  for (const encodedSegment of encodedSegments) {
    const plain = await decryptPathSegment(encodedSegment, parentContext, keys);
    plainSegments.push(plain);
    parentContext = parentContext === "" ? plain : `${parentContext}/${plain}`;
  }

  return plainSegments.join("/");
}
