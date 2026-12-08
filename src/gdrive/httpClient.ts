import { requestUrl } from "obsidian";
import type { HttpClient, HttpRequestOptions, HttpResponse } from "../types";

/**
 * Converts a Uint8Array view into an exact-length standalone ArrayBuffer,
 * ensuring no leading or trailing bytes from a larger backing buffer leak
 * into Obsidian's requestUrl binary bodies or WebCrypto calls.
 */
export function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Case-insensitive header lookup over a string-keyed header dictionary.
 */
export function getHeaderInsensitive(
  headers: Record<string, string>,
  name: string
): string | undefined {
  const target = name.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, target)) {
    return headers[target];
  }
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      return value;
    }
  }
  return undefined;
}

/**
 * Mobile-compatible HttpClient backed exclusively by Obsidian's requestUrl API.
 * Uses throw: false so callers can handle non-2xx statuses such as HTTP 308
 * (Resume Incomplete), 428/400 (OAuth device polling), and 429/5xx retries.
 */
export class ObsidianHttpClient implements HttpClient {
  async request(options: HttpRequestOptions): Promise<HttpResponse> {
    const reqParams: {
      url: string;
      method: string;
      throw: boolean;
      headers?: Record<string, string>;
      body?: string | ArrayBuffer;
      contentType?: string;
    } = {
      url: options.url,
      method: options.method ?? "GET",
      throw: false,
    };

    if (options.headers) {
      reqParams.headers = options.headers;
    }
    if (options.body !== undefined) {
      reqParams.body = options.body;
    }
    if (options.contentType !== undefined) {
      reqParams.contentType = options.contentType;
    }

    const res = await requestUrl(reqParams);

    const normalizedHeaders: Record<string, string> = {};
    if (res.headers) {
      for (const [key, value] of Object.entries(res.headers)) {
        normalizedHeaders[key.toLowerCase()] = value;
      }
    }

    let text = "";
    try {
      text = typeof res.text === "string" ? res.text : "";
    } catch {
      text = "";
    }

    let arrayBuffer: ArrayBuffer = new ArrayBuffer(0);
    try {
      if (res.arrayBuffer instanceof ArrayBuffer) {
        arrayBuffer = res.arrayBuffer;
      }
    } catch {
      arrayBuffer = new ArrayBuffer(0);
    }

    let parsedJson: unknown = null;
    try {
      const candidate = res.json;
      parsedJson = candidate === undefined ? null : candidate;
    } catch {
      parsedJson = null;
    }

    return {
      status: res.status,
      headers: normalizedHeaders,
      text,
      json: parsedJson,
      arrayBuffer,
    };
  }
}
