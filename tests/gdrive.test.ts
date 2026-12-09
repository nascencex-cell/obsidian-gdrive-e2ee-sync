import { afterEach, describe, expect, it, vi } from "vitest";
import http from "node:http";
import { Platform, __setMockRequestUrl } from "./mocks/obsidian";
import {
  DRIVE_CHUNK_ALIGNMENT,
  type HttpClient,
  type HttpRequestOptions,
  type HttpResponse,
  type OAuthTokens,
} from "../src/types";
import {
  ObsidianHttpClient,
  getHeaderInsensitive,
  toExactArrayBuffer,
} from "../src/gdrive/httpClient";
import {
  GDriveAuthError,
  TokenManager,
  buildPkceAuthRequest,
  exchangeAuthCodeForTokens,
  getDriveScopeUrl,
  parseAuthCallbackInput,
  pollDeviceCodeTokens,
  runDesktopLoopbackAuth,
  startDeviceCodeAuth,
} from "../src/gdrive/oauth";
import {
  GoogleDriveClient,
  RemotePreconditionError,
  validateAppProperties,
} from "../src/gdrive/driveClient";

function makeJsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): HttpResponse {
  const text = body === null || body === undefined ? "" : JSON.stringify(body);
  const encoded = new TextEncoder().encode(text);
  return {
    status,
    headers,
    text,
    json: body ?? null,
    arrayBuffer: toExactArrayBuffer(encoded),
  };
}

function makeBinaryResponse(
  status: number,
  bytes: Uint8Array,
  headers: Record<string, string> = {}
): HttpResponse {
  return {
    status,
    headers,
    text: "",
    json: null,
    arrayBuffer: toExactArrayBuffer(bytes),
  };
}

function createPatternBytes(length: number, seed = 17): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (i * 31 + seed) & 0xff;
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

afterEach(() => {
  __setMockRequestUrl(null);
  Platform.isDesktop = true;
  Platform.isDesktopApp = true;
  Platform.isMobile = false;
  Platform.isMobileApp = false;
});

describe("httpClient", () => {
  it("toExactArrayBuffer slices subarray without leaking backing buffer bytes", () => {
    const backing = new Uint8Array([10, 20, 30, 40, 50, 60]);
    const sub = backing.subarray(2, 5); // [30, 40, 50]
    const exact = toExactArrayBuffer(sub);
    expect(exact.byteLength).toBe(3);
    expect(Array.from(new Uint8Array(exact))).toEqual([30, 40, 50]);
  });

  it("getHeaderInsensitive matches keys regardless of casing", () => {
    const headers = {
      Location: "https://upload.example/session-1",
      "Content-Range": "bytes 0-100/200",
    };
    expect(getHeaderInsensitive(headers, "location")).toBe(
      "https://upload.example/session-1"
    );
    expect(getHeaderInsensitive(headers, "CONTENT-RANGE")).toBe(
      "bytes 0-100/200"
    );
    expect(getHeaderInsensitive(headers, "x-missing")).toBeUndefined();
  });

  it("ObsidianHttpClient passes throw: false, lowercases headers, and tolerates non-JSON responses", async () => {
    let seenThrow: boolean | undefined;
    __setMockRequestUrl(async (req) => {
      if (typeof req !== "string") {
        seenThrow = req.throw;
      }
      return {
        status: 308,
        headers: {
          Range: "bytes=0-262143",
          Location: "https://example.com/upload",
        },
        text: "",
        arrayBuffer: new ArrayBuffer(0),
        get json() {
          throw new SyntaxError("Unexpected end of JSON input");
        },
      };
    });

    const client = new ObsidianHttpClient();
    const res = await client.request({
      url: "https://example.com/upload",
      method: "PUT",
    });

    expect(seenThrow).toBe(false);
    expect(res.status).toBe(308);
    expect(res.headers["range"]).toBe("bytes=0-262143");
    expect(res.headers["location"]).toBe("https://example.com/upload");
    expect(res.json).toBeNull();
  });

  it("ObsidianHttpClient parses JSON from response text without reading res.json", async () => {
    let jsonGetterAccessed = false;
    __setMockRequestUrl(async () => ({
      status: 200,
      headers: { "Content-Type": "application/json" },
      text: JSON.stringify({ id: "file-123", name: "note.md" }),
      arrayBuffer: new ArrayBuffer(0),
      get json(): unknown {
        jsonGetterAccessed = true;
        return { shouldNotBeRead: true };
      },
    }));

    const client = new ObsidianHttpClient();
    const okRes = await client.request({
      url: "https://www.googleapis.com/drive/v3/files/file-123",
      method: "GET",
    });

    expect(jsonGetterAccessed).toBe(false);
    expect(okRes.json).toEqual({ id: "file-123", name: "note.md" });

    __setMockRequestUrl(async () => ({
      status: 502,
      headers: { "Content-Type": "text/html" },
      text: "<html>Bad Gateway</html>",
      arrayBuffer: new ArrayBuffer(0),
      json: null,
    }));

    const htmlRes = await client.request({
      url: "https://www.googleapis.com/drive/v3/files/file-123",
      method: "GET",
    });
    expect(htmlRes.json).toBeNull();
  });
});

describe("oauth", () => {
  it("getDriveScopeUrl returns expected Google Drive OAuth scopes", () => {
    expect(getDriveScopeUrl("drive.file")).toBe(
      "https://www.googleapis.com/auth/drive.file"
    );
    expect(getDriveScopeUrl("drive")).toBe(
      "https://www.googleapis.com/auth/drive"
    );
  });

  it("buildPkceAuthRequest builds valid S256 PKCE authorization URL", async () => {
    const req = await buildPkceAuthRequest({
      clientId: "test-client-id.apps.googleusercontent.com",
      scopeMode: "drive.file",
      redirectUri: "http://127.0.0.1:41234/callback",
    });

    const parsed = new URL(req.authUrl);
    expect(parsed.origin + parsed.pathname).toBe(
      "https://accounts.google.com/o/oauth2/v2/auth"
    );
    expect(parsed.searchParams.get("client_id")).toBe(
      "test-client-id.apps.googleusercontent.com"
    );
    expect(parsed.searchParams.get("redirect_uri")).toBe(
      "http://127.0.0.1:41234/callback"
    );
    expect(parsed.searchParams.get("response_type")).toBe("code");
    expect(parsed.searchParams.get("access_type")).toBe("offline");
    expect(parsed.searchParams.get("prompt")).toBe("consent");
    expect(parsed.searchParams.get("scope")).toBe(
      "https://www.googleapis.com/auth/drive.file"
    );
    expect(parsed.searchParams.get("code_challenge_method")).toBe("S256");
    expect(parsed.searchParams.get("state")).toBe(req.state);

    // Independently verify S256 challenge matches SHA-256(codeVerifier) in Base64URL
    const verifierBytes = new TextEncoder().encode(req.codeVerifier);
    const digest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      toExactArrayBuffer(verifierBytes)
    );
    const expectedChallenge = btoa(
      String.fromCharCode(...new Uint8Array(digest))
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
    expect(parsed.searchParams.get("code_challenge")).toBe(expectedChallenge);
  });

  it("parseAuthCallbackInput handles loopback URL, obsidian URI, raw code, state check, and OAuth errors", () => {
    expect(
      parseAuthCallbackInput(
        "http://127.0.0.1:50505/callback?code=4/0Acode_one&state=state-abc",
        "state-abc"
      )
    ).toBe("4/0Acode_one");

    expect(
      parseAuthCallbackInput(
        "obsidian://encrypted-drive-sync-auth?code=4/0Amobile_code&state=st-99",
        "st-99"
      )
    ).toBe("4/0Amobile_code");

    expect(parseAuthCallbackInput("  4/0Araw_code_only  ", "st-99")).toBe(
      "4/0Araw_code_only"
    );

    expect(() =>
      parseAuthCallbackInput(
        "http://127.0.0.1:50505/callback?code=abc&state=wrong",
        "expected"
      )
    ).toThrow(/state mismatch/i);

    expect(() =>
      parseAuthCallbackInput(
        "obsidian://encrypted-drive-sync-auth?error=access_denied&error_description=User+denied"
      )
    ).toThrow(/access_denied/i);
  });

  it("exchangeAuthCodeForTokens posts x-www-form-urlencoded payload and parses tokens", async () => {
    const calls: HttpRequestOptions[] = [];
    const mockHttp: HttpClient = {
      async request(opts) {
        calls.push(opts);
        return makeJsonResponse(200, {
          access_token: "ya29.fresh-access",
          refresh_token: "1//refresh-token",
          expires_in: 3600,
          scope: "https://www.googleapis.com/auth/drive.file",
          token_type: "Bearer",
        });
      },
    };

    const tokens = await exchangeAuthCodeForTokens(mockHttp, {
      clientId: "cid-1",
      clientSecret: "csec-1",
      code: "auth-code-123",
      codeVerifier: "verifier-xyz",
      redirectUri: "http://127.0.0.1:9999/callback",
    });

    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://oauth2.googleapis.com/token");
    expect(calls[0].method).toBe("POST");
    const sent = new URLSearchParams(String(calls[0].body));
    expect(sent.get("grant_type")).toBe("authorization_code");
    expect(sent.get("code")).toBe("auth-code-123");
    expect(sent.get("code_verifier")).toBe("verifier-xyz");
    expect(tokens.accessToken).toBe("ya29.fresh-access");
    expect(tokens.refreshToken).toBe("1//refresh-token");
    expect(tokens.expiresAt).toBeGreaterThan(Date.now());
  });

  it("runDesktopLoopbackAuth guards against mobile and completes loopback callback on desktop", async () => {
    Platform.isDesktop = false;
    Platform.isDesktopApp = false;
    const dummyHttp: HttpClient = {
      async request() {
        return makeJsonResponse(200, {});
      },
    };
    await expect(
      runDesktopLoopbackAuth(dummyHttp, {
        clientId: "cid",
        clientSecret: "csec",
        scopeMode: "drive.file",
        openBrowser: () => {},
      })
    ).rejects.toThrow(GDriveAuthError);

    Platform.isDesktop = true;
    Platform.isDesktopApp = true;
    const mockHttp: HttpClient = {
      async request(opts) {
        expect(opts.url).toBe("https://oauth2.googleapis.com/token");
        const params = new URLSearchParams(String(opts.body));
        expect(params.get("code")).toBe("loopback-code-777");
        return makeJsonResponse(200, {
          access_token: "ya29.loopback",
          refresh_token: "1//loopback-refresh",
          expires_in: 3600,
          scope: "https://www.googleapis.com/auth/drive.file",
          token_type: "Bearer",
        });
      },
    };

    const tokens = await runDesktopLoopbackAuth(mockHttp, {
      clientId: "cid",
      clientSecret: "csec",
      scopeMode: "drive.file",
      timeoutMs: 5000,
      openBrowser: (authUrl) => {
        const parsed = new URL(authUrl);
        const redirectUri = parsed.searchParams.get("redirect_uri")!;
        const state = parsed.searchParams.get("state")!;
        const callbackUrl = `${redirectUri}?code=loopback-code-777&state=${encodeURIComponent(state)}`;
        http.get(callbackUrl, (res) => {
          res.resume();
        });
      },
    });

    expect(tokens.accessToken).toBe("ya29.loopback");
    expect(tokens.refreshToken).toBe("1//loopback-refresh");
  });

  it("Device Code flow handles authorization_pending, slow_down (+5s), and AbortSignal", async () => {
    const promptHttp: HttpClient = {
      async request(opts) {
        expect(opts.url).toBe("https://oauth2.googleapis.com/device/code");
        const body = new URLSearchParams(String(opts.body));
        expect(body.get("client_id")).toBe("tv-client-id");
        expect(body.get("scope")).toBe(
          "https://www.googleapis.com/auth/drive.file"
        );
        return makeJsonResponse(200, {
          device_code: "dev-code-1",
          user_code: "ABCD-EFGH",
          verification_url: "https://www.google.com/device",
          expires_in: 1800,
          interval: 5,
        });
      },
    };

    const prompt = await startDeviceCodeAuth(promptHttp, {
      clientId: "tv-client-id",
      scopeMode: "drive.file",
    });
    expect(prompt.userCode).toBe("ABCD-EFGH");
    expect(prompt.intervalSeconds).toBe(5);

    const pollResponses: HttpResponse[] = [
      makeJsonResponse(428, { error: "authorization_pending" }),
      makeJsonResponse(400, { error: "slow_down" }),
      makeJsonResponse(200, {
        access_token: "ya29.device-ok",
        refresh_token: "1//device-refresh",
        expires_in: 3600,
        scope: "https://www.googleapis.com/auth/drive.file",
        token_type: "Bearer",
      }),
    ];
    let pollIdx = 0;
    const sleepCalls: number[] = [];

    const pollHttp: HttpClient = {
      async request(opts) {
        const body = new URLSearchParams(String(opts.body));
        expect(body.get("grant_type")).toBe(
          "urn:ietf:params:oauth:grant-type:device_code"
        );
        return pollResponses[pollIdx++];
      },
    };

    const tokens = await pollDeviceCodeTokens(pollHttp, {
      clientId: "tv-client-id",
      clientSecret: "tv-secret",
      deviceCode: prompt.deviceCode,
      intervalSeconds: 5,
      sleepFn: async (ms) => {
        sleepCalls.push(ms);
      },
    });

    expect(tokens.accessToken).toBe("ya29.device-ok");
    expect(tokens.refreshToken).toBe("1//device-refresh");
    expect(sleepCalls).toEqual([5000, 10000]);

    // Verify clean abort via AbortSignal
    const controller = new AbortController();
    const pendingHttp: HttpClient = {
      async request() {
        return makeJsonResponse(428, { error: "authorization_pending" });
      },
    };

    await expect(
      pollDeviceCodeTokens(pendingHttp, {
        clientId: "tv-client-id",
        clientSecret: "tv-secret",
        deviceCode: "dev-code-2",
        intervalSeconds: 5,
        signal: controller.signal,
        sleepFn: async () => {
          controller.abort();
        },
      })
    ).rejects.toThrow(/cancel|abort/i);
  });

  it("TokenManager uses single-flight refresh lock and preserves refreshToken when Google omits it", async () => {
    let refreshRequests = 0;
    let currentTokens: OAuthTokens = {
      accessToken: "ya29.expired",
      refreshToken: "1//original-refresh",
      expiresAt: Date.now() + 10_000, // Within 60s refresh window
      scope: "https://www.googleapis.com/auth/drive.file",
      tokenType: "Bearer",
    };

    const mockHttp: HttpClient = {
      async request(opts) {
        refreshRequests += 1;
        const body = new URLSearchParams(String(opts.body));
        expect(body.get("grant_type")).toBe("refresh_token");
        expect(body.get("refresh_token")).toBe("1//original-refresh");
        await new Promise((r) => setTimeout(r, 15));
        // Google omits refresh_token on refresh responses
        return makeJsonResponse(200, {
          access_token: "ya29.refreshed-token",
          expires_in: 3600,
          token_type: "Bearer",
        });
      },
    };

    const onTokensUpdated = vi.fn(async (updated: OAuthTokens) => {
      currentTokens = updated;
    });

    const manager = new TokenManager(mockHttp, {
      getCredentials: () => ({
        clientId: "cid",
        clientSecret: "csec",
        tokens: currentTokens,
      }),
      onTokensUpdated,
    });

    const results = await Promise.all([
      manager.getValidAccessToken(),
      manager.getValidAccessToken(),
      manager.getValidAccessToken(),
      manager.getValidAccessToken(),
      manager.getValidAccessToken(),
    ]);

    expect(refreshRequests).toBe(1);
    expect(onTokensUpdated).toHaveBeenCalledTimes(1);
    expect(results).toEqual([
      "ya29.refreshed-token",
      "ya29.refreshed-token",
      "ya29.refreshed-token",
      "ya29.refreshed-token",
      "ya29.refreshed-token",
    ]);
    expect(currentTokens.refreshToken).toBe("1//original-refresh");

    // Subsequent call uses fresh cached token without hitting network
    const cached = await manager.getValidAccessToken();
    expect(cached).toBe("ya29.refreshed-token");
    expect(refreshRequests).toBe(1);
  });
});

describe("driveClient", () => {
  it("validateAppProperties enforces <= 124 UTF-8 bytes including multi-byte CJK characters", () => {
    // Exactly 124 ASCII bytes: key(1) + value(123) = 124 -> OK
    expect(() =>
      validateAppProperties({ k: "a".repeat(123) })
    ).not.toThrow();

    // 125 ASCII bytes -> throws
    expect(() => validateAppProperties({ k: "a".repeat(124) })).toThrow(
      /124-byte/i
    );

    // CJK characters are 3 UTF-8 bytes each: 41 chars = 123B + key "a"(1B) = 124B -> OK
    expect(() =>
      validateAppProperties({ a: "中".repeat(41) })
    ).not.toThrow();

    // 42 CJK chars = 126 UTF-8 bytes (even though JS .length is only 42!) -> throws
    expect(() => validateAppProperties({ a: "中".repeat(42) })).toThrow(
      /124-byte/i
    );
  });

  it("ensureRootFolder escapes single quotes in folder name and handles cached/trashed fallback", async () => {
    const requests: HttpRequestOptions[] = [];
    const mockHttp: HttpClient = {
      async request(opts) {
        requests.push(opts);
        if (opts.url.includes("/files/stale-id?")) {
          return makeJsonResponse(200, {
            id: "stale-id",
            name: "O'Brien's Vault",
            mimeType: "application/vnd.google-apps.folder",
            trashed: true,
          });
        }
        if (opts.method === "GET" && opts.url.includes("?q=")) {
          return makeJsonResponse(200, { files: [] });
        }
        if (opts.method === "POST" && opts.url.includes("/drive/v3/files")) {
          const body = JSON.parse(String(opts.body)) as Record<string, unknown>;
          return makeJsonResponse(200, {
            id: "new-root-id",
            name: body.name,
            mimeType: body.mimeType,
            appProperties: body.appProperties ?? {},
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const result = await client.ensureRootFolder("O'Brien's Vault", "stale-id", {
      m: "e",
      kc: "0123456789abcdef",
    });

    expect(result.id).toBe("new-root-id");
    expect(result.appProperties).toEqual({ m: "e", kc: "0123456789abcdef" });
    const searchUrl = new URL(requests[1].url);
    expect(searchUrl.searchParams.get("q")).toContain(
      "name = 'O\\'Brien\\'s Vault'"
    );
  });

  it("listVaultTree handles multi-page pagination and nested CJK folders", async () => {
    const mockHttp: HttpClient = {
      async request(opts) {
        const url = new URL(opts.url);
        const q = url.searchParams.get("q") ?? "";
        const pageToken = url.searchParams.get("pageToken");

        if (q.includes("'root-id' in parents") && !pageToken) {
          return makeJsonResponse(200, {
            nextPageToken: "page-2",
            files: [
              {
                id: "f-1",
                name: "README.md",
                mimeType: "text/markdown",
                size: "128",
                md5Checksum: "md5-1",
                modifiedTime: "2026-01-01T00:00:00.000Z",
                parents: ["root-id"],
                appProperties: { m: "p" },
              },
              {
                id: "dir-cjk",
                name: "研究笔记",
                mimeType: "application/vnd.google-apps.folder",
                parents: ["root-id"],
              },
            ],
          });
        }

        if (q.includes("'root-id' in parents") && pageToken === "page-2") {
          return makeJsonResponse(200, {
            files: [
              {
                id: "f-2",
                name: "todo.md",
                mimeType: "text/markdown",
                size: "64",
                modifiedTime: "2026-01-02T00:00:00.000Z",
                parents: ["root-id"],
              },
            ],
          });
        }

        if (q.includes("'dir-cjk' in parents")) {
          return makeJsonResponse(200, {
            files: [
              {
                id: "dir-nested",
                name: "子目录",
                mimeType: "application/vnd.google-apps.folder",
                parents: ["dir-cjk"],
              },
            ],
          });
        }

        if (q.includes("'dir-nested' in parents")) {
          return makeJsonResponse(200, {
            files: [
              {
                id: "f-cjk",
                name: "论文草稿.md",
                mimeType: "text/markdown",
                size: "2048",
                md5Checksum: "md5-cjk",
                modifiedTime: "2026-01-03T12:00:00.000Z",
                parents: ["dir-nested"],
                appProperties: { m: "e", fn: "0" },
              },
            ],
          });
        }

        throw new Error(`Unexpected list query: ${q}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const records = await client.listVaultTree("root-id");

    expect(records.map((r) => r.remotePath)).toEqual([
      "README.md",
      "todo.md",
      "研究笔记/子目录/论文草稿.md",
    ]);
    expect(records[2].size).toBe(2048);
    expect(records[2].appProperties).toEqual({ m: "e", fn: "0" });

    // Folder cache should already know 研究笔记/子目录 without additional HTTP calls
    const cachedParentId = await client.ensureRemoteParentFolder(
      "root-id",
      "研究笔记/子目录/新文件.md"
    );
    expect(cachedParentId).toBe("dir-nested");
  });

  it("uploadFileChunked performs multi-chunk HTTP 308 resumable upload with exact Content-Range headers", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT; // 262144 (256 KiB)
    const totalSize = chunkSize * 2 + 12345; // 3 chunks
    const payload = createPatternBytes(totalSize, 42);
    const receivedBuf = new Uint8Array(totalSize);
    const contentRanges: string[] = [];
    const progressValues: number[] = [];
    const sessionsCreated: string[] = [];

    const sessionUrl = "https://www.googleapis.com/upload/drive/v3/files?upload_id=sess-multi";

    const mockHttp: HttpClient = {
      async request(opts) {
        if (opts.method === "POST" && opts.url.includes("uploadType=resumable")) {
          return makeJsonResponse(200, null, { location: sessionUrl });
        }
        if (opts.method === "PUT" && opts.url === sessionUrl) {
          const range = getHeaderInsensitive(opts.headers ?? {}, "content-range")!;
          contentRanges.push(range);
          const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(range);
          expect(match).not.toBeNull();
          const start = Number(match![1]);
          const end = Number(match![2]);
          const bodyBytes = new Uint8Array(opts.body as ArrayBuffer);
          expect(bodyBytes.byteLength).toBe(end - start + 1);
          receivedBuf.set(bodyBytes, start);

          if (end + 1 < totalSize) {
            return makeJsonResponse(308, null, { range: `bytes=0-${end}` });
          }
          return makeJsonResponse(200, {
            id: "uploaded-file-1",
            name: "video.bin",
            mimeType: "application/octet-stream",
            size: String(totalSize),
            md5Checksum: "abc123",
            modifiedTime: "2026-02-01T00:00:00.000Z",
            appProperties: { m: "e" },
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const record = await client.uploadFileChunked({
      rootFolderId: "root-id",
      remotePath: "video.bin",
      totalEncodedBytes: totalSize,
      chunkSizeBytes: chunkSize,
      appProperties: { m: "e" },
      readEncodedChunk: async (_idx, offset, len) =>
        payload.subarray(offset, offset + len),
      onSessionCreated: async (uri) => {
        sessionsCreated.push(uri);
      },
      onProgress: (uploaded) => {
        progressValues.push(uploaded);
      },
    });

    expect(sessionsCreated).toEqual([sessionUrl]);
    expect(contentRanges).toEqual([
      `bytes 0-${chunkSize - 1}/${totalSize}`,
      `bytes ${chunkSize}-${chunkSize * 2 - 1}/${totalSize}`,
      `bytes ${chunkSize * 2}-${totalSize - 1}/${totalSize}`,
    ]);
    expect(progressValues).toEqual([chunkSize, chunkSize * 2, totalSize]);
    expect(bytesEqual(receivedBuf, payload)).toBe(true);
    expect(record.id).toBe("uploaded-file-1");
    expect(record.size).toBe(totalSize);
  });

  it("uploadFileChunked resumes interrupted upload via Content-Range: bytes */total after network drop", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const totalSize = chunkSize * 2 + 5000;
    const payload = createPatternBytes(totalSize, 99);
    const serverBytes = new Uint8Array(totalSize);
    let committedBytes = 0;
    let dropChunk1Once = true;
    const probeRanges: string[] = [];
    const uploadedChunkIndices: number[] = [];

    const sessionUrl = "https://www.googleapis.com/upload/drive/v3/files?upload_id=sess-resume";

    const mockHttp: HttpClient = {
      async request(opts) {
        if (opts.method === "POST" && opts.url.includes("uploadType=resumable")) {
          return makeJsonResponse(200, null, { location: sessionUrl });
        }
        if (opts.method === "PUT" && opts.url === sessionUrl) {
          const range = getHeaderInsensitive(opts.headers ?? {}, "content-range")!;
          if (range === `bytes */${totalSize}`) {
            probeRanges.push(range);
            expect(getHeaderInsensitive(opts.headers ?? {}, "content-length")).toBe(
              "0"
            );
            return makeJsonResponse(308, null, {
              range: `bytes=0-${committedBytes - 1}`,
            });
          }

          const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(range);
          expect(match).not.toBeNull();
          const start = Number(match![1]);
          const end = Number(match![2]);

          // Simulate sudden network drop on chunk 1 during the first attempt
          if (start === chunkSize && dropChunk1Once) {
            dropChunk1Once = false;
            throw new Error("Simulated TCP connection reset");
          }

          const bodyBytes = new Uint8Array(opts.body as ArrayBuffer);
          serverBytes.set(bodyBytes, start);
          committedBytes = end + 1;

          if (committedBytes < totalSize) {
            return makeJsonResponse(308, null, {
              range: `bytes=0-${end}`,
            });
          }
          return makeJsonResponse(200, {
            id: "resumed-file-id",
            name: "archive.ogd",
            mimeType: "application/octet-stream",
            size: String(totalSize),
            modifiedTime: "2026-02-02T00:00:00.000Z",
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok", {
      maxRetries: 0,
    });
    let savedSessionUri = "";

    // First attempt fails on chunk 1 after chunk 0 succeeded
    await expect(
      client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "archive.ogd",
        totalEncodedBytes: totalSize,
        chunkSizeBytes: chunkSize,
        appProperties: { m: "e" },
        readEncodedChunk: async (idx, offset, len) => {
          uploadedChunkIndices.push(idx);
          return payload.subarray(offset, offset + len);
        },
        onSessionCreated: async (uri) => {
          savedSessionUri = uri;
        },
      })
    ).rejects.toThrow(/Simulated TCP connection reset/);

    expect(savedSessionUri).toBe(sessionUrl);
    expect(committedBytes).toBe(chunkSize);
    expect(uploadedChunkIndices).toEqual([0, 1]);

    // Second attempt resumes from chunk 1 without re-uploading chunk 0
    const resumedChunkIndices: number[] = [];
    const record = await client.uploadFileChunked({
      rootFolderId: "root-id",
      remotePath: "archive.ogd",
      totalEncodedBytes: totalSize,
      chunkSizeBytes: chunkSize,
      appProperties: { m: "e" },
      resumeSessionUri: savedSessionUri,
      readEncodedChunk: async (idx, offset, len) => {
        resumedChunkIndices.push(idx);
        return payload.subarray(offset, offset + len);
      },
    });

    expect(probeRanges).toEqual([`bytes */${totalSize}`]);
    expect(resumedChunkIndices).toEqual([1, 2]);
    expect(bytesEqual(serverBytes, payload)).toBe(true);
    expect(record.id).toBe("resumed-file-id");
  });

  it("uploadFileChunked falls back to new session when resumeSessionUri returns 404/410", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const payload = createPatternBytes(1024, 5);
    let createdNewSession = false;

    const mockHttp: HttpClient = {
      async request(opts) {
        if (opts.url === "https://expired.session/1") {
          return makeJsonResponse(410, { error: { message: "Gone" } });
        }
        if (opts.method === "POST" && opts.url.includes("uploadType=resumable")) {
          createdNewSession = true;
          return makeJsonResponse(200, null, {
            location: "https://fresh.session/2",
          });
        }
        if (opts.method === "PUT" && opts.url === "https://fresh.session/2") {
          return makeJsonResponse(200, {
            id: "fresh-file-id",
            name: "note.md",
            mimeType: "application/octet-stream",
            size: "1024",
            modifiedTime: "2026-02-03T00:00:00.000Z",
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const rec = await client.uploadFileChunked({
      rootFolderId: "root-id",
      remotePath: "note.md",
      totalEncodedBytes: payload.byteLength,
      chunkSizeBytes: chunkSize,
      appProperties: { m: "p" },
      resumeSessionUri: "https://expired.session/1",
      readEncodedChunk: async (_i, off, len) => payload.subarray(off, off + len),
    });

    expect(createdNewSession).toBe(true);
    expect(rec.id).toBe("fresh-file-id");
  });

  it("handles 0-byte upload and 0-byte download cleanly without invalid Range headers", async () => {
    const putHeadersSeen: Array<Record<string, string>> = [];
    const httpCalls: HttpRequestOptions[] = [];

    const mockHttp: HttpClient = {
      async request(opts) {
        httpCalls.push(opts);
        if (opts.method === "POST" && opts.url.includes("uploadType=resumable")) {
          expect(
            getHeaderInsensitive(opts.headers ?? {}, "x-upload-content-length")
          ).toBe("0");
          return makeJsonResponse(200, null, {
            location: "https://upload.example/empty-session",
          });
        }
        if (opts.method === "PUT") {
          putHeadersSeen.push(opts.headers ?? {});
          expect((opts.body as ArrayBuffer).byteLength).toBe(0);
          return makeJsonResponse(200, {
            id: "empty-file-id",
            name: "empty.md",
            mimeType: "application/octet-stream",
            size: "0",
            modifiedTime: "2026-02-04T00:00:00.000Z",
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const rec = await client.uploadFileChunked({
      rootFolderId: "root-id",
      remotePath: "empty.md",
      totalEncodedBytes: 0,
      chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
      appProperties: { m: "p" },
      readEncodedChunk: async () => {
        throw new Error("readEncodedChunk should not be called for 0-byte file");
      },
    });

    expect(rec.id).toBe("empty-file-id");
    expect(rec.size).toBe(0);
    expect(
      getHeaderInsensitive(putHeadersSeen[0], "content-range")
    ).toBeUndefined();

    // 0-byte download should NOT issue any HTTP GET with invalid Range header
    const callsBeforeDownload = httpCalls.length;
    const chunks: Array<{ len: number; idx: number; isFinal: boolean }> = [];
    await client.downloadFileChunked({
      fileId: "empty-file-id",
      totalRemoteBytes: 0,
      chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
      onChunk: async (chunk, idx, isFinal) => {
        chunks.push({ len: chunk.byteLength, idx, isFinal });
      },
    });

    expect(httpCalls.length).toBe(callsBeforeDownload);
    expect(chunks).toEqual([{ len: 0, idx: 0, isFinal: true }]);
  });

  it("retries HTTP 429 and 503 with exponential backoff and succeeds", async () => {
    let attempts = 0;
    const sleepDelays: number[] = [];

    const mockHttp: HttpClient = {
      async request() {
        attempts += 1;
        if (attempts === 1) {
          return makeJsonResponse(429, { error: { message: "Rate limit" } });
        }
        if (attempts === 2) {
          return makeJsonResponse(503, { error: { message: "Backend unavailable" } });
        }
        return makeJsonResponse(200, { id: "file-1", trashed: true });
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok", {
      sleepFn: async (ms) => {
        sleepDelays.push(ms);
      },
      maxRetries: 4,
    });

    await client.trashRemoteFile("file-1");
    expect(attempts).toBe(3);
    expect(sleepDelays).toEqual([500, 1000]);
  });

  it("downloadFileChunked downloads multi-chunk Range slices accurately", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const totalSize = chunkSize * 2 + 4096;
    const sourceData = createPatternBytes(totalSize, 73);
    const rangeHeaders: string[] = [];

    const mockHttp: HttpClient = {
      async request(opts) {
        expect(opts.method).toBe("GET");
        expect(opts.url).toBe(
          "https://www.googleapis.com/drive/v3/files/bin-file-9?alt=media"
        );
        const range = getHeaderInsensitive(opts.headers ?? {}, "range")!;
        rangeHeaders.push(range);
        const match = /^bytes=(\d+)-(\d+)$/.exec(range);
        expect(match).not.toBeNull();
        const start = Number(match![1]);
        const end = Number(match![2]);
        return makeBinaryResponse(206, sourceData.subarray(start, end + 1));
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const downloadedChunks: Uint8Array[] = [];
    const finalFlags: boolean[] = [];
    const progress: number[] = [];

    await client.downloadFileChunked({
      fileId: "bin-file-9",
      totalRemoteBytes: totalSize,
      chunkSizeBytes: chunkSize,
      onChunk: async (chunk, _idx, isFinal) => {
        downloadedChunks.push(new Uint8Array(chunk));
        finalFlags.push(isFinal);
      },
      onProgress: (bytes) => {
        progress.push(bytes);
      },
    });

    expect(rangeHeaders).toEqual([
      `bytes=0-${chunkSize - 1}`,
      `bytes=${chunkSize}-${chunkSize * 2 - 1}`,
      `bytes=${chunkSize * 2}-${totalSize - 1}`,
    ]);
    expect(finalFlags).toEqual([false, false, true]);
    expect(progress).toEqual([chunkSize, chunkSize * 2, totalSize]);
    expect(bytesEqual(concatBytes(downloadedChunks), sourceData)).toBe(true);
  });

  it("uploadFileChunked rejects misaligned chunkSizeBytes and oversized appProperties", async () => {
    const mockHttp: HttpClient = {
      async request() {
        throw new Error("Should not hit network on invalid params");
      },
    };
    const client = new GoogleDriveClient(mockHttp, async () => "tok");

    await expect(
      client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "bad.bin",
        totalEncodedBytes: 100,
        chunkSizeBytes: 100_000, // Not divisible by 262144
        appProperties: { m: "p" },
        readEncodedChunk: async () => new Uint8Array(100),
      })
    ).rejects.toThrow(/262144/);

    await expect(
      client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "bad.bin",
        totalEncodedBytes: 100,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { bad: "汉".repeat(50) }, // 153 UTF-8 bytes > 124
        readEncodedChunk: async () => new Uint8Array(100),
      })
    ).rejects.toThrow(/124-byte/i);
  });

  it("retries thrown transport errors with exponential backoff and does not retry AbortError", async () => {
    let attempts = 0;
    const sleepDelays: number[] = [];

    const mockHttp: HttpClient = {
      async request() {
        attempts += 1;
        if (attempts === 1) {
          throw new Error("ECONNRESET");
        }
        if (attempts === 2) {
          throw new Error("ETIMEDOUT");
        }
        return makeJsonResponse(200, { id: "f-ok", trashed: true });
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok", {
      sleepFn: async (ms) => {
        sleepDelays.push(ms);
      },
      maxRetries: 4,
    });

    await client.trashRemoteFile("f-ok");
    expect(attempts).toBe(3);
    expect(sleepDelays).toEqual([500, 1000]);

    // Verify AbortError is never retried
    let abortAttempts = 0;
    const abortSleepCalls: number[] = [];
    const abortHttp: HttpClient = {
      async request() {
        abortAttempts += 1;
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      },
    };
    const abortClient = new GoogleDriveClient(abortHttp, async () => "tok", {
      sleepFn: async (ms) => {
        abortSleepCalls.push(ms);
      },
      maxRetries: 3,
    });

    await expect(abortClient.trashRemoteFile("f-abort")).rejects.toThrow(
      /Aborted/
    );
    expect(abortAttempts).toBe(1);
    expect(abortSleepCalls).toEqual([]);
  });

  it("recovers mid-upload transport drop via backoff and Content-Range: bytes */total resync probe", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const totalSize = chunkSize * 2 + 1024;
    const payload = createPatternBytes(totalSize, 55);
    const serverBuf = new Uint8Array(totalSize);
    let committed = 0;
    let dropChunk1Once = true;
    const probes: string[] = [];
    const sleepDelays: number[] = [];
    const sessionUrl = "https://upload.example/resync-sess";

    const mockHttp: HttpClient = {
      async request(opts) {
        if (opts.method === "POST" && opts.url.includes("uploadType=resumable")) {
          return makeJsonResponse(200, null, { location: sessionUrl });
        }
        if (opts.method === "PUT" && opts.url === sessionUrl) {
          const range = getHeaderInsensitive(opts.headers ?? {}, "content-range")!;
          if (range === `bytes */${totalSize}`) {
            probes.push(range);
            return makeJsonResponse(308, null, {
              range: `bytes=0-${committed - 1}`,
            });
          }

          const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(range);
          const start = Number(match![1]);
          const end = Number(match![2]);
          const bodyBytes = new Uint8Array(opts.body as ArrayBuffer);

          // Server commits chunk 1 right before TCP connection drops before response reaches client
          serverBuf.set(bodyBytes, start);
          committed = end + 1;
          if (start === chunkSize && dropChunk1Once) {
            dropChunk1Once = false;
            throw new Error("Socket closed unexpectedly");
          }

          if (committed < totalSize) {
            return makeJsonResponse(308, null, { range: `bytes=0-${end}` });
          }
          return makeJsonResponse(
            200,
            {
              id: "resynced-file",
              name: "big.ogd",
              mimeType: "application/octet-stream",
              size: String(totalSize),
              modifiedTime: "2026-03-01T00:00:00.000Z",
              headRevisionId: "rev-1",
              version: "1",
            },
            { etag: '"etag-v1"' }
          );
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok", {
      sleepFn: async (ms) => {
        sleepDelays.push(ms);
      },
      maxRetries: 3,
    });

    const record = await client.uploadFileChunked({
      rootFolderId: "root-id",
      remotePath: "big.ogd",
      totalEncodedBytes: totalSize,
      chunkSizeBytes: chunkSize,
      appProperties: { m: "e" },
      readEncodedChunk: async (_idx, offset, len) =>
        payload.subarray(offset, offset + len),
    });

    expect(sleepDelays).toEqual([500]);
    expect(probes).toEqual([`bytes */${totalSize}`]);
    expect(bytesEqual(serverBuf, payload)).toBe(true);
    expect(record.id).toBe("resynced-file");
    expect(record.headRevisionId).toBe("rev-1");
    expect(record.version).toBe("1");
    expect(record.etag).toBe('"etag-v1"');
  });

  it("enforces expectedRemoteGuard pre-flight CAS and never puts etag in fields=", async () => {
    const seenUrls: string[] = [];
    const mockHttp: HttpClient = {
      async request(opts) {
        seenUrls.push(opts.url);
        if (opts.method === "GET" && opts.url.includes("/files/file-cas?")) {
          return makeJsonResponse(
            200,
            {
              id: "file-cas",
              name: "note.md",
              mimeType: "text/markdown",
              size: "120",
              md5Checksum: "md5-live-v2",
              headRevisionId: "rev-live-2",
              version: "2",
              modifiedTime: "2026-03-02T00:00:00.000Z",
              parents: ["root-id"],
              trashed: false,
            },
            { etag: '"etag-live-2"' }
          );
        }
        throw new Error(`Should not send PATCH when CAS guard mismatches: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");

    // 1. headRevisionId mismatch
    let caughtErr: unknown;
    try {
      await client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "note.md",
        existingFileId: "file-cas",
        totalEncodedBytes: 10,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { m: "p" },
        expectedRemoteGuard: {
          headRevisionId: "rev-stale-1",
          md5Checksum: "md5-live-v2",
        },
        readEncodedChunk: async () => new Uint8Array(10),
      });
    } catch (err) {
      caughtErr = err;
    }

    expect(caughtErr).toBeInstanceOf(RemotePreconditionError);
    const preErr = caughtErr as RemotePreconditionError;
    expect(preErr.currentRemote?.id).toBe("file-cas");
    expect(preErr.currentRemote?.headRevisionId).toBe("rev-live-2");
    expect(preErr.currentRemote?.etag).toBe('"etag-live-2"');

    // Verify fields= query never includes "etag" (Google Drive API v3 rejects it with 400)
    for (const rawUrl of seenUrls) {
      const fieldsParam = new URL(rawUrl).searchParams.get("fields") ?? "";
      expect(fieldsParam).not.toMatch(/\betag\b/i);
      expect(fieldsParam).toContain("headRevisionId");
      expect(fieldsParam).toContain("version");
    }

    // 2. md5Checksum mismatch
    await expect(
      client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "note.md",
        existingFileId: "file-cas",
        totalEncodedBytes: 10,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { m: "p" },
        expectedRemoteGuard: {
          md5Checksum: "md5-stale-1",
        },
        readEncodedChunk: async () => new Uint8Array(10),
      })
    ).rejects.toBeInstanceOf(RemotePreconditionError);

    // 3. modifiedTime mismatch when md5Checksum omitted
    await expect(
      client.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "note.md",
        existingFileId: "file-cas",
        totalEncodedBytes: 10,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { m: "p" },
        expectedRemoteGuard: {
          modifiedTime: Date.parse("2026-01-01T00:00:00.000Z"),
        },
        readEncodedChunk: async () => new Uint8Array(10),
      })
    ).rejects.toBeInstanceOf(RemotePreconditionError);
  });

  it("sends If-Match on PATCH and converts HTTP 412 on PATCH or final PUT into RemotePreconditionError", async () => {
    const capturedIfMatch: Array<string | undefined> = [];
    let getCount = 0;

    // Scenario A: HTTP 412 on PATCH initiation
    const patch412Http: HttpClient = {
      async request(opts) {
        if (opts.method === "GET" && opts.url.includes("/files/file-412?")) {
          getCount += 1;
          if (getCount === 1) {
            return makeJsonResponse(
              200,
              {
                id: "file-412",
                name: "doc.md",
                mimeType: "text/markdown",
                size: "50",
                md5Checksum: "md5-v1",
                headRevisionId: "rev-1",
                modifiedTime: "2026-03-01T00:00:00.000Z",
                trashed: false,
              },
              { etag: '"etag-v1"' }
            );
          }
          // Best-effort refresh after 412 returns newer concurrent revision
          return makeJsonResponse(
            200,
            {
              id: "file-412",
              name: "doc.md",
              mimeType: "text/markdown",
              size: "75",
              md5Checksum: "md5-v2",
              headRevisionId: "rev-2",
              modifiedTime: "2026-03-01T00:01:00.000Z",
              trashed: false,
            },
            { etag: '"etag-v2"' }
          );
        }
        if (opts.method === "PATCH" && opts.url.includes("uploadType=resumable")) {
          capturedIfMatch.push(
            getHeaderInsensitive(opts.headers ?? {}, "if-match")
          );
          return makeJsonResponse(412, {
            error: { message: "Precondition Failed" },
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const clientA = new GoogleDriveClient(patch412Http, async () => "tok");
    let errA: unknown;
    try {
      await clientA.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "doc.md",
        existingFileId: "file-412",
        totalEncodedBytes: 32,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { m: "p" },
        expectedRemoteGuard: {
          md5Checksum: "md5-v1",
          headRevisionId: "rev-1",
        },
        readEncodedChunk: async () => createPatternBytes(32),
      });
    } catch (err) {
      errA = err;
    }

    expect(capturedIfMatch).toEqual(['"etag-v1"']);
    expect(errA).toBeInstanceOf(RemotePreconditionError);
    expect((errA as RemotePreconditionError).currentRemote?.headRevisionId).toBe(
      "rev-2"
    );
    expect((errA as RemotePreconditionError).currentRemote?.etag).toBe(
      '"etag-v2"'
    );

    // Scenario B: HTTP 412 on final PUT
    const put412Http: HttpClient = {
      async request(opts) {
        if (opts.method === "GET" && opts.url.includes("/files/file-put-412?")) {
          return makeJsonResponse(
            200,
            {
              id: "file-put-412",
              name: "doc.md",
              mimeType: "text/markdown",
              size: "90",
              md5Checksum: "md5-concurrent",
              headRevisionId: "rev-9",
              modifiedTime: "2026-03-01T00:05:00.000Z",
              trashed: false,
            },
            { etag: '"etag-9"' }
          );
        }
        if (opts.method === "PATCH" && opts.url.includes("uploadType=resumable")) {
          return makeJsonResponse(200, null, {
            location: "https://upload.example/put-412",
          });
        }
        if (opts.method === "PUT" && opts.url === "https://upload.example/put-412") {
          return makeJsonResponse(412, {
            error: { message: "Precondition Failed" },
          });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const clientB = new GoogleDriveClient(put412Http, async () => "tok");
    let errB: unknown;
    try {
      await clientB.uploadFileChunked({
        rootFolderId: "root-id",
        remotePath: "doc.md",
        existingFileId: "file-put-412",
        totalEncodedBytes: 32,
        chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
        appProperties: { m: "p" },
        readEncodedChunk: async () => createPatternBytes(32),
      });
    } catch (err) {
      errB = err;
    }

    expect(errB).toBeInstanceOf(RemotePreconditionError);
    expect((errB as RemotePreconditionError).currentRemote?.headRevisionId).toBe(
      "rev-9"
    );
  });

  it("moveRemoteFile moves across folders with addParents/removeParents, If-Match, and guards 412", async () => {
    const patchCalls: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];

    const mockHttp: HttpClient = {
      async request(opts) {
        if (opts.method === "GET" && opts.url.includes("/files/file-mv?")) {
          return makeJsonResponse(
            200,
            {
              id: "file-mv",
              name: "old.md",
              mimeType: "text/markdown",
              size: "512",
              md5Checksum: "md5-mv",
              headRevisionId: "rev-mv-1",
              version: "4",
              modifiedTime: "2026-03-01T10:00:00.000Z",
              parents: ["folder-old"],
              trashed: false,
            },
            { etag: '"etag-mv-1"' }
          );
        }
        if (opts.method === "GET" && opts.url.includes("?q=")) {
          return makeJsonResponse(200, { files: [] });
        }
        if (opts.method === "POST" && opts.url.includes("/drive/v3/files?")) {
          const body = JSON.parse(String(opts.body)) as { name: string };
          return makeJsonResponse(200, {
            id: `dir-${body.name}`,
            name: body.name,
          });
        }
        if (opts.method === "PATCH" && opts.url.includes("/files/file-mv?")) {
          patchCalls.push({
            url: opts.url,
            headers: opts.headers ?? {},
            body: JSON.parse(String(opts.body)),
          });
          return makeJsonResponse(
            200,
            {
              id: "file-mv",
              name: "renamed.md",
              mimeType: "text/markdown",
              size: "512",
              md5Checksum: "md5-mv",
              headRevisionId: "rev-mv-1",
              version: "5",
              modifiedTime: "2026-03-01T10:05:00.000Z",
              parents: ["dir-sub"],
              appProperties: { m: "e", fn: "0" },
            },
            { etag: '"etag-mv-2"' }
          );
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };

    const client = new GoogleDriveClient(mockHttp, async () => "tok");
    const moved = await client.moveRemoteFile({
      rootFolderId: "root-id",
      fileId: "file-mv",
      newRemotePath: "archive/sub/renamed.md",
      appProperties: { m: "e", fn: "0" },
      expectedRemoteGuard: {
        md5Checksum: "md5-mv",
        headRevisionId: "rev-mv-1",
      },
    });

    expect(patchCalls).toHaveLength(1);
    const patchUrl = new URL(patchCalls[0].url);
    expect(patchUrl.searchParams.get("addParents")).toBe("dir-sub");
    expect(patchUrl.searchParams.get("removeParents")).toBe("folder-old");
    expect(patchUrl.searchParams.get("fields")).not.toMatch(/\betag\b/i);
    expect(getHeaderInsensitive(patchCalls[0].headers, "if-match")).toBe(
      '"etag-mv-1"'
    );
    expect(patchCalls[0].body).toEqual({
      name: "renamed.md",
      appProperties: { m: "e", fn: "0" },
    });
    expect(moved.remotePath).toBe("archive/sub/renamed.md");
    expect(moved.etag).toBe('"etag-mv-2"');
    expect(moved.version).toBe("5");

    // Verify 412 on moveRemoteFile PATCH throws RemotePreconditionError
    const conflictHttp: HttpClient = {
      async request(opts) {
        if (opts.method === "GET" && opts.url.includes("/files/file-mv-412?")) {
          return makeJsonResponse(
            200,
            {
              id: "file-mv-412",
              name: "old.md",
              mimeType: "text/markdown",
              size: "512",
              md5Checksum: "md5-ok",
              headRevisionId: "rev-ok",
              modifiedTime: "2026-03-01T10:00:00.000Z",
              parents: ["root-id"],
              trashed: false,
            },
            { etag: '"etag-ok"' }
          );
        }
        if (opts.method === "PATCH") {
          return makeJsonResponse(412, { error: { message: "Precondition Failed" } });
        }
        throw new Error(`Unexpected request: ${opts.method} ${opts.url}`);
      },
    };
    const conflictClient = new GoogleDriveClient(conflictHttp, async () => "tok");
    await expect(
      conflictClient.moveRemoteFile({
        rootFolderId: "root-id",
        fileId: "file-mv-412",
        newRemotePath: "new.md",
        expectedRemoteGuard: { md5Checksum: "md5-ok" },
      })
    ).rejects.toBeInstanceOf(RemotePreconditionError);
  });

  it("downloadFileChunked supports startChunkIndex > 0 for both 206 Range and 200 full-body fallback", async () => {
    const chunkSize = DRIVE_CHUNK_ALIGNMENT;
    const totalSize = chunkSize * 2 + 2048;
    const sourceData = createPatternBytes(totalSize, 88);

    // Case 1: Normal HTTP 206 Range responses starting at chunk 1
    const rangeHeaders: string[] = [];
    const rangeHttp: HttpClient = {
      async request(opts) {
        const range = getHeaderInsensitive(opts.headers ?? {}, "range")!;
        rangeHeaders.push(range);
        const match = /^bytes=(\d+)-(\d+)$/.exec(range);
        const start = Number(match![1]);
        const end = Number(match![2]);
        return makeBinaryResponse(206, sourceData.subarray(start, end + 1));
      },
    };

    const client1 = new GoogleDriveClient(rangeHttp, async () => "tok");
    const indices1: number[] = [];
    const chunks1: Uint8Array[] = [];
    const finals1: boolean[] = [];

    await client1.downloadFileChunked({
      fileId: "resume-dl-1",
      totalRemoteBytes: totalSize,
      chunkSizeBytes: chunkSize,
      startChunkIndex: 1,
      onChunk: async (chunk, idx, isFinal) => {
        indices1.push(idx);
        chunks1.push(new Uint8Array(chunk));
        finals1.push(isFinal);
      },
    });

    expect(rangeHeaders).toEqual([
      `bytes=${chunkSize}-${chunkSize * 2 - 1}`,
      `bytes=${chunkSize * 2}-${totalSize - 1}`,
    ]);
    expect(indices1).toEqual([1, 2]);
    expect(finals1).toEqual([false, true]);
    expect(bytesEqual(concatBytes(chunks1), sourceData.subarray(chunkSize))).toBe(
      true
    );

    // Case 2: Server ignores Range and returns HTTP 200 full body when startChunkIndex = 1
    const full200Http: HttpClient = {
      async request() {
        return makeBinaryResponse(200, sourceData);
      },
    };
    const client2 = new GoogleDriveClient(full200Http, async () => "tok");
    const indices2: number[] = [];
    const chunks2: Uint8Array[] = [];
    const finals2: boolean[] = [];

    await client2.downloadFileChunked({
      fileId: "resume-dl-2",
      totalRemoteBytes: totalSize,
      chunkSizeBytes: chunkSize,
      startChunkIndex: 1,
      onChunk: async (chunk, idx, isFinal) => {
        indices2.push(idx);
        chunks2.push(new Uint8Array(chunk));
        finals2.push(isFinal);
      },
    });

    expect(indices2).toEqual([1, 2]);
    expect(finals2).toEqual([false, true]);
    expect(bytesEqual(concatBytes(chunks2), sourceData.subarray(chunkSize))).toBe(
      true
    );
  });
});
