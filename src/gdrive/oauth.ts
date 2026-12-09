import { Platform } from "obsidian";
import { uint8ToBase64Url } from "../crypto/e2ee";
import type {
  DeviceCodePrompt,
  DriveScopeMode,
  HttpClient,
  HttpResponse,
  OAuthTokens,
} from "../types";
import { toExactArrayBuffer } from "./httpClient";

const GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
const GOOGLE_DEVICE_CODE_ENDPOINT = "https://oauth2.googleapis.com/device/code";
const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
const TOKEN_REFRESH_SAFETY_WINDOW_MS = 60_000;

export class GDriveAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GDriveAuthError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function generateRandomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  window.crypto.getRandomValues(bytes);
  return uint8ToBase64Url(bytes);
}

function createAbortError(message = "Operation aborted"): Error {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function extractOAuthErrorCode(json: unknown): string | null {
  const rec = asRecord(json);
  if (rec && typeof rec.error === "string") {
    return rec.error;
  }
  return null;
}

function formatOAuthError(prefix: string, res: HttpResponse): string {
  const rec = asRecord(res.json);
  if (rec) {
    const err = typeof rec.error === "string" ? rec.error : "";
    const desc =
      typeof rec.error_description === "string" ? rec.error_description : "";
    if (err && desc) {
      return `${prefix} (HTTP ${res.status}): ${err} - ${desc}`;
    }
    if (err) {
      return `${prefix} (HTTP ${res.status}): ${err}`;
    }
  }
  return `${prefix} (HTTP ${res.status}).`;
}

function parseTokenResponse(
  json: unknown,
  fallback?: Partial<OAuthTokens>
): OAuthTokens {
  const rec = asRecord(json);
  if (!rec || typeof rec.access_token !== "string" || !rec.access_token) {
    throw new Error("Google OAuth token response did not include an access_token.");
  }

  const expiresInSec =
    typeof rec.expires_in === "number" && Number.isFinite(rec.expires_in)
      ? rec.expires_in
      : 3600;
  const refreshToken =
    typeof rec.refresh_token === "string" && rec.refresh_token.length > 0
      ? rec.refresh_token
      : fallback?.refreshToken ?? "";
  const scope =
    typeof rec.scope === "string" && rec.scope.length > 0
      ? rec.scope
      : fallback?.scope ?? "";
  const tokenType =
    typeof rec.token_type === "string" && rec.token_type.length > 0
      ? rec.token_type
      : fallback?.tokenType ?? "Bearer";

  return {
    accessToken: rec.access_token,
    refreshToken,
    expiresAt: Date.now() + expiresInSec * 1000,
    scope,
    tokenType,
  };
}

async function sleepWithAbort(
  ms: number,
  signal?: AbortSignal,
  customSleep?: (ms: number) => Promise<void>
): Promise<void> {
  if (signal?.aborted) {
    throw createAbortError("Device code sign-in cancelled.");
  }
  if (customSleep) {
    await customSleep(ms);
    if (signal?.aborted) {
      throw createAbortError("Device code sign-in cancelled.");
    }
    return;
  }
  await new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      window.clearTimeout(timer);
      reject(createAbortError("Device code sign-in cancelled."));
    };
    const timer = window.setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function getDriveScopeUrl(mode: DriveScopeMode): string {
  return mode === "drive"
    ? "https://www.googleapis.com/auth/drive"
    : "https://www.googleapis.com/auth/drive.file";
}

export async function buildPkceAuthRequest(params: {
  clientId: string;
  scopeMode: DriveScopeMode;
  redirectUri: string;
}): Promise<{ authUrl: string; codeVerifier: string; state: string }> {
  const clientId = params.clientId.trim();
  if (!clientId) {
    throw new Error("Google OAuth Client ID is required.");
  }

  const codeVerifier = generateRandomBase64Url(48);
  const state = generateRandomBase64Url(24);
  const verifierBytes = new TextEncoder().encode(codeVerifier);
  const digestBuffer = await window.crypto.subtle.digest(
    "SHA-256",
    toExactArrayBuffer(verifierBytes)
  );
  const codeChallenge = uint8ToBase64Url(new Uint8Array(digestBuffer));

  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: params.redirectUri,
    response_type: "code",
    scope: getDriveScopeUrl(params.scopeMode),
    access_type: "offline",
    prompt: "consent",
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state,
  });

  return {
    authUrl: `${GOOGLE_AUTH_ENDPOINT}?${query.toString()}`,
    codeVerifier,
    state,
  };
}

export function parseAuthCallbackInput(
  inputUrlOrCode: string,
  expectedState?: string
): string {
  const trimmed = inputUrlOrCode.trim();
  if (!trimmed) {
    throw new Error("Authorization callback URL or code is empty.");
  }

  let searchParams: URLSearchParams | null = null;

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      throw new Error("Invalid OAuth callback URL.");
    }
    searchParams = parsedUrl.searchParams;
  } else if (
    trimmed.startsWith("?") ||
    trimmed.startsWith("/") ||
    /(?:^|&)(?:code|error|state)=/.test(trimmed)
  ) {
    const queryPart = trimmed.includes("?")
      ? trimmed.slice(trimmed.indexOf("?") + 1)
      : trimmed;
    searchParams = new URLSearchParams(queryPart);
  }

  if (searchParams) {
    const oauthError = searchParams.get("error");
    if (oauthError) {
      const desc = searchParams.get("error_description");
      throw new Error(
        desc
          ? `Google OAuth error: ${oauthError} (${desc})`
          : `Google OAuth error: ${oauthError}`
      );
    }

    const returnedState = searchParams.get("state");
    if (expectedState && returnedState && returnedState !== expectedState) {
      throw new Error("OAuth state mismatch. Please restart the sign-in flow.");
    }

    const code = searchParams.get("code")?.trim();
    if (!code) {
      throw new Error("Authorization callback did not contain a 'code' parameter.");
    }
    return code;
  }

  return trimmed;
}

export async function exchangeAuthCodeForTokens(
  http: HttpClient,
  params: {
    clientId: string;
    clientSecret: string;
    code: string;
    codeVerifier: string;
    redirectUri: string;
  }
): Promise<OAuthTokens> {
  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("client_id", params.clientId.trim());
  if (params.clientSecret.trim()) {
    form.set("client_secret", params.clientSecret.trim());
  }
  form.set("code", params.code.trim());
  form.set("code_verifier", params.codeVerifier);
  form.set("redirect_uri", params.redirectUri);

  const res = await http.request({
    url: GOOGLE_TOKEN_ENDPOINT,
    method: "POST",
    contentType: "application/x-www-form-urlencoded",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  if (res.status < 200 || res.status >= 300) {
    throw new Error(formatOAuthError("Failed to exchange authorization code", res));
  }

  return parseTokenResponse(res.json);
}

export async function runDesktopLoopbackAuth(
  http: HttpClient,
  params: {
    clientId: string;
    clientSecret: string;
    scopeMode: DriveScopeMode;
    openBrowser: (url: string) => void;
    timeoutMs?: number;
  }
): Promise<OAuthTokens> {
  if (!Platform.isDesktop) {
    throw new GDriveAuthError(
      "Desktop loopback OAuth requires the Obsidian desktop app. Use PKCE manual or Device Code flow on mobile."
    );
  }

  let importedHttp: typeof import("http") | null = null;
  if (Platform.isDesktop) {
    importedHttp = await import("http");
  }
  if (!importedHttp) {
    throw new GDriveAuthError(
      "Desktop loopback OAuth requires Node.js HTTP support on desktop."
    );
  }
  const httpMod = importedHttp;
  const timeoutMs = params.timeoutMs ?? 180_000;

  let codeVerifier = "";
  let redirectUri = "";

  const authCode = await new Promise<string>((resolve, reject) => {
    let settled = false;
    let expectedState = "";
    let timer: number | null = null;

    const server = httpMod.createServer((req, res) => {
      const reqUrl = new URL(req.url ?? "/", redirectUri || "http://127.0.0.1");
      if (reqUrl.pathname !== "/callback") {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Not found");
        return;
      }

      try {
        const returnedState = reqUrl.searchParams.get("state");
        if (!returnedState || returnedState !== expectedState) {
          throw new Error("OAuth state mismatch on loopback callback.");
        }
        const code = parseAuthCallbackInput(reqUrl.toString(), expectedState);
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          Connection: "close",
        });
        res.end(
          "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Sign-in Complete</title></head>" +
            "<body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:64px auto;text-align:center;\">" +
            "<h2>Google Drive sign-in complete</h2>" +
            "<p>You may close this browser tab and return to Obsidian.</p>" +
            "</body></html>"
        );
        finish(null, code);
      } catch (err) {
        const message = err instanceof Error ? err.message : "OAuth sign-in failed";
        res.writeHead(400, {
          "Content-Type": "text/html; charset=utf-8",
          Connection: "close",
        });
        res.end(
          "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Sign-in Failed</title></head>" +
            "<body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:64px auto;text-align:center;\">" +
            "<h2>Google Drive sign-in failed</h2>" +
            `<p>${escapeHtml(message)}</p>` +
            "</body></html>"
        );
        finish(err instanceof Error ? err : new Error(message));
      }
    });

    const cleanup = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      try {
        server.close();
        if (typeof server.closeAllConnections === "function") {
          server.closeAllConnections();
        }
      } catch {
        // Ignore close errors during cleanup
      }
    };

    const finish = (err: Error | null, code?: string) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      if (err) {
        reject(err);
      } else {
        resolve(code ?? "");
      }
    };

    server.on("error", (err) => {
      finish(new Error(`Loopback OAuth server error: ${err.message}`));
    });

    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        finish(new Error("Failed to bind local OAuth loopback port."));
        return;
      }

      redirectUri = `http://127.0.0.1:${address.port}/callback`;

      timer = window.setTimeout(() => {
        finish(new Error("Timed out waiting for Google OAuth browser sign-in."));
      }, timeoutMs);

      buildPkceAuthRequest({
        clientId: params.clientId,
        scopeMode: params.scopeMode,
        redirectUri,
      })
        .then((pkce) => {
          codeVerifier = pkce.codeVerifier;
          expectedState = pkce.state;
          try {
            params.openBrowser(pkce.authUrl);
          } catch (err) {
            finish(
              err instanceof Error
                ? err
                : new Error("Failed to open browser for Google sign-in.")
            );
          }
        })
        .catch((err) => {
          finish(
            err instanceof Error
              ? err
              : new Error("Failed to build PKCE authorization request.")
          );
        });
    });
  });

  return exchangeAuthCodeForTokens(http, {
    clientId: params.clientId,
    clientSecret: params.clientSecret,
    code: authCode,
    codeVerifier,
    redirectUri,
  });
}

export async function startDeviceCodeAuth(
  http: HttpClient,
  params: { clientId: string; scopeMode: DriveScopeMode }
): Promise<DeviceCodePrompt> {
  const clientId = params.clientId.trim();
  if (!clientId) {
    throw new Error("Google OAuth Client ID is required.");
  }

  const form = new URLSearchParams();
  form.set("client_id", clientId);
  form.set("scope", getDriveScopeUrl(params.scopeMode));

  const res = await http.request({
    url: GOOGLE_DEVICE_CODE_ENDPOINT,
    method: "POST",
    contentType: "application/x-www-form-urlencoded",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  if (res.status < 200 || res.status >= 300) {
    throw new Error(formatOAuthError("Failed to start Google device sign-in", res));
  }

  const rec = asRecord(res.json);
  const deviceCode = typeof rec?.device_code === "string" ? rec.device_code : "";
  const userCode = typeof rec?.user_code === "string" ? rec.user_code : "";
  const verificationUrl =
    typeof rec?.verification_url === "string"
      ? rec.verification_url
      : typeof rec?.verification_uri === "string"
        ? rec.verification_uri
        : "";

  if (!deviceCode || !userCode || !verificationUrl) {
    throw new Error("Google device authorization response was missing required fields.");
  }

  const expiresIn =
    typeof rec?.expires_in === "number" && Number.isFinite(rec.expires_in)
      ? rec.expires_in
      : 1800;
  const intervalSeconds =
    typeof rec?.interval === "number" && Number.isFinite(rec.interval)
      ? rec.interval
      : 5;

  return {
    deviceCode,
    userCode,
    verificationUrl,
    expiresIn,
    intervalSeconds,
  };
}

export async function pollDeviceCodeTokens(
  http: HttpClient,
  params: {
    clientId: string;
    clientSecret: string;
    deviceCode: string;
    intervalSeconds: number;
    signal?: AbortSignal;
    sleepFn?: (ms: number) => Promise<void>;
  }
): Promise<OAuthTokens> {
  let currentIntervalSec = Math.max(1, params.intervalSeconds || 5);

  while (true) {
    if (params.signal?.aborted) {
      throw createAbortError("Device code sign-in cancelled.");
    }

    const form = new URLSearchParams();
    form.set("client_id", params.clientId.trim());
    if (params.clientSecret.trim()) {
      form.set("client_secret", params.clientSecret.trim());
    }
    form.set("device_code", params.deviceCode);
    form.set("grant_type", DEVICE_CODE_GRANT_TYPE);

    const res = await http.request({
      url: GOOGLE_TOKEN_ENDPOINT,
      method: "POST",
      contentType: "application/x-www-form-urlencoded",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });

    if (res.status >= 200 && res.status < 300) {
      return parseTokenResponse(res.json);
    }

    const errCode = extractOAuthErrorCode(res.json);
    if (errCode === "authorization_pending") {
      await sleepWithAbort(currentIntervalSec * 1000, params.signal, params.sleepFn);
      continue;
    }
    if (errCode === "slow_down") {
      currentIntervalSec += 5;
      await sleepWithAbort(currentIntervalSec * 1000, params.signal, params.sleepFn);
      continue;
    }
    if (errCode === "access_denied") {
      throw new Error("Google sign-in was denied by the user.");
    }
    if (errCode === "expired_token") {
      throw new Error("Device authorization code expired. Please restart sign-in.");
    }

    throw new Error(formatOAuthError("Device code token polling failed", res));
  }
}

export class TokenManager {
  private refreshInFlight: Promise<string> | null = null;

  constructor(
    private readonly http: HttpClient,
    private readonly config: {
      getCredentials: () => {
        clientId: string;
        clientSecret: string;
        tokens: OAuthTokens | null;
      };
      onTokensUpdated: (tokens: OAuthTokens) => Promise<void>;
    }
  ) {}

  async getValidAccessToken(): Promise<string> {
    const { clientId, clientSecret, tokens } = this.config.getCredentials();
    if (!tokens || !tokens.accessToken) {
      throw new Error("Not signed in to Google Drive. Please sign in first.");
    }

    if (Date.now() < tokens.expiresAt - TOKEN_REFRESH_SAFETY_WINDOW_MS) {
      return tokens.accessToken;
    }

    if (!this.refreshInFlight) {
      this.refreshInFlight = this.refreshAccessToken(
        clientId,
        clientSecret,
        tokens
      ).finally(() => {
        this.refreshInFlight = null;
      });
    }

    return this.refreshInFlight;
  }

  private async refreshAccessToken(
    clientId: string,
    clientSecret: string,
    existingTokens: OAuthTokens
  ): Promise<string> {
    if (!existingTokens.refreshToken) {
      throw new Error(
        "Google OAuth access token expired and no refresh token is available. Please sign in again."
      );
    }

    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("client_id", clientId.trim());
    if (clientSecret.trim()) {
      form.set("client_secret", clientSecret.trim());
    }
    form.set("refresh_token", existingTokens.refreshToken);

    const res = await this.http.request({
      url: GOOGLE_TOKEN_ENDPOINT,
      method: "POST",
      contentType: "application/x-www-form-urlencoded",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });

    if (res.status < 200 || res.status >= 300) {
      throw new Error(formatOAuthError("Failed to refresh Google OAuth token", res));
    }

    const updated = parseTokenResponse(res.json, existingTokens);
    await this.config.onTokensUpdated(updated);
    return updated.accessToken;
  }
}
