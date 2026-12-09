import { DRIVE_CHUNK_ALIGNMENT } from "../types";
import type {
  DriveBackend,
  DriveDownloadParams,
  DriveMoveParams,
  DriveUploadParams,
  HttpClient,
  HttpRequestOptions,
  HttpResponse,
  RemoteFileRecord,
  RemoteRevisionGuard,
} from "../types";
import { getHeaderInsensitive, toExactArrayBuffer } from "./httpClient";

const DRIVE_API_BASE = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3";
const FOLDER_MIME_TYPE = "application/vnd.google-apps.folder";
// NOTE: Never include "etag" in Drive v3 `fields=...` (Google returns HTTP 400).
// File ETags are read from HTTP response headers instead.
const FILE_FIELDS =
  "id,name,mimeType,size,md5Checksum,modifiedTime,parents,trashed,appProperties,headRevisionId,version";
const LIST_FIELDS =
  "nextPageToken,files(id,name,mimeType,size,md5Checksum,modifiedTime,parents,appProperties,headRevisionId,version)";
const RETRYABLE_HTTP_STATUSES = new Set([429, 500, 502, 503, 504]);
const MAX_APP_PROPERTY_PAIR_BYTES = 124;

const utf8Encoder = new TextEncoder();

export class RemotePreconditionError extends Error {
  readonly currentRemote?: RemoteFileRecord;

  constructor(message: string, currentRemote?: RemoteFileRecord) {
    super(message);
    this.name = "RemotePreconditionError";
    Object.setPrototypeOf(this, new.target.prototype);
    this.currentRemote = currentRemote;
  }
}

function createAbortError(message = "Drive operation aborted"): Error {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  return (err as { name?: unknown }).name === "AbortError";
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function toStringRecord(value: unknown): Record<string, string> {
  const rec = asRecord(value);
  const out: Record<string, string> = {};
  if (!rec) {
    return out;
  }
  for (const [k, v] of Object.entries(rec)) {
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

function escapeDriveQueryString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

function normalizeRemotePath(remotePath: string): string {
  return remotePath
    .replace(/\\/g, "/")
    .replace(/\/{2,}/g, "/")
    .replace(/^\/+|\/+$/g, "");
}

function parseDriveFileRecord(
  raw: unknown,
  remotePath: string,
  headers?: Record<string, string>
): RemoteFileRecord {
  const rec = asRecord(raw);
  if (!rec || typeof rec.id !== "string" || !rec.id) {
    throw new Error("Google Drive API response did not contain a valid file record.");
  }

  const sizeVal =
    typeof rec.size === "number"
      ? rec.size
      : typeof rec.size === "string" && rec.size.length > 0
        ? Number(rec.size)
        : 0;

  let modifiedTime = 0;
  if (typeof rec.modifiedTime === "number") {
    modifiedTime = rec.modifiedTime;
  } else if (typeof rec.modifiedTime === "string") {
    const parsed = Date.parse(rec.modifiedTime);
    modifiedTime = Number.isNaN(parsed) ? 0 : parsed;
  }

  const appProperties = asRecord(rec.appProperties)
    ? toStringRecord(rec.appProperties)
    : undefined;

  const headRevisionId =
    typeof rec.headRevisionId === "string" && rec.headRevisionId.length > 0
      ? rec.headRevisionId
      : undefined;

  const version =
    typeof rec.version === "string" && rec.version.length > 0
      ? rec.version
      : typeof rec.version === "number" && Number.isFinite(rec.version)
        ? String(rec.version)
        : undefined;

  const etag = headers ? getHeaderInsensitive(headers, "etag") : undefined;

  return {
    id: rec.id,
    name: typeof rec.name === "string" ? rec.name : remotePath.split("/").pop() ?? "",
    remotePath: normalizeRemotePath(remotePath),
    mimeType:
      typeof rec.mimeType === "string" ? rec.mimeType : "application/octet-stream",
    size: Number.isFinite(sizeVal) ? sizeVal : 0,
    md5Checksum:
      typeof rec.md5Checksum === "string" ? rec.md5Checksum : undefined,
    modifiedTime,
    trashed: typeof rec.trashed === "boolean" ? rec.trashed : undefined,
    appProperties,
    headRevisionId,
    version,
    etag,
  };
}

function assertRemoteGuardMatches(
  live: RemoteFileRecord,
  guard: RemoteRevisionGuard
): void {
  const revisionMismatch = Boolean(
    guard.headRevisionId &&
      live.headRevisionId &&
      guard.headRevisionId !== live.headRevisionId
  );
  const md5Mismatch = Boolean(
    guard.md5Checksum &&
      live.md5Checksum &&
      guard.md5Checksum !== live.md5Checksum
  );
  const mtimeMismatch = Boolean(
    !guard.md5Checksum &&
      guard.modifiedTime !== undefined &&
      live.modifiedTime !== guard.modifiedTime
  );

  if (revisionMismatch || md5Mismatch || mtimeMismatch) {
    throw new RemotePreconditionError(
      "Remote file was modified concurrently.",
      live
    );
  }
}

function formatDriveApiError(action: string, res: HttpResponse): string {
  const rec = asRecord(res.json);
  const errObj = asRecord(rec?.error);
  const msg = typeof errObj?.message === "string" ? errObj.message : "";
  if (msg) {
    return `${action} failed (HTTP ${res.status}): ${msg}`;
  }
  return `${action} failed (HTTP ${res.status}).`;
}

function parseRangeLastByte(rangeHeader: string | undefined): number | null {
  if (!rangeHeader) {
    return null;
  }
  const match = /bytes=\d+-(\d+)/i.exec(rangeHeader);
  if (!match) {
    return null;
  }
  const lastByte = Number(match[1]);
  return Number.isFinite(lastByte) && lastByte >= 0 ? lastByte : null;
}

function computeExponentialBackoffMs(attempt: number): number {
  return Math.min(32_000, 500 * Math.pow(2, attempt));
}

function computeRetryDelayMs(attempt: number, res: HttpResponse): number {
  const retryAfter = getHeaderInsensitive(res.headers, "retry-after");
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds) && seconds > 0) {
      return Math.min(60_000, Math.ceil(seconds * 1000));
    }
  }
  return computeExponentialBackoffMs(attempt);
}

async function defaultSleep(ms: number): Promise<void> {
  await new Promise<void>((resolve) => window.setTimeout(resolve, ms));
}

/**
 * Enforces Google Drive API v3's strict 124-UTF-8-byte limit per key+value pair
 * in appProperties before making network requests.
 */
export function validateAppProperties(props: Record<string, string>): void {
  for (const [key, value] of Object.entries(props)) {
    if (key.length === 0) {
      throw new Error("Google Drive appProperties keys must be non-empty.");
    }
    const byteLen =
      utf8Encoder.encode(key).byteLength + utf8Encoder.encode(value).byteLength;
    if (byteLen > MAX_APP_PROPERTY_PAIR_BYTES) {
      throw new Error(
        `Google Drive appProperty "${key}" exceeds the ${MAX_APP_PROPERTY_PAIR_BYTES}-byte UTF-8 limit (${byteLen} bytes).`
      );
    }
  }
}

type SessionProbeResult =
  | { status: "complete"; record: RemoteFileRecord }
  | { status: "active"; offset: number }
  | { status: "gone" };

export class GoogleDriveClient implements DriveBackend {
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly customSleepProvided: boolean;
  private readonly maxRetries: number;
  private readonly folderCache = new Map<string, string>();

  constructor(
    private readonly http: HttpClient,
    private readonly getAccessToken: () => Promise<string>,
    options?: {
      sleepFn?: (ms: number) => Promise<void>;
      maxRetries?: number;
    }
  ) {
    this.customSleepProvided = typeof options?.sleepFn === "function";
    this.sleepFn = options?.sleepFn ?? defaultSleep;
    this.maxRetries = options?.maxRetries ?? 5;
  }

  private folderCacheKey(rootFolderId: string, relFolderPath: string): string {
    return `${rootFolderId}::${normalizeRemotePath(relFolderPath)}`;
  }

  private clearRootFolderCache(rootFolderId: string): void {
    const prefix = `${rootFolderId}::`;
    for (const key of Array.from(this.folderCache.keys())) {
      if (key.startsWith(prefix)) {
        this.folderCache.delete(key);
      }
    }
    this.folderCache.set(prefix, rootFolderId);
  }

  private async sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw createAbortError();
    }
    if (this.customSleepProvided) {
      await this.sleepFn(ms);
      if (signal?.aborted) {
        throw createAbortError();
      }
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        window.clearTimeout(timer);
        reject(createAbortError());
      };
      const timer = window.setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  private async requestOnce(
    options: HttpRequestOptions,
    signal?: AbortSignal
  ): Promise<HttpResponse> {
    if (signal?.aborted) {
      throw createAbortError();
    }

    const accessToken = await this.getAccessToken();
    if (signal?.aborted) {
      throw createAbortError();
    }

    const headers: Record<string, string> = {
      ...(options.headers ?? {}),
      Authorization: `Bearer ${accessToken}`,
    };

    return this.http.request({
      ...options,
      headers,
    });
  }

  private async requestWithRetry(
    options: HttpRequestOptions,
    signal?: AbortSignal
  ): Promise<HttpResponse> {
    let attempt = 0;
    while (true) {
      if (signal?.aborted) {
        throw createAbortError();
      }

      const accessToken = await this.getAccessToken();
      if (signal?.aborted) {
        throw createAbortError();
      }

      const headers: Record<string, string> = {
        ...(options.headers ?? {}),
        Authorization: `Bearer ${accessToken}`,
      };

      let res: HttpResponse;
      try {
        res = await this.http.request({
          ...options,
          headers,
        });
      } catch (err) {
        if (!isAbortError(err) && !signal?.aborted && attempt < this.maxRetries) {
          const delayMs = computeExponentialBackoffMs(attempt);
          attempt += 1;
          await this.sleepWithAbort(delayMs, signal);
          continue;
        }
        throw err;
      }

      if (RETRYABLE_HTTP_STATUSES.has(res.status) && attempt < this.maxRetries) {
        const delayMs = computeRetryDelayMs(attempt, res);
        attempt += 1;
        await this.sleepWithAbort(delayMs, signal);
        continue;
      }

      return res;
    }
  }

  private async getLiveFileAndCheckGuard(
    fileId: string,
    remotePath: string,
    guard?: RemoteRevisionGuard,
    signal?: AbortSignal
  ): Promise<{ live: RemoteFileRecord; parents: string[]; liveEtag?: string }> {
    const getRes = await this.requestWithRetry(
      {
        url: `${DRIVE_API_BASE}/files/${encodeURIComponent(fileId)}?fields=${encodeURIComponent(FILE_FIELDS)}`,
        method: "GET",
      },
      signal
    );

    if (getRes.status === 404) {
      throw new RemotePreconditionError("Remote file was deleted concurrently.");
    }
    if (getRes.status < 200 || getRes.status >= 300) {
      throw new Error(formatDriveApiError("Inspect remote file metadata", getRes));
    }

    const raw = asRecord(getRes.json);
    if (!raw || raw.trashed === true) {
      throw new RemotePreconditionError("Remote file was deleted concurrently.");
    }

    const live = parseDriveFileRecord(raw, remotePath, getRes.headers);
    if (guard) {
      assertRemoteGuardMatches(live, guard);
    }

    const parents = Array.isArray(raw.parents)
      ? raw.parents.filter((p): p is string => typeof p === "string")
      : [];
    const liveEtag =
      getHeaderInsensitive(getRes.headers, "etag") ?? guard?.etag;

    return { live, parents, liveEtag };
  }

  private async getLatestRemoteBestEffort(
    fileId: string,
    remotePath: string,
    signal?: AbortSignal
  ): Promise<RemoteFileRecord | undefined> {
    try {
      const getRes = await this.requestWithRetry(
        {
          url: `${DRIVE_API_BASE}/files/${encodeURIComponent(fileId)}?fields=${encodeURIComponent(FILE_FIELDS)}`,
          method: "GET",
        },
        signal
      );
      if (getRes.status !== 200) {
        return undefined;
      }
      const raw = asRecord(getRes.json);
      if (!raw || raw.trashed === true) {
        return undefined;
      }
      return parseDriveFileRecord(raw, remotePath, getRes.headers);
    } catch {
      return undefined;
    }
  }

  private async probeUploadSession(
    sessionUri: string,
    totalEncodedBytes: number,
    chunkSizeBytes: number,
    remotePath: string,
    signal?: AbortSignal
  ): Promise<SessionProbeResult> {
    const probeRes = await this.requestWithRetry(
      {
        url: sessionUri,
        method: "PUT",
        headers: {
          "Content-Range": `bytes */${totalEncodedBytes}`,
          "Content-Length": "0",
        },
        body: new ArrayBuffer(0),
      },
      signal
    );

    if (probeRes.status === 200 || probeRes.status === 201) {
      return {
        status: "complete",
        record: parseDriveFileRecord(probeRes.json, remotePath, probeRes.headers),
      };
    }

    if (probeRes.status === 308) {
      const lastByte = parseRangeLastByte(
        getHeaderInsensitive(probeRes.headers, "range")
      );
      let offset = 0;
      if (lastByte !== null) {
        const received = lastByte + 1;
        const alignedOffset =
          Math.floor(received / chunkSizeBytes) * chunkSizeBytes;
        offset = Math.min(alignedOffset, totalEncodedBytes);
      }
      return { status: "active", offset };
    }

    if (probeRes.status === 404 || probeRes.status === 410) {
      return { status: "gone" };
    }

    throw new Error(
      formatDriveApiError("Probe resumable upload session", probeRes)
    );
  }

  async ensureRootFolder(
    folderName: string,
    cachedFolderId?: string,
    rootMeta?: Record<string, string>
  ): Promise<{ id: string; appProperties: Record<string, string> }> {
    const trimmedName = folderName.trim();
    if (!trimmedName) {
      throw new Error("Remote root folder name must not be empty.");
    }
    if (rootMeta) {
      validateAppProperties(rootMeta);
    }

    if (cachedFolderId) {
      const checkRes = await this.requestWithRetry({
        url: `${DRIVE_API_BASE}/files/${encodeURIComponent(cachedFolderId)}?fields=id,name,mimeType,trashed,appProperties`,
        method: "GET",
      });
      if (checkRes.status === 200) {
        const rec = asRecord(checkRes.json);
        if (
          rec &&
          typeof rec.id === "string" &&
          rec.trashed !== true &&
          rec.mimeType === FOLDER_MIME_TYPE
        ) {
          const mergedProps = toStringRecord(rec.appProperties);
          if (rootMeta && Object.keys(rootMeta).length > 0) {
            await this.updateFileAppProperties(rec.id, rootMeta);
            Object.assign(mergedProps, rootMeta);
          }
          this.folderCache.set(this.folderCacheKey(rec.id, ""), rec.id);
          return { id: rec.id, appProperties: mergedProps };
        }
      } else if (checkRes.status !== 404) {
        throw new Error(formatDriveApiError("Check cached root folder", checkRes));
      }
    }

    const escaped = escapeDriveQueryString(trimmedName);
    const query = `name = '${escaped}' and mimeType = '${FOLDER_MIME_TYPE}' and 'root' in parents and trashed = false`;
    const listUrl =
      `${DRIVE_API_BASE}/files?q=${encodeURIComponent(query)}` +
      `&fields=${encodeURIComponent("files(id,name,mimeType,trashed,appProperties)")}` +
      `&pageSize=10&spaces=drive`;

    const searchRes = await this.requestWithRetry({
      url: listUrl,
      method: "GET",
    });
    if (searchRes.status < 200 || searchRes.status >= 300) {
      throw new Error(formatDriveApiError("Search root folder", searchRes));
    }

    const searchRec = asRecord(searchRes.json);
    const files = Array.isArray(searchRec?.files) ? searchRec.files : [];
    const existing = files.length > 0 ? asRecord(files[0]) : null;
    if (existing && typeof existing.id === "string") {
      const mergedProps = toStringRecord(existing.appProperties);
      if (rootMeta && Object.keys(rootMeta).length > 0) {
        await this.updateFileAppProperties(existing.id, rootMeta);
        Object.assign(mergedProps, rootMeta);
      }
      this.folderCache.set(this.folderCacheKey(existing.id, ""), existing.id);
      return { id: existing.id, appProperties: mergedProps };
    }

    const createBody: Record<string, unknown> = {
      name: trimmedName,
      mimeType: FOLDER_MIME_TYPE,
      parents: ["root"],
    };
    if (rootMeta && Object.keys(rootMeta).length > 0) {
      createBody.appProperties = rootMeta;
    }

    const createRes = await this.requestWithRetry({
      url: `${DRIVE_API_BASE}/files?fields=id,name,mimeType,appProperties`,
      method: "POST",
      contentType: "application/json; charset=UTF-8",
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
      },
      body: JSON.stringify(createBody),
    });

    if (createRes.status < 200 || createRes.status >= 300) {
      throw new Error(formatDriveApiError("Create root folder", createRes));
    }

    const created = asRecord(createRes.json);
    if (!created || typeof created.id !== "string") {
      throw new Error("Google Drive did not return an ID for the created root folder.");
    }

    this.folderCache.set(this.folderCacheKey(created.id, ""), created.id);
    return {
      id: created.id,
      appProperties: toStringRecord(created.appProperties),
    };
  }

  async updateFileAppProperties(
    fileId: string,
    appProperties: Record<string, string>
  ): Promise<void> {
    validateAppProperties(appProperties);

    const res = await this.requestWithRetry({
      url: `${DRIVE_API_BASE}/files/${encodeURIComponent(fileId)}?fields=id,appProperties`,
      method: "PATCH",
      contentType: "application/json; charset=UTF-8",
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
      },
      body: JSON.stringify({ appProperties }),
    });

    if (res.status < 200 || res.status >= 300) {
      throw new Error(formatDriveApiError("Update file appProperties", res));
    }
  }

  async listVaultTree(rootFolderId: string): Promise<RemoteFileRecord[]> {
    this.clearRootFolderCache(rootFolderId);

    const filesOut: RemoteFileRecord[] = [];
    const queue: Array<{ folderId: string; prefix: string }> = [
      { folderId: rootFolderId, prefix: "" },
    ];

    while (queue.length > 0) {
      const current = queue.shift()!;
      const escapedParent = escapeDriveQueryString(current.folderId);
      const query = `'${escapedParent}' in parents and trashed = false`;
      let pageToken: string | undefined;

      do {
        let url =
          `${DRIVE_API_BASE}/files?q=${encodeURIComponent(query)}` +
          `&pageSize=1000&fields=${encodeURIComponent(LIST_FIELDS)}`;
        if (pageToken) {
          url += `&pageToken=${encodeURIComponent(pageToken)}`;
        }

        const res = await this.requestWithRetry({
          url,
          method: "GET",
        });
        if (res.status < 200 || res.status >= 300) {
          throw new Error(formatDriveApiError("List vault tree", res));
        }

        const data = asRecord(res.json);
        const items = Array.isArray(data?.files) ? data.files : [];

        for (const rawItem of items) {
          const item = asRecord(rawItem);
          if (!item || typeof item.id !== "string" || typeof item.name !== "string") {
            continue;
          }
          const relPath = current.prefix
            ? `${current.prefix}/${item.name}`
            : item.name;

          if (item.mimeType === FOLDER_MIME_TYPE) {
            this.folderCache.set(
              this.folderCacheKey(rootFolderId, relPath),
              item.id
            );
            queue.push({ folderId: item.id, prefix: relPath });
          } else {
            filesOut.push(parseDriveFileRecord(item, relPath));
          }
        }

        pageToken =
          typeof data?.nextPageToken === "string" && data.nextPageToken.length > 0
            ? data.nextPageToken
            : undefined;
      } while (pageToken);
    }

    return filesOut;
  }

  async ensureRemoteParentFolder(
    rootFolderId: string,
    remoteRelativeFilePath: string,
    signal?: AbortSignal
  ): Promise<string> {
    const normalized = normalizeRemotePath(remoteRelativeFilePath);
    const segments = normalized.split("/").filter((seg) => seg.length > 0);
    if (segments.length <= 1) {
      return rootFolderId;
    }

    const parentSegments = segments.slice(0, -1);
    let currentParentId = rootFolderId;
    let accumulatedPath = "";

    for (const seg of parentSegments) {
      accumulatedPath = accumulatedPath ? `${accumulatedPath}/${seg}` : seg;
      const cacheKey = this.folderCacheKey(rootFolderId, accumulatedPath);
      const cached = this.folderCache.get(cacheKey);
      if (cached) {
        currentParentId = cached;
        continue;
      }

      const query =
        `name = '${escapeDriveQueryString(seg)}' and ` +
        `mimeType = '${FOLDER_MIME_TYPE}' and ` +
        `'${escapeDriveQueryString(currentParentId)}' in parents and trashed = false`;
      const searchRes = await this.requestWithRetry(
        {
          url:
            `${DRIVE_API_BASE}/files?q=${encodeURIComponent(query)}` +
            `&fields=${encodeURIComponent("files(id,name)")}&pageSize=10`,
          method: "GET",
        },
        signal
      );

      if (searchRes.status < 200 || searchRes.status >= 300) {
        throw new Error(formatDriveApiError("Search remote folder", searchRes));
      }

      const data = asRecord(searchRes.json);
      const foundList = Array.isArray(data?.files) ? data.files : [];
      const existing = foundList.length > 0 ? asRecord(foundList[0]) : null;

      if (existing && typeof existing.id === "string") {
        this.folderCache.set(cacheKey, existing.id);
        currentParentId = existing.id;
        continue;
      }

      const createRes = await this.requestWithRetry(
        {
          url: `${DRIVE_API_BASE}/files?fields=id,name`,
          method: "POST",
          contentType: "application/json; charset=UTF-8",
          headers: {
            "Content-Type": "application/json; charset=UTF-8",
          },
          body: JSON.stringify({
            name: seg,
            mimeType: FOLDER_MIME_TYPE,
            parents: [currentParentId],
          }),
        },
        signal
      );

      if (createRes.status < 200 || createRes.status >= 300) {
        throw new Error(formatDriveApiError("Create remote folder", createRes));
      }

      const created = asRecord(createRes.json);
      if (!created || typeof created.id !== "string") {
        throw new Error(`Google Drive did not return an ID for folder "${seg}".`);
      }

      this.folderCache.set(cacheKey, created.id);
      currentParentId = created.id;
    }

    return currentParentId;
  }

  async moveRemoteFile(params: DriveMoveParams): Promise<RemoteFileRecord> {
    if (params.signal?.aborted) {
      throw createAbortError();
    }
    if (params.appProperties) {
      validateAppProperties(params.appProperties);
    }

    const normalizedNewPath = normalizeRemotePath(params.newRemotePath);
    const newFileName = normalizedNewPath.split("/").pop();
    if (!newFileName) {
      throw new Error("newRemotePath must include a valid file name.");
    }

    const { parents: currentParents, liveEtag } =
      await this.getLiveFileAndCheckGuard(
        params.fileId,
        normalizedNewPath,
        params.expectedRemoteGuard,
        params.signal
      );

    const newParentId = await this.ensureRemoteParentFolder(
      params.rootFolderId,
      normalizedNewPath,
      params.signal
    );

    const patchParams = new URLSearchParams({ fields: FILE_FIELDS });
    const parentsDiffer =
      currentParents.length !== 1 || currentParents[0] !== newParentId;
    if (parentsDiffer) {
      if (!currentParents.includes(newParentId)) {
        patchParams.set("addParents", newParentId);
      }
      const toRemove = currentParents.filter((p) => p !== newParentId);
      if (toRemove.length > 0) {
        patchParams.set("removeParents", toRemove.join(","));
      }
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json; charset=UTF-8",
    };
    if (liveEtag) {
      headers["If-Match"] = liveEtag;
    }

    const bodyObj: Record<string, unknown> = {
      name: newFileName,
    };
    if (params.appProperties) {
      bodyObj.appProperties = params.appProperties;
    }

    const patchRes = await this.requestWithRetry(
      {
        url: `${DRIVE_API_BASE}/files/${encodeURIComponent(params.fileId)}?${patchParams.toString()}`,
        method: "PATCH",
        contentType: "application/json; charset=UTF-8",
        headers,
        body: JSON.stringify(bodyObj),
      },
      params.signal
    );

    if (patchRes.status === 412) {
      const latest = await this.getLatestRemoteBestEffort(
        params.fileId,
        normalizedNewPath,
        params.signal
      );
      throw new RemotePreconditionError(
        "Concurrent remote modification detected (HTTP 412).",
        latest
      );
    }

    if (patchRes.status < 200 || patchRes.status >= 300) {
      throw new Error(formatDriveApiError("Move remote file", patchRes));
    }

    return parseDriveFileRecord(patchRes.json, normalizedNewPath, patchRes.headers);
  }

  async uploadFileChunked(params: DriveUploadParams): Promise<RemoteFileRecord> {
    if (
      !Number.isInteger(params.chunkSizeBytes) ||
      params.chunkSizeBytes <= 0 ||
      params.chunkSizeBytes % DRIVE_CHUNK_ALIGNMENT !== 0
    ) {
      throw new Error(
        `chunkSizeBytes (${params.chunkSizeBytes}) must be a positive multiple of ${DRIVE_CHUNK_ALIGNMENT}.`
      );
    }
    if (!Number.isFinite(params.totalEncodedBytes) || params.totalEncodedBytes < 0) {
      throw new Error(`Invalid totalEncodedBytes: ${params.totalEncodedBytes}.`);
    }
    validateAppProperties(params.appProperties);

    if (params.signal?.aborted) {
      throw createAbortError();
    }

    const remotePath = normalizeRemotePath(params.remotePath);
    const fileName = remotePath.split("/").pop();
    if (!fileName) {
      throw new Error("remotePath must include a valid file name.");
    }

    let sessionUri: string | undefined;
    let offset = 0;

    // Attempt to probe & resume an existing resumable upload session if non-empty.
    if (params.resumeSessionUri && params.totalEncodedBytes > 0) {
      const probe = await this.probeUploadSession(
        params.resumeSessionUri,
        params.totalEncodedBytes,
        params.chunkSizeBytes,
        remotePath,
        params.signal
      );

      if (probe.status === "complete") {
        params.onProgress?.(params.totalEncodedBytes);
        return probe.record;
      }

      if (probe.status === "active") {
        sessionUri = params.resumeSessionUri;
        offset = probe.offset;
        if (offset > 0) {
          params.onProgress?.(offset);
        }
      } else {
        // Session expired or gone (404/410); fall back to initiating a new session.
        sessionUri = undefined;
        offset = 0;
      }
    }

    // Initiate a new resumable upload session if needed.
    if (!sessionUri) {
      if (params.signal?.aborted) {
        throw createAbortError();
      }

      let initUrl: string;
      let initMethod: "POST" | "PATCH";
      let metadata: Record<string, unknown>;
      const initHeaders: Record<string, string> = {
        "Content-Type": "application/json; charset=UTF-8",
        "X-Upload-Content-Type": "application/octet-stream",
        "X-Upload-Content-Length": String(params.totalEncodedBytes),
      };

      if (params.existingFileId) {
        if (params.expectedRemoteGuard) {
          const { liveEtag } = await this.getLiveFileAndCheckGuard(
            params.existingFileId,
            remotePath,
            params.expectedRemoteGuard,
            params.signal
          );
          if (liveEtag) {
            initHeaders["If-Match"] = liveEtag;
          }
        }

        initUrl =
          `${DRIVE_UPLOAD_BASE}/files/${encodeURIComponent(params.existingFileId)}` +
          `?uploadType=resumable&fields=${encodeURIComponent(FILE_FIELDS)}`;
        initMethod = "PATCH";
        metadata = {
          name: fileName,
          appProperties: params.appProperties,
        };
      } else {
        const parentFolderId = await this.ensureRemoteParentFolder(
          params.rootFolderId,
          remotePath,
          params.signal
        );
        initUrl =
          `${DRIVE_UPLOAD_BASE}/files?uploadType=resumable` +
          `&fields=${encodeURIComponent(FILE_FIELDS)}`;
        initMethod = "POST";
        metadata = {
          name: fileName,
          parents: [parentFolderId],
          appProperties: params.appProperties,
        };
      }

      const initRes = await this.requestWithRetry(
        {
          url: initUrl,
          method: initMethod,
          contentType: "application/json; charset=UTF-8",
          headers: initHeaders,
          body: JSON.stringify(metadata),
        },
        params.signal
      );

      if (initRes.status === 412) {
        const latest = params.existingFileId
          ? await this.getLatestRemoteBestEffort(
              params.existingFileId,
              remotePath,
              params.signal
            )
          : undefined;
        throw new RemotePreconditionError(
          "Concurrent remote modification detected (HTTP 412).",
          latest
        );
      }

      if (initRes.status < 200 || initRes.status >= 300) {
        throw new Error(
          formatDriveApiError("Initiate resumable upload session", initRes)
        );
      }

      const location = getHeaderInsensitive(initRes.headers, "location");
      if (!location) {
        throw new Error(
          "Google Drive resumable upload initiation did not return a Location header."
        );
      }

      sessionUri = location;
      if (params.onSessionCreated) {
        await params.onSessionCreated(sessionUri);
      }
    }

    // Special case: 0-byte upload uses a single empty PUT without Content-Range.
    if (params.totalEncodedBytes === 0) {
      if (params.signal?.aborted) {
        throw createAbortError();
      }

      const emptyRes = await this.requestWithRetry(
        {
          url: sessionUri,
          method: "PUT",
          contentType: "application/octet-stream",
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": "0",
          },
          body: new ArrayBuffer(0),
        },
        params.signal
      );

      if (emptyRes.status === 412) {
        const latest = params.existingFileId
          ? await this.getLatestRemoteBestEffort(
              params.existingFileId,
              remotePath,
              params.signal
            )
          : undefined;
        throw new RemotePreconditionError(
          "Concurrent remote modification detected (HTTP 412).",
          latest
        );
      }

      if (emptyRes.status === 200 || emptyRes.status === 201) {
        params.onProgress?.(0);
        return parseDriveFileRecord(emptyRes.json, remotePath, emptyRes.headers);
      }

      throw new Error(formatDriveApiError("Upload 0-byte file", emptyRes));
    }

    // Stream chunks sequentially in DRIVE_CHUNK_ALIGNMENT-aligned slices,
    // using session-status resync probes after transport drops or 429/5xx retries.
    let chunkRetryAttempt = 0;

    while (offset < params.totalEncodedBytes) {
      if (params.signal?.aborted) {
        throw createAbortError();
      }

      const chunkIndex = Math.floor(offset / params.chunkSizeBytes);
      const expectedLength = Math.min(
        params.chunkSizeBytes,
        params.totalEncodedBytes - offset
      );
      const chunk = await params.readEncodedChunk(
        chunkIndex,
        offset,
        expectedLength
      );

      if (params.signal?.aborted) {
        throw createAbortError();
      }

      if (chunk.byteLength === 0) {
        throw new Error(
          `readEncodedChunk returned 0 bytes at offset ${offset} of ${params.totalEncodedBytes}.`
        );
      }

      const isFinalChunk = offset + chunk.byteLength >= params.totalEncodedBytes;
      if (!isFinalChunk && chunk.byteLength % DRIVE_CHUNK_ALIGNMENT !== 0) {
        throw new Error(
          `Non-final upload chunk (${chunk.byteLength} bytes) is not aligned to ${DRIVE_CHUNK_ALIGNMENT} bytes.`
        );
      }

      const endByte = offset + chunk.byteLength - 1;
      let putRes: HttpResponse;
      try {
        putRes = await this.requestOnce(
          {
            url: sessionUri,
            method: "PUT",
            contentType: "application/octet-stream",
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Range": `bytes ${offset}-${endByte}/${params.totalEncodedBytes}`,
            },
            body: toExactArrayBuffer(chunk),
          },
          params.signal
        );
      } catch (err) {
        if (
          !isAbortError(err) &&
          !params.signal?.aborted &&
          chunkRetryAttempt < this.maxRetries
        ) {
          const delayMs = computeExponentialBackoffMs(chunkRetryAttempt);
          chunkRetryAttempt += 1;
          await this.sleepWithAbort(delayMs, params.signal);

          const resync = await this.probeUploadSession(
            sessionUri,
            params.totalEncodedBytes,
            params.chunkSizeBytes,
            remotePath,
            params.signal
          );
          if (resync.status === "complete") {
            params.onProgress?.(params.totalEncodedBytes);
            return resync.record;
          }
          if (resync.status === "active") {
            if (resync.offset > offset) {
              offset = resync.offset;
              params.onProgress?.(offset);
              chunkRetryAttempt = 0;
            } else {
              offset = resync.offset;
            }
            continue;
          }
          throw new Error(
            "Resumable upload session expired while recovering from a transport error."
          );
        }
        throw err;
      }

      if (
        RETRYABLE_HTTP_STATUSES.has(putRes.status) &&
        chunkRetryAttempt < this.maxRetries
      ) {
        const delayMs = computeRetryDelayMs(chunkRetryAttempt, putRes);
        chunkRetryAttempt += 1;
        await this.sleepWithAbort(delayMs, params.signal);

        const resync = await this.probeUploadSession(
          sessionUri,
          params.totalEncodedBytes,
          params.chunkSizeBytes,
          remotePath,
          params.signal
        );
        if (resync.status === "complete") {
          params.onProgress?.(params.totalEncodedBytes);
          return resync.record;
        }
        if (resync.status === "active") {
          if (resync.offset > offset) {
            offset = resync.offset;
            params.onProgress?.(offset);
            chunkRetryAttempt = 0;
          } else {
            offset = resync.offset;
          }
          continue;
        }
        throw new Error(
          "Resumable upload session expired while recovering from a retryable HTTP error."
        );
      }

      if (putRes.status === 412) {
        const latest = params.existingFileId
          ? await this.getLatestRemoteBestEffort(
              params.existingFileId,
              remotePath,
              params.signal
            )
          : undefined;
        throw new RemotePreconditionError(
          "Concurrent remote modification detected (HTTP 412).",
          latest
        );
      }

      if (putRes.status === 200 || putRes.status === 201) {
        offset += chunk.byteLength;
        params.onProgress?.(offset);
        return parseDriveFileRecord(putRes.json, remotePath, putRes.headers);
      }

      if (putRes.status === 308) {
        chunkRetryAttempt = 0;
        const ackLastByte = parseRangeLastByte(
          getHeaderInsensitive(putRes.headers, "range")
        );
        if (ackLastByte !== null) {
          const ackNext = ackLastByte + 1;
          if (ackNext === offset + chunk.byteLength) {
            offset = ackNext;
          } else {
            const alignedNext =
              Math.floor(ackNext / params.chunkSizeBytes) * params.chunkSizeBytes;
            if (alignedNext <= offset) {
              throw new Error(
                `Resumable upload stalled: server acknowledged byte ${ackLastByte} while uploading offset ${offset}.`
              );
            }
            offset = alignedNext;
          }
        } else {
          offset += chunk.byteLength;
        }
        params.onProgress?.(offset);
        continue;
      }

      throw new Error(
        formatDriveApiError(`Upload chunk ${chunkIndex}`, putRes)
      );
    }

    throw new Error(
      "Resumable upload sent all bytes without receiving a completion response from Google Drive."
    );
  }

  async downloadFileChunked(params: DriveDownloadParams): Promise<void> {
    if (params.signal?.aborted) {
      throw createAbortError();
    }

    const startChunk = params.startChunkIndex ?? 0;
    if (!Number.isInteger(startChunk) || startChunk < 0) {
      throw new Error(`Invalid startChunkIndex: ${startChunk}.`);
    }

    if (params.totalRemoteBytes === 0) {
      if (startChunk === 0) {
        await params.onChunk(new Uint8Array(0), 0, true);
        params.onProgress?.(0);
      }
      return;
    }

    if (!Number.isInteger(params.chunkSizeBytes) || params.chunkSizeBytes <= 0) {
      throw new Error(`Invalid download chunkSizeBytes: ${params.chunkSizeBytes}.`);
    }

    const mediaUrl = `${DRIVE_API_BASE}/files/${encodeURIComponent(params.fileId)}?alt=media`;
    let offset = startChunk * params.chunkSizeBytes;
    let chunkIndex = startChunk;

    while (offset < params.totalRemoteBytes) {
      if (params.signal?.aborted) {
        throw createAbortError();
      }

      const endByte = Math.min(
        offset + params.chunkSizeBytes - 1,
        params.totalRemoteBytes - 1
      );
      const requestedLength = endByte - offset + 1;
      const isFinal = endByte === params.totalRemoteBytes - 1;

      const res = await this.requestWithRetry(
        {
          url: mediaUrl,
          method: "GET",
          headers: {
            Range: `bytes=${offset}-${endByte}`,
          },
        },
        params.signal
      );

      if (res.status !== 206 && res.status !== 200) {
        throw new Error(formatDriveApiError("Download remote file chunk", res));
      }

      if (params.signal?.aborted) {
        throw createAbortError();
      }

      const bytes = new Uint8Array(res.arrayBuffer);
      if (bytes.byteLength === 0) {
        throw new Error(
          `Received empty chunk while downloading file ${params.fileId} at offset ${offset}.`
        );
      }

      // If server returned HTTP 200 with full body despite Range header, slice from current offset/chunkIndex.
      if (
        res.status === 200 &&
        bytes.byteLength === params.totalRemoteBytes &&
        (offset > 0 || bytes.byteLength > requestedLength)
      ) {
        let localOffset = offset;
        let localIdx = chunkIndex;
        while (localOffset < bytes.byteLength) {
          if (params.signal?.aborted) {
            throw createAbortError();
          }
          const sliceEnd = Math.min(
            localOffset + params.chunkSizeBytes,
            bytes.byteLength
          );
          const slice = bytes.subarray(localOffset, sliceEnd);
          const sliceFinal = sliceEnd >= bytes.byteLength;
          await params.onChunk(slice, localIdx, sliceFinal);
          localOffset = sliceEnd;
          params.onProgress?.(localOffset);
          localIdx += 1;
        }
        return;
      }

      await params.onChunk(bytes, chunkIndex, isFinal);
      offset += bytes.byteLength;
      params.onProgress?.(offset);
      chunkIndex += 1;
    }
  }

  async trashRemoteFile(fileId: string): Promise<void> {
    const res = await this.requestWithRetry({
      url: `${DRIVE_API_BASE}/files/${encodeURIComponent(fileId)}?fields=id,trashed`,
      method: "PATCH",
      contentType: "application/json; charset=UTF-8",
      headers: {
        "Content-Type": "application/json; charset=UTF-8",
      },
      body: JSON.stringify({ trashed: true }),
    });

    if (res.status < 200 || res.status >= 300) {
      throw new Error(formatDriveApiError("Trash remote file", res));
    }
  }
}
