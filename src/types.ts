export type EncryptionMode = "plain" | "e2ee" | "pqc";

export type OAuthMethod = "pkce-loopback" | "pkce-manual" | "device-code";

export type DriveScopeMode = "drive.file" | "drive";

export type ConflictStrategy =
  | "keep-both"
  | "newer-wins"
  | "local-wins"
  | "remote-wins";

export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
export const DRIVE_CHUNK_ALIGNMENT = 262144;
export const PLUGIN_ID = "encrypted-drive-sync";
export const LEGACY_PLUGIN_ID = "gdrive-e2ee-sync";
export const PQC_KEYRING_FILENAME = ".ogd-keyring.json";

export const DEFAULT_EXCLUDE_PATTERNS: readonly string[] = [
  ".ogd-keyring.json",
  "*.ogdtmp",
  "*.ogdpart",
  ".git/**",
  ".trash/**",
  ".DS_Store",
  "Thumbs.db",
];

export function buildDefaultExcludePatterns(configDir: string): string[] {
  const cleanConfigDir = configDir
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+|\/+$/g, "");
  if (!cleanConfigDir) {
    return [...DEFAULT_EXCLUDE_PATTERNS];
  }
  return [
    `${cleanConfigDir}/workspace*.json`,
    `${cleanConfigDir}/plugins/obsidian-local-rest-api/**`,
    ...DEFAULT_EXCLUDE_PATTERNS,
  ];
}

export interface PqcKdfParams {
  algorithm: "argon2id";
  saltBase64: string;
  m: number;
  t: number;
  p: number;
}

export interface PqcVaultKeyringEnvelope {
  version: 2;
  suite: "ML-KEM-1024+X25519+AES-256-GCM+HKDF-SHA384+ARGON2ID";
  keyId: string;
  kdf: PqcKdfParams;
  mlKemPublicKeyBase64: string;
  x25519PublicKeyBase64: string;
  wrappedSecretsIvBase64: string;
  wrappedSecretsCiphertextBase64: string;
  keyCheckHex24: string;
}

export interface OAuthTokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  scope: string;
  tokenType: string;
}

export interface DeviceCodePrompt {
  deviceCode: string;
  userCode: string;
  verificationUrl: string;
  expiresIn: number;
  intervalSeconds: number;
}

export interface PluginSettings {
  clientId: string;
  clientSecret: string;
  oauthMethod: OAuthMethod;
  driveScope: DriveScopeMode;
  tokens: OAuthTokens | null;
  remoteRootFolder: string;
  remoteRootFolderId: string;
  encryptionMode: EncryptionMode;
  encryptFilenames: boolean;
  vaultSaltBase64: string;
  pqcKeyringJson: string;
  rememberPassphrase: boolean;
  savedPassphrase: string;
  chunkSizeBytes: number;
  autoSyncEnabled: boolean;
  syncOnStartup: boolean;
  syncOnQuit: boolean;
  syncOnQuitTimeoutSeconds: number;
  autoSyncIntervalMinutes: number;
  syncOnModifyDebounceSeconds: number;
  conflictStrategy: ConflictStrategy;
  maxMobileFileSizeMB: number;
  excludePatterns: string[];
  deviceId: string;
}

export const DEFAULT_SETTINGS: PluginSettings = {
  clientId: "",
  clientSecret: "",
  oauthMethod: "pkce-loopback",
  driveScope: "drive.file",
  tokens: null,
  remoteRootFolder: "ObsidianVault",
  remoteRootFolderId: "",
  encryptionMode: "pqc",
  encryptFilenames: false,
  vaultSaltBase64: "",
  pqcKeyringJson: "",
  rememberPassphrase: false,
  savedPassphrase: "",
  chunkSizeBytes: 4194304,
  autoSyncEnabled: false,
  syncOnStartup: false,
  syncOnQuit: false,
  syncOnQuitTimeoutSeconds: 15,
  autoSyncIntervalMinutes: 15,
  syncOnModifyDebounceSeconds: 30,
  conflictStrategy: "keep-both",
  maxMobileFileSizeMB: 150,
  excludePatterns: [...DEFAULT_EXCLUDE_PATTERNS],
  deviceId: "",
};

export interface HttpRequestOptions {
  url: string;
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  body?: string | ArrayBuffer;
  contentType?: string;
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  text: string;
  json: unknown;
  arrayBuffer: ArrayBuffer;
}

export interface HttpClient {
  request(options: HttpRequestOptions): Promise<HttpResponse>;
}

export interface LocalFileStat {
  path: string;
  mtime: number;
  size: number;
}

export interface StagedFileWriter {
  writeChunk(chunk: Uint8Array): Promise<void>;
  commit(mtime?: number): Promise<void>;
  abort(): Promise<void>;
  pause(): Promise<void>;
}

export interface BeginWriteOptions {
  resumable?: boolean;
  resumeOffset?: number;
}

export interface ChunkFileAdapter {
  readonly isMobile: boolean;
  listFiles(): Promise<LocalFileStat[]>;
  stat(path: string): Promise<LocalFileStat | null>;
  readChunk(path: string, offset: number, length: number): Promise<Uint8Array>;
  readAll(path: string): Promise<Uint8Array>;
  beginWrite(
    path: string,
    totalExpectedBytesOrOptions?: number | BeginWriteOptions
  ): Promise<StagedFileWriter>;
  statPart(path: string): Promise<number | null>;
  deletePart(path: string): Promise<void>;
  deleteFile(path: string): Promise<void>;
  renameFile(oldPath: string, newPath: string): Promise<void>;
  ensureParentFolders(path: string): Promise<void>;
  computeSha256Hex(path: string): Promise<string>;
}

export interface EncodedFileContext {
  fileSalt: Uint8Array;
  ivPrefix: Uint8Array;
  totalPlaintextSize: number;
  pqcHeaderBytes?: Uint8Array;
}

export interface DecodedFileContext {
  fileSalt: Uint8Array;
  ivPrefix: Uint8Array;
  totalPlaintextSize: number;
  pqcHeaderBytes?: Uint8Array;
}

export interface PayloadCodec {
  readonly mode: EncryptionMode;
  readonly encryptFilenames: boolean;
  computeEncodedSize(plaintextSize: number, chunkSizeBytes: number): number;
  getPlaintextChunkLength(frameIndex: number, chunkSizeBytes: number): number;
  encodeFrame(
    plaintextChunk: Uint8Array,
    frameIndex: number,
    isFinal: boolean,
    totalPlaintextSize: number,
    fileContext?: EncodedFileContext
  ): Promise<{ frame: Uint8Array; context: EncodedFileContext }>;
  decodeFrame(
    encodedChunk: Uint8Array,
    frameIndex: number,
    isFinal: boolean,
    fileContext?: DecodedFileContext
  ): Promise<{ plaintext: Uint8Array; context: DecodedFileContext }>;
  encodePath(vaultPath: string): Promise<string>;
  decodePath(remotePath: string): Promise<string>;
}

export interface RemoteFileRecord {
  id: string;
  name: string;
  remotePath: string;
  mimeType: string;
  size: number;
  md5Checksum?: string;
  modifiedTime: number;
  trashed?: boolean;
  appProperties?: Record<string, string>;
  headRevisionId?: string;
  version?: string;
  etag?: string;
}

export interface RemoteRevisionGuard {
  md5Checksum?: string;
  headRevisionId?: string;
  modifiedTime?: number;
  etag?: string;
}

export interface DriveUploadParams {
  rootFolderId: string;
  remotePath: string;
  existingFileId?: string;
  totalEncodedBytes: number;
  chunkSizeBytes: number;
  appProperties: Record<string, string>;
  resumeSessionUri?: string;
  expectedRemoteGuard?: RemoteRevisionGuard;
  readEncodedChunk: (
    chunkIndex: number,
    byteOffset: number,
    byteLength: number
  ) => Promise<Uint8Array>;
  onSessionCreated?: (sessionUri: string) => Promise<void>;
  onProgress?: (uploadedBytes: number) => void;
  signal?: AbortSignal;
}

export interface DriveDownloadParams {
  fileId: string;
  totalRemoteBytes: number;
  chunkSizeBytes: number;
  startChunkIndex?: number;
  onChunk: (
    chunk: Uint8Array,
    chunkIndex: number,
    isFinal: boolean
  ) => Promise<void>;
  onProgress?: (downloadedBytes: number) => void;
  signal?: AbortSignal;
}

export interface DriveMoveParams {
  rootFolderId: string;
  fileId: string;
  newRemotePath: string;
  appProperties?: Record<string, string>;
  expectedRemoteGuard?: RemoteRevisionGuard;
  signal?: AbortSignal;
}

export interface DriveBackend {
  ensureRootFolder(
    folderName: string,
    cachedFolderId?: string,
    rootMeta?: Record<string, string>
  ): Promise<{ id: string; appProperties: Record<string, string> }>;
  updateFileAppProperties(
    fileId: string,
    appProperties: Record<string, string>
  ): Promise<void>;
  listVaultTree(rootFolderId: string): Promise<RemoteFileRecord[]>;
  uploadFileChunked(params: DriveUploadParams): Promise<RemoteFileRecord>;
  downloadFileChunked(params: DriveDownloadParams): Promise<void>;
  trashRemoteFile(fileId: string): Promise<void>;
  moveRemoteFile(params: DriveMoveParams): Promise<RemoteFileRecord>;
}

export interface ResumableSessionState {
  vaultPath: string;
  sessionUri: string;
  localMtime: number;
  localSize: number;
  encodedTotalSize: number;
  chunkSizeBytes: number;
  mode: EncryptionMode;
  fileSaltBase64?: string;
  ivPrefixBase64?: string;
  pqcHeaderBase64?: string;
  createdAt: number;
}

export interface ResumableDownloadState {
  vaultPath: string;
  remoteFileId: string;
  remoteModifiedTime: number;
  remoteMd5: string;
  remoteSize: number;
  chunkSizeBytes: number;
  mode: EncryptionMode;
  completedChunks: number;
  writtenPlaintextBytes: number;
  fileSaltBase64?: string;
  ivPrefixBase64?: string;
  pqcHeaderBase64?: string;
  totalPlaintextSize?: number;
  updatedAt: number;
}

export interface PendingLocalRename {
  oldPath: string;
  newPath: string;
  timestamp: number;
}

export interface SyncIndexEntry {
  vaultPath: string;
  remoteFileId: string;
  remotePath: string;
  lastSyncedLocalMtime: number;
  lastSyncedLocalSize: number;
  lastSyncedPlainSha256: string;
  lastSyncedRemoteModifiedTime: number;
  lastSyncedRemoteMd5: string;
  lastSyncedRemoteRevisionId?: string;
  mode: EncryptionMode;
}

export interface PersistedSyncState {
  entries: Record<string, SyncIndexEntry>;
  pendingUploads: Record<string, ResumableSessionState>;
  pendingDownloads?: Record<string, ResumableDownloadState>;
  pendingRenames?: PendingLocalRename[];
  lastSyncAt: number | null;
}

export type SyncActionType =
  | "upload-new"
  | "upload-update"
  | "download-new"
  | "download-update"
  | "delete-local"
  | "delete-remote"
  | "rename-remote"
  | "rename-local"
  | "conflict"
  | "skip-mobile-limit";

export interface SyncProgressEvent {
  phase: "scanning" | "planning" | "transferring" | "completed" | "error";
  currentPath?: string;
  action?: SyncActionType;
  completedFiles: number;
  totalFiles: number;
  transferredBytes: number;
  totalBytes: number;
  message: string;
}

export interface SyncRunSummary {
  startedAt: number;
  finishedAt: number;
  uploaded: number;
  downloaded: number;
  deletedLocal: number;
  deletedRemote: number;
  renamedRemote: number;
  renamedLocal: number;
  conflicts: string[];
  skippedMobileLimit: string[];
  errors: Array<{ path: string; error: string }>;
}
