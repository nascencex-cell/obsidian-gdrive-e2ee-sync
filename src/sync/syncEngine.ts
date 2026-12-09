import {
	base64ToUint8,
	createE2EECodec,
	createPlaintextCodec,
	generateVaultSaltBase64,
	uint8ToBase64,
} from "../crypto/e2ee";
import {
	type Argon2CostParams,
	DEFAULT_ARGON2_PARAMS,
	type UnlockedPqcKeyring,
	createPqcFileUploadContext,
	createPqcHybridCodec,
	generatePqcVaultKeyring,
	parsePqcKeyring,
	rotatePqcVaultKeyringPassphrase,
	serializePqcKeyring,
	unlockPqcVaultKeyring,
} from "../crypto/pqc";
import { RemotePreconditionError } from "../gdrive/driveClient";
import {
	type ChunkFileAdapter,
	DRIVE_CHUNK_ALIGNMENT,
	type DecodedFileContext,
	type DriveBackend,
	type EncodedFileContext,
	type EncryptionMode,
	type LocalFileStat,
	PQC_KEYRING_FILENAME,
	type PayloadCodec,
	type PluginSettings,
	type PqcVaultKeyringEnvelope,
	type RemoteFileRecord,
	type RemoteRevisionGuard,
	type ResumableDownloadState,
	type ResumableSessionState,
	type SyncActionType,
	type SyncIndexEntry,
	type SyncProgressEvent,
	type SyncRunSummary,
} from "../types";
import {
	buildConflictPath,
	isPathExcluded,
	normalizeVaultPath,
} from "../utils/pathFilter";
import type { SyncStateStore } from "./syncIndex";

export class PassphraseMismatchError extends Error {
	constructor(message = "Passphrase does not match the encrypted remote vault.") {
		super(message);
		this.name = "PassphraseMismatchError";
		Object.setPrototypeOf(this, new.target.prototype);
	}
}

class DownloadIntegrityError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "DownloadIntegrityError";
		Object.setPrototypeOf(this, new.target.prototype);
	}
}

export interface SyncEngineDeps {
	adapter: ChunkFileAdapter;
	drive: DriveBackend;
	stateStore: SyncStateStore;
	saveState: () => Promise<void>;
	getSettings: () => PluginSettings;
	updateSettings: (patch: Partial<PluginSettings>) => Promise<void>;
	getPassphrase: () => string | null;
	getConfigDir?: () => string;
	onProgress?: (ev: SyncProgressEvent) => void;
	pqcKdfParams?: Argon2CostParams;
}

interface PlannedAction {
	vaultPath: string;
	action: SyncActionType;
	local?: LocalFileStat;
	remote?: RemoteFileRecord;
	index?: SyncIndexEntry;
	precomputedLocalSha?: string;
	estimatedBytes: number;
	oldPath?: string;
	newPath?: string;
}

interface CodecBundle {
	uploadCodec: PayloadCodec;
	plaintextCodec: PayloadCodec;
	getE2EECodec: (encryptFilenames: boolean) => Promise<PayloadCodec>;
	getPqcCodec: (encryptFilenames: boolean) => Promise<PayloadCodec>;
	getUnlockedPqcKeyring: () => UnlockedPqcKeyring | null;
}

const E2EE_FILE_SALT_BYTES = 16;
const E2EE_IV_PREFIX_BYTES = 8;
const PQC_KEYRING_CACHE_LIMIT = 16;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function errorMessage(err: unknown): string {
	if (err instanceof Error) return err.message;
	return String(err);
}

function isPqcPassphraseMismatchCode(err: unknown): boolean {
	return (
		err instanceof Error &&
		(err as Error & { code?: string }).code === "PASSPHRASE_MISMATCH"
	);
}

function throwIfAborted(signal?: AbortSignal): void {
	if (signal?.aborted) {
		const err = new Error("Sync operation aborted.");
		err.name = "AbortError";
		throw err;
	}
}

function isAbortError(err: unknown): boolean {
	return err instanceof Error && err.name === "AbortError";
}

function modeToAppProp(mode: EncryptionMode): "p" | "e" | "q" {
	if (mode === "pqc") return "q";
	if (mode === "e2ee") return "e";
	return "p";
}

function appPropToMode(m?: string): EncryptionMode {
	if (m === "q") return "pqc";
	if (m === "e") return "e2ee";
	return "plain";
}

function validateChunkSize(chunkSizeBytes: number): void {
	if (
		!Number.isInteger(chunkSizeBytes) ||
		chunkSizeBytes < DRIVE_CHUNK_ALIGNMENT ||
		chunkSizeBytes % DRIVE_CHUNK_ALIGNMENT !== 0
	) {
		throw new Error(
			`Invalid chunkSizeBytes (${chunkSizeBytes}): must be a positive multiple of ${DRIVE_CHUNK_ALIGNMENT} bytes (256 KiB).`
		);
	}
}

function getPlaintextOffsetForFrame(
	codec: PayloadCodec,
	frameIndex: number,
	chunkSizeBytes: number
): number {
	if (frameIndex <= 0) return 0;
	const frame0Len = codec.getPlaintextChunkLength(0, chunkSizeBytes);
	if (frameIndex === 1) return frame0Len;
	const subsequentLen = codec.getPlaintextChunkLength(1, chunkSizeBytes);
	return frame0Len + (frameIndex - 1) * subsequentLen;
}

function getRemoteEffectiveMtime(remote: RemoteFileRecord): number {
	const fromProp = Number(remote.appProperties?.t);
	if (Number.isFinite(fromProp) && fromProp > 0) {
		return fromProp;
	}
	return remote.modifiedTime;
}

function getRemoteDownloadChunkSize(
	remote: RemoteFileRecord,
	fallbackChunkSize: number
): number {
	const raw = Number(remote.appProperties?.cs);
	if (
		Number.isInteger(raw) &&
		raw >= DRIVE_CHUNK_ALIGNMENT &&
		raw % DRIVE_CHUNK_ALIGNMENT === 0
	) {
		return raw;
	}
	return fallbackChunkSize;
}

function createRandomE2EEFileContext(totalPlaintextSize: number): EncodedFileContext {
	const fileSalt = new Uint8Array(E2EE_FILE_SALT_BYTES);
	const ivPrefix = new Uint8Array(E2EE_IV_PREFIX_BYTES);
	window.crypto.getRandomValues(fileSalt);
	window.crypto.getRandomValues(ivPrefix);
	return {
		fileSalt,
		ivPrefix,
		totalPlaintextSize,
	};
}

function restorePqcFileContextFromHeader(
	pqcHeaderBase64: string,
	totalPlaintextSize: number
): EncodedFileContext {
	const pqcHeaderBytes = base64ToUint8(pqcHeaderBase64);
	return {
		fileSalt: pqcHeaderBytes.slice(16, 32),
		ivPrefix: pqcHeaderBytes.slice(32, 40),
		totalPlaintextSize,
		pqcHeaderBytes,
	};
}

function buildRemoteGuard(remote: RemoteFileRecord): RemoteRevisionGuard {
	return {
		md5Checksum: remote.md5Checksum,
		headRevisionId: remote.headRevisionId,
		modifiedTime: remote.modifiedTime,
		etag: remote.etag,
	};
}

function extractKeyringAndUserRemoteFiles(rawRemoteFiles: RemoteFileRecord[]): {
	remoteKeyringRecord: RemoteFileRecord | undefined;
	userRemoteFiles: RemoteFileRecord[];
} {
	let remoteKeyringRecord: RemoteFileRecord | undefined;
	const userRemoteFiles: RemoteFileRecord[] = [];
	for (const rec of rawRemoteFiles) {
		if (rec.trashed) continue;
		const normPath = normalizeVaultPath(rec.remotePath);
		if (normPath === PQC_KEYRING_FILENAME) {
			if (
				!remoteKeyringRecord ||
				rec.modifiedTime > remoteKeyringRecord.modifiedTime
			) {
				remoteKeyringRecord = rec;
			}
			continue;
		}
		userRemoteFiles.push(rec);
	}
	return { remoteKeyringRecord, userRemoteFiles };
}

export class SyncEngine {
	private readonly deps: SyncEngineDeps;
	private readonly pqcKeyringCache = new Map<string, UnlockedPqcKeyring>();
	private syncing = false;

	constructor(deps: SyncEngineDeps) {
		this.deps = deps;
	}

	isSyncing(): boolean {
		return this.syncing;
	}

	async runSync(signal?: AbortSignal): Promise<SyncRunSummary> {
		if (this.syncing) {
			throw new Error("A sync operation is already in progress.");
		}

		this.syncing = true;
		const summary: SyncRunSummary = {
			startedAt: Date.now(),
			finishedAt: 0,
			uploaded: 0,
			downloaded: 0,
			deletedLocal: 0,
			deletedRemote: 0,
			renamedRemote: 0,
			renamedLocal: 0,
			conflicts: [],
			skippedMobileLimit: [],
			errors: [],
		};

		try {
			throwIfAborted(signal);

			let settings = this.deps.getSettings();
			validateChunkSize(settings.chunkSizeBytes);

			this.emitProgress({
				phase: "scanning",
				completedFiles: 0,
				totalFiles: 0,
				transferredBytes: 0,
				totalBytes: 0,
				message: "Connecting to Google Drive and scanning vault...",
			});

			// 1. Ensure remote root folder exists
			const rootFolder = await this.deps.drive.ensureRootFolder(
				settings.remoteRootFolder,
				settings.remoteRootFolderId || undefined
			);
			const rootFolderId = rootFolder.id;
			const rootProps = rootFolder.appProperties ?? {};

			if (rootFolderId !== settings.remoteRootFolderId) {
				await this.deps.updateSettings({ remoteRootFolderId: rootFolderId });
				settings = this.deps.getSettings();
			}

			throwIfAborted(signal);

			// 2. Scan local files & remote vault tree BEFORE user-file decoding so `.ogd-keyring.json` is extracted cleanly
			const [rawLocalFiles, rawRemoteFiles] = await Promise.all([
				this.deps.adapter.listFiles(),
				this.deps.drive.listVaultTree(rootFolderId),
			]);

			throwIfAborted(signal);

			const { remoteKeyringRecord, userRemoteFiles } =
				extractKeyringAndUserRemoteFiles(rawRemoteFiles);

			// 3. Encryption / root metadata & PQC keyring handshake (throws PassphraseMismatchError BEFORE modifying any files!)
			const codecs = await this.initializeCodecsForSync(
				rootFolderId,
				rootProps,
				remoteKeyringRecord,
				settings,
				signal
			);
			settings = this.deps.getSettings();

			throwIfAborted(signal);

			const localMap = new Map<string, LocalFileStat>();
			for (const file of rawLocalFiles) {
				const normalized = normalizeVaultPath(file.path);
				if (!normalized) continue;
				if (isPathExcluded(normalized, settings.excludePatterns, this.deps.getConfigDir?.())) {
					continue;
				}
				localMap.set(normalized, {
					path: normalized,
					mtime: file.mtime,
					size: file.size,
				});
			}

			const remoteMap = new Map<string, RemoteFileRecord>();
			for (const rec of userRemoteFiles) {
				if (rec.trashed) continue;

				let decodedPath: string;
				if (rec.appProperties?.fn === "1") {
					try {
						const fnCodec =
							rec.appProperties?.m === "q"
								? await codecs.getPqcCodec(true)
								: await codecs.getE2EECodec(true);
						decodedPath = normalizeVaultPath(await fnCodec.decodePath(rec.remotePath));
					} catch (err) {
						summary.errors.push({
							path: rec.remotePath,
							error: `Failed to decode encrypted remote filename: ${errorMessage(err)}`,
						});
						continue;
					}
				} else {
					decodedPath = normalizeVaultPath(rec.remotePath);
				}

				if (!decodedPath) continue;
				if (isPathExcluded(decodedPath, settings.excludePatterns, this.deps.getConfigDir?.())) {
					continue;
				}

				const existing = remoteMap.get(decodedPath);
				if (!existing) {
					remoteMap.set(decodedPath, rec);
				} else {
					// Deterministic tie-break if Drive contains duplicate files for the same path
					const indexedId = this.deps.stateStore.getEntry(decodedPath)?.remoteFileId;
					if (
						rec.modifiedTime > existing.modifiedTime ||
						(rec.modifiedTime === existing.modifiedTime && rec.id === indexedId)
					) {
						remoteMap.set(decodedPath, rec);
					}
				}
			}

			// 4. Build 3-way reconciliation plan
			this.emitProgress({
				phase: "planning",
				completedFiles: 0,
				totalFiles: 0,
				transferredBytes: 0,
				totalBytes: 0,
				message: "Planning 3-way sync actions...",
			});

			const indexMap = new Map<string, SyncIndexEntry>();
			for (const entry of this.deps.stateStore.getAllEntries()) {
				const normalized = normalizeVaultPath(entry.vaultPath);
				if (!normalized) continue;
				if (isPathExcluded(normalized, settings.excludePatterns, this.deps.getConfigDir?.())) {
					continue;
				}
				indexMap.set(normalized, entry);
			}

			const allPaths = new Set<string>([
				...localMap.keys(),
				...remoteMap.keys(),
				...indexMap.keys(),
			]);
			const sortedPaths = Array.from(allPaths).sort();

			const candidateActions: PlannedAction[] = [];
			let stateDirty = false;

			for (const vaultPath of sortedPaths) {
				throwIfAborted(signal);
				const local = localMap.get(vaultPath);
				const remote = remoteMap.get(vaultPath);
				const index = indexMap.get(vaultPath);

				try {
					const planned = await this.planPathAction(
						vaultPath,
						local,
						remote,
						index,
						settings
					);
					if (planned.stateMutated) {
						stateDirty = true;
					}
					if (planned.action) {
						candidateActions.push(planned.action);
					}
				} catch (err) {
					if (isAbortError(err) || signal?.aborted) throw err;
					summary.errors.push({
						path: vaultPath,
						error: errorMessage(err),
					});
				}
			}

			if (stateDirty) {
				await this.deps.saveState();
			}

			// 4b. 0-Byte Rename / Move Pairing Pass (local->remote & remote->local)
			const actions = await this.pairRenameActions(
				candidateActions,
				remoteMap,
				codecs,
				signal
			);

			// 5. Execute planned actions
			const totalFiles = actions.length;
			const totalBytes = actions.reduce((acc, a) => acc + a.estimatedBytes, 0);
			let completedFiles = 0;
			let completedBytesBase = 0;

			for (const item of actions) {
				throwIfAborted(signal);

				this.emitProgress({
					phase: "transferring",
					currentPath: item.vaultPath,
					action: item.action,
					completedFiles,
					totalFiles,
					transferredBytes: completedBytesBase,
					totalBytes,
					message: `${item.action}: ${item.vaultPath}`,
				});

				const onFileBytesProgress = (fileBytes: number) => {
					this.emitProgress({
						phase: "transferring",
						currentPath: item.vaultPath,
						action: item.action,
						completedFiles,
						totalFiles,
						transferredBytes: Math.min(
							totalBytes,
							completedBytesBase + fileBytes
						),
						totalBytes,
						message: `${item.action}: ${item.vaultPath}`,
					});
				};

				try {
					switch (item.action) {
						case "skip-mobile-limit": {
							summary.skippedMobileLimit.push(item.vaultPath);
							break;
						}
						case "delete-local": {
							await this.deps.adapter.deleteFile(item.vaultPath);
							await this.deps.adapter.deletePart(item.vaultPath);
							this.deps.stateStore.removeEntry(item.vaultPath);
							this.deps.stateStore.clearPendingUpload(item.vaultPath);
							this.deps.stateStore.clearPendingDownload(item.vaultPath);
							await this.deps.saveState();
							summary.deletedLocal += 1;
							break;
						}
						case "delete-remote": {
							if (item.remote) {
								await this.deps.drive.trashRemoteFile(item.remote.id);
							}
							await this.deps.adapter.deletePart(item.vaultPath);
							this.deps.stateStore.removeEntry(item.vaultPath);
							this.deps.stateStore.clearPendingUpload(item.vaultPath);
							this.deps.stateStore.clearPendingDownload(item.vaultPath);
							await this.deps.saveState();
							summary.deletedRemote += 1;
							break;
						}
						case "rename-remote": {
							await this.executeRenameRemote({
								item,
								rootFolderId,
								codecs,
								settings,
								summary,
								onProgress: onFileBytesProgress,
								signal,
							});
							break;
						}
						case "rename-local": {
							await this.executeRenameLocal({
								item,
								summary,
							});
							break;
						}
						case "upload-new": {
							if (!item.local) break;
							await this.uploadLocalFile({
								rootFolderId,
								local: item.local,
								existingRemote: undefined,
								codec: codecs.uploadCodec,
								unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
								chunkSizeBytes: settings.chunkSizeBytes,
								precomputedSha: item.precomputedLocalSha,
								allowResume: true,
								onProgress: onFileBytesProgress,
								signal,
							});
							summary.uploaded += 1;
							break;
						}
						case "upload-update": {
							if (!item.local) break;
							try {
								await this.uploadLocalFile({
									rootFolderId,
									local: item.local,
									existingRemote: item.remote,
									codec: codecs.uploadCodec,
									unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
									chunkSizeBytes: settings.chunkSizeBytes,
									precomputedSha: item.precomputedLocalSha,
									allowResume: true,
									onProgress: onFileBytesProgress,
									signal,
								});
								summary.uploaded += 1;
							} catch (err) {
								if (err instanceof RemotePreconditionError) {
									await this.handleUploadPreconditionPivot({
										item,
										err,
										rootFolderId,
										codecs,
										settings,
										summary,
										onProgress: onFileBytesProgress,
										signal,
									});
								} else {
									throw err;
								}
							}
							break;
						}
						case "download-new":
						case "download-update": {
							if (!item.remote) break;
							await this.downloadRemoteFile({
								vaultPath: item.vaultPath,
								remote: item.remote,
								codecs,
								settings,
								onProgress: onFileBytesProgress,
								signal,
							});
							summary.downloaded += 1;
							break;
						}
						case "conflict": {
							if (!item.local || !item.remote) break;
							await this.resolveConflict({
								vaultPath: item.vaultPath,
								local: item.local,
								remote: item.remote,
								rootFolderId,
								codecs,
								settings,
								precomputedLocalSha: item.precomputedLocalSha,
								summary,
								onProgress: onFileBytesProgress,
								signal,
							});
							break;
						}
					}
				} catch (err) {
					if (isAbortError(err) || signal?.aborted) throw err;
					summary.errors.push({
						path: item.vaultPath,
						error: errorMessage(err),
					});
				}

				completedFiles += 1;
				completedBytesBase += item.estimatedBytes;
			}

			// 6. Prune resolved or stale pending local renames
			this.prunePendingRenames(localMap);

			summary.finishedAt = Date.now();
			this.deps.stateStore.setLastSyncAt(summary.finishedAt);
			await this.deps.saveState();

			this.emitProgress({
				phase: "completed",
				completedFiles,
				totalFiles,
				transferredBytes: totalBytes,
				totalBytes,
				message: `Sync complete (${summary.uploaded} up, ${summary.downloaded} down, ${summary.renamedLocal + summary.renamedRemote} renamed, ${summary.errors.length} errors).`,
			});

			return summary;
		} catch (err) {
			summary.finishedAt = Date.now();
			this.emitProgress({
				phase: "error",
				completedFiles: 0,
				totalFiles: 0,
				transferredBytes: 0,
				totalBytes: 0,
				message: errorMessage(err),
			});
			throw err;
		} finally {
			this.syncing = false;
		}
	}

	async migrateEncryptionMode(
		targetMode: EncryptionMode,
		passphrase: string | null,
		signal?: AbortSignal,
		targetEncryptFilenames?: boolean
	): Promise<SyncRunSummary> {
		if (this.syncing) {
			throw new Error("A sync or migration operation is already in progress.");
		}

		this.syncing = true;
		const summary: SyncRunSummary = {
			startedAt: Date.now(),
			finishedAt: 0,
			uploaded: 0,
			downloaded: 0,
			deletedLocal: 0,
			deletedRemote: 0,
			renamedRemote: 0,
			renamedLocal: 0,
			conflicts: [],
			skippedMobileLimit: [],
			errors: [],
		};

		try {
			throwIfAborted(signal);

			let settings = this.deps.getSettings();
			validateChunkSize(settings.chunkSizeBytes);

			if (
				(targetMode === "e2ee" || targetMode === "pqc") &&
				(!passphrase || passphrase.length === 0)
			) {
				throw new Error(
					`A non-empty passphrase is required to migrate to ${targetMode.toUpperCase()} mode.`
				);
			}

			this.emitProgress({
				phase: "scanning",
				completedFiles: 0,
				totalFiles: 0,
				transferredBytes: 0,
				totalBytes: 0,
				message: `Preparing migration to ${targetMode} mode...`,
			});

			const rootFolder = await this.deps.drive.ensureRootFolder(
				settings.remoteRootFolder,
				settings.remoteRootFolderId || undefined
			);
			const rootFolderId = rootFolder.id;
			const oldRootProps = rootFolder.appProperties ?? {};

			throwIfAborted(signal);

			// Scan existing remote files BEFORE changing root metadata so we can locate & replace old files cleanly
			const rawExistingRemoteFiles = await this.deps.drive.listVaultTree(rootFolderId);
			const { remoteKeyringRecord, userRemoteFiles } =
				extractKeyringAndUserRemoteFiles(rawExistingRemoteFiles);

			const remoteById = new Map<string, RemoteFileRecord>();
			const remoteByDecodedPath = new Map<string, RemoteFileRecord>();

			let oldE2EEFnCodec: PayloadCodec | null = null;
			let oldPqcFnCodec: PayloadCodec | null = null;
			const oldPassphrase = this.deps.getPassphrase() || passphrase;
			const oldSalt = oldRootProps.s || settings.vaultSaltBase64;
			if (oldPassphrase && oldSalt) {
				try {
					const oldDerived = await createE2EECodec({
						passphrase: oldPassphrase,
						vaultSaltBase64: oldSalt,
						encryptFilenames: true,
					});
					oldE2EEFnCodec = oldDerived.codec;
				} catch {
					oldE2EEFnCodec = null;
				}
			}

			if (oldPassphrase && remoteKeyringRecord) {
				try {
					const oldEnv = await this.loadRemoteKeyringEnvelope(
						remoteKeyringRecord,
						settings,
						signal
					);
					const oldUnlocked = await this.unlockOrGetCachedPqcKeyring(
						rootFolderId,
						oldEnv,
						oldPassphrase
					);
					oldPqcFnCodec = await createPqcHybridCodec({
						keyring: oldUnlocked,
						encryptFilenames: true,
					});
				} catch {
					oldPqcFnCodec = null;
				}
			}

			for (const rec of userRemoteFiles) {
				if (rec.trashed) continue;
				remoteById.set(rec.id, rec);

				if (rec.appProperties?.fn === "1") {
					const decoderCodec =
						rec.appProperties?.m === "q" ? oldPqcFnCodec : oldE2EEFnCodec;
					if (decoderCodec) {
						try {
							const decoded = normalizeVaultPath(
								await decoderCodec.decodePath(rec.remotePath)
							);
							if (decoded) remoteByDecodedPath.set(decoded, rec);
						} catch {
							// Ignore undecodable foreign record during migration lookup
						}
					}
				} else {
					const normalized = normalizeVaultPath(rec.remotePath);
					if (normalized) remoteByDecodedPath.set(normalized, rec);
				}
			}

			throwIfAborted(signal);

			// Prepare target codec & update settings + root folder metadata
			const effectiveEncryptFilenames =
				targetMode === "plain"
					? false
					: (targetEncryptFilenames ?? settings.encryptFilenames);

			const settingsPatch: Partial<PluginSettings> = {
				remoteRootFolderId: rootFolderId,
				encryptionMode: targetMode,
			};
			if (targetEncryptFilenames !== undefined) {
				settingsPatch.encryptFilenames =
					targetMode === "plain" ? false : targetEncryptFilenames;
			} else if (targetMode === "plain") {
				settingsPatch.encryptFilenames = false;
			}

			let targetCodec: PayloadCodec;
			let targetPqcKeyring: UnlockedPqcKeyring | null = null;

			if (targetMode === "pqc") {
				const pass = passphrase as string;
				let unlocked: UnlockedPqcKeyring | null = null;

				if (remoteKeyringRecord) {
					const existingEnv = await this.loadRemoteKeyringEnvelope(
						remoteKeyringRecord,
						settings,
						signal
					);
					try {
						unlocked = await this.unlockOrGetCachedPqcKeyring(
							rootFolderId,
							existingEnv,
							pass
						);
					} catch (err) {
						if (err instanceof PassphraseMismatchError) {
							if (settings.encryptionMode === "pqc") {
								// Already in PQC mode -> never silently overwrite keyring on wrong passphrase
								throw err;
							}
							// Migrating from plain/e2ee with a new passphrase -> generate fresh keyring below
							unlocked = null;
						} else {
							throw err;
						}
					}
				}

				if (!unlocked) {
					unlocked = await generatePqcVaultKeyring(
						pass,
						this.deps.pqcKdfParams ?? DEFAULT_ARGON2_PARAMS
					);
					await this.uploadRemoteKeyringEnvelope(
						rootFolderId,
						unlocked.envelope,
						settings.chunkSizeBytes,
						remoteKeyringRecord?.id,
						signal
					);
					this.cacheUnlockedPqcKeyring(rootFolderId, unlocked, pass);
				}

				targetPqcKeyring = unlocked;
				settingsPatch.pqcKeyringJson = serializePqcKeyring(unlocked.envelope);

				targetCodec = await createPqcHybridCodec({
					keyring: unlocked,
					encryptFilenames: effectiveEncryptFilenames,
				});

				await this.deps.updateSettings(settingsPatch);
				settings = this.deps.getSettings();

				await this.deps.drive.updateFileAppProperties(rootFolderId, {
					m: "q",
					kid: unlocked.keyId,
					kc: unlocked.keyCheckHex24,
				});
			} else if (targetMode === "e2ee") {
				const vaultSaltBase64 =
					settings.vaultSaltBase64 ||
					oldRootProps.s ||
					generateVaultSaltBase64();
				settingsPatch.vaultSaltBase64 = vaultSaltBase64;

				const e2ee = await createE2EECodec({
					passphrase: passphrase as string,
					vaultSaltBase64,
					encryptFilenames: effectiveEncryptFilenames,
				});
				targetCodec = e2ee.codec;

				await this.deps.updateSettings(settingsPatch);
				settings = this.deps.getSettings();

				await this.deps.drive.updateFileAppProperties(rootFolderId, {
					s: vaultSaltBase64,
					kc: e2ee.keyCheckHex16,
					m: "e",
				});
			} else {
				targetCodec = createPlaintextCodec();

				await this.deps.updateSettings(settingsPatch);
				settings = this.deps.getSettings();

				await this.deps.drive.updateFileAppProperties(rootFolderId, {
					m: "p",
				});
			}

			// Clear all stale pending upload/download sessions, `.ogdpart` files, and pending renames
			for (const pendingDl of this.deps.stateStore.getAllPendingDownloads()) {
				await this.deps.adapter.deletePart(pendingDl.vaultPath);
			}
			this.deps.stateStore.clearAllPendingUploads();
			this.deps.stateStore.clearAllPendingDownloads();
			this.deps.stateStore.clearPendingRenames();
			await this.deps.saveState();

			// Scan all non-excluded local files to re-upload in targetMode
			const rawLocalFiles = await this.deps.adapter.listFiles();
			const localFiles: LocalFileStat[] = [];
			for (const file of rawLocalFiles) {
				const normalized = normalizeVaultPath(file.path);
				if (!normalized) continue;
				if (isPathExcluded(normalized, settings.excludePatterns, this.deps.getConfigDir?.())) {
					continue;
				}
				localFiles.push({
					path: normalized,
					mtime: file.mtime,
					size: file.size,
				});
			}
			localFiles.sort((a, b) => a.path.localeCompare(b.path));

			const totalFiles = localFiles.length;
			const totalBytes = localFiles.reduce((acc, f) => acc + f.size, 0);
			let completedFiles = 0;
			let completedBytesBase = 0;

			for (const local of localFiles) {
				throwIfAborted(signal);

				this.emitProgress({
					phase: "transferring",
					currentPath: local.path,
					action: "upload-update",
					completedFiles,
					totalFiles,
					transferredBytes: completedBytesBase,
					totalBytes,
					message: `Migrating (${targetMode}): ${local.path}`,
				});

				try {
					const indexedEntry = this.deps.stateStore.getEntry(local.path);
					const existingRemote =
						(indexedEntry ? remoteById.get(indexedEntry.remoteFileId) : undefined) ??
						remoteByDecodedPath.get(local.path);

					await this.uploadLocalFile({
						rootFolderId,
						local,
						existingRemote,
						codec: targetCodec,
						unlockedPqcKeyring: targetPqcKeyring,
						chunkSizeBytes: settings.chunkSizeBytes,
						allowResume: false,
						skipPreconditionGuard: true,
						onProgress: (uploadedBytes) => {
							this.emitProgress({
								phase: "transferring",
								currentPath: local.path,
								action: "upload-update",
								completedFiles,
								totalFiles,
								transferredBytes: Math.min(
									totalBytes,
									completedBytesBase + uploadedBytes
								),
								totalBytes,
								message: `Migrating (${targetMode}): ${local.path}`,
							});
						},
						signal,
					});
					summary.uploaded += 1;
				} catch (err) {
					if (isAbortError(err) || signal?.aborted) throw err;
					summary.errors.push({
						path: local.path,
						error: errorMessage(err),
					});
				}

				completedFiles += 1;
				completedBytesBase += local.size;
			}

			summary.finishedAt = Date.now();
			this.deps.stateStore.setLastSyncAt(summary.finishedAt);
			await this.deps.saveState();

			this.emitProgress({
				phase: "completed",
				completedFiles,
				totalFiles,
				transferredBytes: totalBytes,
				totalBytes,
				message: `Migration to ${targetMode} complete (${summary.uploaded} uploaded, ${summary.errors.length} errors).`,
			});

			return summary;
		} catch (err) {
			summary.finishedAt = Date.now();
			this.emitProgress({
				phase: "error",
				completedFiles: 0,
				totalFiles: 0,
				transferredBytes: 0,
				totalBytes: 0,
				message: errorMessage(err),
			});
			throw err;
		} finally {
			this.syncing = false;
		}
	}

	/**
	 * Zero-upload Post-Quantum passphrase rotation:
	 * Re-wraps the remote `.ogd-keyring.json` envelope under `newPassphrase` while keeping
	 * the ML-KEM-1024 / X25519 keypair and filename secret unchanged — 0 user files re-uploaded.
	 */
	async rotatePqcPassphrase(
		oldPassphrase: string,
		newPassphrase: string,
		signal?: AbortSignal
	): Promise<{ keyId: string }> {
		if (this.syncing) {
			throw new Error("A sync or migration operation is already in progress.");
		}
		if (!oldPassphrase || !newPassphrase) {
			throw new Error("Both current and new passphrases must be non-empty.");
		}

		this.syncing = true;
		try {
			throwIfAborted(signal);

			let settings = this.deps.getSettings();
			validateChunkSize(settings.chunkSizeBytes);

			const rootFolder = await this.deps.drive.ensureRootFolder(
				settings.remoteRootFolder,
				settings.remoteRootFolderId || undefined
			);
			const rootFolderId = rootFolder.id;

			if (rootFolderId !== settings.remoteRootFolderId) {
				await this.deps.updateSettings({ remoteRootFolderId: rootFolderId });
				settings = this.deps.getSettings();
			}

			throwIfAborted(signal);

			const rawRemoteFiles = await this.deps.drive.listVaultTree(rootFolderId);
			const { remoteKeyringRecord } = extractKeyringAndUserRemoteFiles(rawRemoteFiles);
			if (!remoteKeyringRecord) {
				throw new Error(
					`Post-quantum vault keyring (${PQC_KEYRING_FILENAME}) was not found on Google Drive. Initialize PQC sync or migrate your vault to PQC mode first.`
				);
			}

			const remoteEnvelope = await this.downloadRemoteKeyringEnvelope(
				remoteKeyringRecord,
				settings.chunkSizeBytes,
				signal
			);

			throwIfAborted(signal);

			let rotated: UnlockedPqcKeyring;
			try {
				rotated = await rotatePqcVaultKeyringPassphrase(
					remoteEnvelope,
					oldPassphrase,
					newPassphrase,
					this.deps.pqcKdfParams ?? DEFAULT_ARGON2_PARAMS
				);
			} catch (err) {
				if (isPqcPassphraseMismatchCode(err)) {
					throw new PassphraseMismatchError(
						"Current passphrase does not match the remote PQC vault keyring."
					);
				}
				throw err;
			}

			throwIfAborted(signal);

			// Re-upload ONLY `.ogd-keyring.json` — zero user files or attachments touched!
			await this.uploadRemoteKeyringEnvelope(
				rootFolderId,
				rotated.envelope,
				settings.chunkSizeBytes,
				remoteKeyringRecord.id,
				signal
			);

			await this.deps.drive.updateFileAppProperties(rootFolderId, {
				m: "q",
				kid: rotated.keyId,
				kc: rotated.keyCheckHex24,
			});

			await this.deps.updateSettings({
				remoteRootFolderId: rootFolderId,
				pqcKeyringJson: serializePqcKeyring(rotated.envelope),
			});

			// Evict stale keyring cache entries for this root folder and cache the rotated keyring
			for (const cacheKey of Array.from(this.pqcKeyringCache.keys())) {
				if (cacheKey.startsWith(`${rootFolderId}:`)) {
					this.pqcKeyringCache.delete(cacheKey);
				}
			}
			this.cacheUnlockedPqcKeyring(rootFolderId, rotated, newPassphrase);

			return { keyId: rotated.keyId };
		} finally {
			this.syncing = false;
		}
	}

	private cacheUnlockedPqcKeyring(
		rootFolderId: string,
		unlocked: UnlockedPqcKeyring,
		passphrase: string
	): void {
		const cacheKey = `${rootFolderId}:${unlocked.keyId}:${unlocked.keyCheckHex24}:${passphrase}`;
		if (
			!this.pqcKeyringCache.has(cacheKey) &&
			this.pqcKeyringCache.size >= PQC_KEYRING_CACHE_LIMIT
		) {
			const oldest = this.pqcKeyringCache.keys().next().value;
			if (oldest !== undefined) {
				this.pqcKeyringCache.delete(oldest);
			}
		}
		this.pqcKeyringCache.set(cacheKey, unlocked);
	}

	private async unlockOrGetCachedPqcKeyring(
		rootFolderId: string,
		envelope: PqcVaultKeyringEnvelope,
		passphrase: string
	): Promise<UnlockedPqcKeyring> {
		const cacheKey = `${rootFolderId}:${envelope.keyId}:${envelope.keyCheckHex24}:${passphrase}`;
		const cached = this.pqcKeyringCache.get(cacheKey);
		if (cached) {
			return cached;
		}

		try {
			const unlocked = await unlockPqcVaultKeyring(envelope, passphrase);
			this.cacheUnlockedPqcKeyring(rootFolderId, unlocked, passphrase);
			return unlocked;
		} catch (err) {
			if (isPqcPassphraseMismatchCode(err)) {
				throw new PassphraseMismatchError(
					"Encryption passphrase does not match the remote PQC vault keyring."
				);
			}
			throw err;
		}
	}

	private async loadRemoteKeyringEnvelope(
		remoteKeyringRecord: RemoteFileRecord,
		settings: PluginSettings,
		signal?: AbortSignal
	): Promise<PqcVaultKeyringEnvelope> {
		const remoteKid = remoteKeyringRecord.appProperties?.kid;
		const remoteKc = remoteKeyringRecord.appProperties?.kc;

		if (settings.pqcKeyringJson && remoteKid && remoteKc) {
			try {
				const parsedLocal = parsePqcKeyring(settings.pqcKeyringJson);
				if (
					parsedLocal.keyId === remoteKid &&
					parsedLocal.keyCheckHex24 === remoteKc
				) {
					return parsedLocal;
				}
			} catch {
				// Fall through to downloading fresh remote keyring
			}
		}

		return this.downloadRemoteKeyringEnvelope(
			remoteKeyringRecord,
			settings.chunkSizeBytes,
			signal
		);
	}

	private async downloadRemoteKeyringEnvelope(
		record: RemoteFileRecord,
		chunkSizeBytes: number,
		signal?: AbortSignal
	): Promise<PqcVaultKeyringEnvelope> {
		const parts: Uint8Array[] = [];
		let totalBytes = 0;

		await this.deps.drive.downloadFileChunked({
			fileId: record.id,
			totalRemoteBytes: record.size,
			chunkSizeBytes,
			startChunkIndex: 0,
			signal,
			onChunk: async (chunk) => {
				if (chunk.byteLength > 0) {
					parts.push(chunk.slice());
					totalBytes += chunk.byteLength;
				}
			},
		});

		const combined = new Uint8Array(totalBytes);
		let offset = 0;
		for (const part of parts) {
			combined.set(part, offset);
			offset += part.byteLength;
		}

		const jsonText = utf8Decoder.decode(combined);
		return parsePqcKeyring(jsonText);
	}

	private async uploadRemoteKeyringEnvelope(
		rootFolderId: string,
		envelope: PqcVaultKeyringEnvelope,
		chunkSizeBytes: number,
		existingFileId?: string,
		signal?: AbortSignal
	): Promise<RemoteFileRecord> {
		const serialized = serializePqcKeyring(envelope);
		const bytes = utf8Encoder.encode(serialized);

		return this.deps.drive.uploadFileChunked({
			rootFolderId,
			remotePath: PQC_KEYRING_FILENAME,
			existingFileId,
			totalEncodedBytes: bytes.byteLength,
			chunkSizeBytes,
			appProperties: {
				m: "q",
				kid: envelope.keyId,
				kc: envelope.keyCheckHex24,
			},
			signal,
			readEncodedChunk: async (_chunkIndex, byteOffset, byteLength) => {
				return bytes.slice(byteOffset, byteOffset + byteLength);
			},
		});
	}

	private async initializeCodecsForSync(
		rootFolderId: string,
		rootProps: Record<string, string>,
		remoteKeyringRecord: RemoteFileRecord | undefined,
		settings: PluginSettings,
		signal?: AbortSignal
	): Promise<CodecBundle> {
		const plaintextCodec = createPlaintextCodec();
		const cachedE2EE = new Map<boolean, PayloadCodec>();
		const cachedPqc = new Map<boolean, PayloadCodec>();

		let activeVaultSalt = rootProps.s || settings.vaultSaltBase64 || "";
		let activeUnlockedPqcKeyring: UnlockedPqcKeyring | null = null;

		const getE2EECodec = async (encryptFilenames: boolean): Promise<PayloadCodec> => {
			const hit = cachedE2EE.get(encryptFilenames);
			if (hit) return hit;

			const passphrase = this.deps.getPassphrase();
			if (!passphrase || passphrase.length === 0) {
				throw new Error("Encryption passphrase is required to decrypt E2EE files.");
			}
			if (!activeVaultSalt) {
				throw new Error("Remote vault salt is missing; cannot derive E2EE keys.");
			}
			const derived = await createE2EECodec({
				passphrase,
				vaultSaltBase64: activeVaultSalt,
				encryptFilenames,
			});
			cachedE2EE.set(encryptFilenames, derived.codec);
			return derived.codec;
		};

		const getPqcCodec = async (encryptFilenames: boolean): Promise<PayloadCodec> => {
			const hit = cachedPqc.get(encryptFilenames);
			if (hit) return hit;

			if (!activeUnlockedPqcKeyring) {
				const passphrase = this.deps.getPassphrase();
				if (!passphrase || passphrase.length === 0) {
					throw new Error("Encryption passphrase is required to decrypt PQC files.");
				}

				let envelope: PqcVaultKeyringEnvelope;
				if (remoteKeyringRecord) {
					envelope = await this.loadRemoteKeyringEnvelope(
						remoteKeyringRecord,
						settings,
						signal
					);
				} else if (settings.pqcKeyringJson) {
					envelope = parsePqcKeyring(settings.pqcKeyringJson);
				} else {
					throw new Error(
						`Remote PQC keyring (${PQC_KEYRING_FILENAME}) is missing; cannot decrypt OGDV2 files.`
					);
				}

				activeUnlockedPqcKeyring = await this.unlockOrGetCachedPqcKeyring(
					rootFolderId,
					envelope,
					passphrase
				);
			}

			const pqcCodec = await createPqcHybridCodec({
				keyring: activeUnlockedPqcKeyring,
				encryptFilenames,
			});
			cachedPqc.set(encryptFilenames, pqcCodec);
			return pqcCodec;
		};

		if (settings.encryptionMode === "pqc") {
			const passphrase = this.deps.getPassphrase();
			if (!passphrase || passphrase.length === 0) {
				throw new Error("Encryption passphrase is required for PQC sync.");
			}

			let unlocked: UnlockedPqcKeyring;
			if (remoteKeyringRecord) {
				const envelope = await this.loadRemoteKeyringEnvelope(
					remoteKeyringRecord,
					settings,
					signal
				);
				unlocked = await this.unlockOrGetCachedPqcKeyring(
					rootFolderId,
					envelope,
					passphrase
				);

				const serialized = serializePqcKeyring(envelope);
				if (settings.pqcKeyringJson !== serialized) {
					await this.deps.updateSettings({ pqcKeyringJson: serialized });
				}

				if (
					rootProps.m !== "q" ||
					rootProps.kid !== unlocked.keyId ||
					rootProps.kc !== unlocked.keyCheckHex24
				) {
					await this.deps.drive.updateFileAppProperties(rootFolderId, {
						m: "q",
						kid: unlocked.keyId,
						kc: unlocked.keyCheckHex24,
					});
				}
			} else {
				unlocked = await generatePqcVaultKeyring(
					passphrase,
					this.deps.pqcKdfParams ?? DEFAULT_ARGON2_PARAMS
				);
				await this.uploadRemoteKeyringEnvelope(
					rootFolderId,
					unlocked.envelope,
					settings.chunkSizeBytes,
					undefined,
					signal
				);
				await this.deps.drive.updateFileAppProperties(rootFolderId, {
					m: "q",
					kid: unlocked.keyId,
					kc: unlocked.keyCheckHex24,
				});
				await this.deps.updateSettings({
					pqcKeyringJson: serializePqcKeyring(unlocked.envelope),
				});
				this.cacheUnlockedPqcKeyring(rootFolderId, unlocked, passphrase);
			}

			activeUnlockedPqcKeyring = unlocked;
			const uploadCodec = await createPqcHybridCodec({
				keyring: unlocked,
				encryptFilenames: settings.encryptFilenames,
			});
			cachedPqc.set(settings.encryptFilenames, uploadCodec);

			return {
				uploadCodec,
				plaintextCodec,
				getE2EECodec,
				getPqcCodec,
				getUnlockedPqcKeyring: () => activeUnlockedPqcKeyring,
			};
		}

		if (settings.encryptionMode === "e2ee") {
			const passphrase = this.deps.getPassphrase();
			if (!passphrase || passphrase.length === 0) {
				throw new Error("Encryption passphrase is required for E2EE sync.");
			}

			if (rootProps.s) {
				const remoteSalt = rootProps.s;
				activeVaultSalt = remoteSalt;

				const derived = await createE2EECodec({
					passphrase,
					vaultSaltBase64: remoteSalt,
					encryptFilenames: settings.encryptFilenames,
				});

				if (rootProps.kc && rootProps.kc !== derived.keyCheckHex16) {
					throw new PassphraseMismatchError(
						"Encryption passphrase does not match the remote vault key check."
					);
				}

				if (settings.vaultSaltBase64 !== remoteSalt) {
					await this.deps.updateSettings({ vaultSaltBase64: remoteSalt });
				}

				if (!rootProps.kc || !rootProps.m) {
					await this.deps.drive.updateFileAppProperties(rootFolderId, {
						s: remoteSalt,
						kc: derived.keyCheckHex16,
						m: "e",
					});
				}

				cachedE2EE.set(settings.encryptFilenames, derived.codec);
				return {
					uploadCodec: derived.codec,
					plaintextCodec,
					getE2EECodec,
					getPqcCodec,
					getUnlockedPqcKeyring: () => activeUnlockedPqcKeyring,
				};
			} else {
				const vaultSaltBase64 = settings.vaultSaltBase64 || generateVaultSaltBase64();
				activeVaultSalt = vaultSaltBase64;

				if (settings.vaultSaltBase64 !== vaultSaltBase64) {
					await this.deps.updateSettings({ vaultSaltBase64 });
				}

				const derived = await createE2EECodec({
					passphrase,
					vaultSaltBase64,
					encryptFilenames: settings.encryptFilenames,
				});

				await this.deps.drive.updateFileAppProperties(rootFolderId, {
					s: vaultSaltBase64,
					kc: derived.keyCheckHex16,
					m: "e",
				});

				cachedE2EE.set(settings.encryptFilenames, derived.codec);
				return {
					uploadCodec: derived.codec,
					plaintextCodec,
					getE2EECodec,
					getPqcCodec,
					getUnlockedPqcKeyring: () => activeUnlockedPqcKeyring,
				};
			}
		}

		// Plaintext mode
		if (!rootProps.m) {
			await this.deps.drive.updateFileAppProperties(rootFolderId, { m: "p" });
		}

		return {
			uploadCodec: plaintextCodec,
			plaintextCodec,
			getE2EECodec,
			getPqcCodec,
			getUnlockedPqcKeyring: () => activeUnlockedPqcKeyring,
		};
	}

	private async planPathAction(
		vaultPath: string,
		local: LocalFileStat | undefined,
		remote: RemoteFileRecord | undefined,
		index: SyncIndexEntry | undefined,
		settings: PluginSettings
	): Promise<{ action: PlannedAction | null; stateMutated: boolean }> {
		// Neither exists locally nor remotely, stale index entry -> prune
		if (!local && !remote) {
			if (index) {
				this.deps.stateStore.removeEntry(vaultPath);
				this.deps.stateStore.clearPendingUpload(vaultPath);
				this.deps.stateStore.clearPendingDownload(vaultPath);
				await this.deps.adapter.deletePart(vaultPath);
				return { action: null, stateMutated: true };
			}
			return { action: null, stateMutated: false };
		}

		// Only local exists
		if (local && !remote) {
			if (!index) {
				if (this.isOverMobileLimit(local.size, settings)) {
					return {
						action: {
							vaultPath,
							action: "skip-mobile-limit",
							local,
							estimatedBytes: 0,
						},
						stateMutated: false,
					};
				}
				return {
					action: {
						vaultPath,
						action: "upload-new",
						local,
						estimatedBytes: local.size,
					},
					stateMutated: false,
				};
			}

			// Exists in index -> deleted remotely while offline
			const localCheck = await this.hasLocalChanged(local, index);
			if (!localCheck.changed) {
				return {
					action: {
						vaultPath,
						action: "delete-local",
						local,
						index,
						estimatedBytes: 0,
					},
					stateMutated: false,
				};
			}

			// Modified locally offline -> preserve edits by re-uploading as new
			if (this.isOverMobileLimit(local.size, settings)) {
				return {
					action: {
						vaultPath,
						action: "skip-mobile-limit",
						local,
						index,
						estimatedBytes: 0,
					},
					stateMutated: false,
				};
			}
			return {
				action: {
					vaultPath,
					action: "upload-new",
					local,
					index,
					precomputedLocalSha: localCheck.sha256,
					estimatedBytes: local.size,
				},
				stateMutated: false,
			};
		}

		// Only remote exists
		if (!local && remote) {
			if (!index) {
				if (this.isOverMobileLimit(remote.size, settings)) {
					return {
						action: {
							vaultPath,
							action: "skip-mobile-limit",
							remote,
							estimatedBytes: 0,
						},
						stateMutated: false,
					};
				}
				return {
					action: {
						vaultPath,
						action: "download-new",
						remote,
						estimatedBytes: remote.size,
					},
					stateMutated: false,
				};
			}

			// Exists in index -> deleted locally while offline
			const remoteChanged = this.hasRemoteChanged(remote, index);
			if (!remoteChanged) {
				return {
					action: {
						vaultPath,
						action: "delete-remote",
						remote,
						index,
						estimatedBytes: 0,
					},
					stateMutated: false,
				};
			}

			// Modified remotely by another device -> preserve remote edit by re-downloading
			if (this.isOverMobileLimit(remote.size, settings)) {
				return {
					action: {
						vaultPath,
						action: "skip-mobile-limit",
						remote,
						index,
						estimatedBytes: 0,
					},
					stateMutated: false,
				};
			}
			return {
				action: {
					vaultPath,
					action: "download-new",
					remote,
					index,
					estimatedBytes: remote.size,
				},
				stateMutated: false,
			};
		}

		// Both local and remote exist
		const localFile = local as LocalFileStat;
		const remoteFile = remote as RemoteFileRecord;

		let precomputedLocalSha: string | undefined;

		if (index) {
			const localCheck = await this.hasLocalChanged(localFile, index);
			const remoteChanged = this.hasRemoteChanged(remoteFile, index);
			precomputedLocalSha = localCheck.sha256;

			if (!localCheck.changed && !remoteChanged) {
				// Keep index metadata fresh if local mtime drifted or revision ID became available
				if (
					localFile.mtime !== index.lastSyncedLocalMtime ||
					localFile.size !== index.lastSyncedLocalSize ||
					(remoteFile.headRevisionId &&
						remoteFile.headRevisionId !== index.lastSyncedRemoteRevisionId)
				) {
					this.deps.stateStore.setEntry({
						...index,
						lastSyncedLocalMtime: localFile.mtime,
						lastSyncedLocalSize: localFile.size,
						lastSyncedRemoteRevisionId:
							remoteFile.headRevisionId ?? index.lastSyncedRemoteRevisionId,
					});
					return { action: null, stateMutated: true };
				}
				return { action: null, stateMutated: false };
			}

			if (localCheck.changed && !remoteChanged) {
				if (this.isOverMobileLimit(localFile.size, settings)) {
					return {
						action: {
							vaultPath,
							action: "skip-mobile-limit",
							local: localFile,
							remote: remoteFile,
							index,
							estimatedBytes: 0,
						},
						stateMutated: false,
					};
				}
				return {
					action: {
						vaultPath,
						action: "upload-update",
						local: localFile,
						remote: remoteFile,
						index,
						precomputedLocalSha,
						estimatedBytes: localFile.size,
					},
					stateMutated: false,
				};
			}

			if (!localCheck.changed && remoteChanged) {
				if (this.isOverMobileLimit(remoteFile.size, settings)) {
					return {
						action: {
							vaultPath,
							action: "skip-mobile-limit",
							local: localFile,
							remote: remoteFile,
							index,
							estimatedBytes: 0,
						},
						stateMutated: false,
					};
				}
				return {
					action: {
						vaultPath,
						action: "download-update",
						local: localFile,
						remote: remoteFile,
						index,
						estimatedBytes: remoteFile.size,
					},
					stateMutated: false,
				};
			}
		}

		// Both changed OR first-time merge without index -> compare plaintext SHA-256 prefix
		const localSha =
			precomputedLocalSha ?? (await this.deps.adapter.computeSha256Hex(localFile.path));
		if (
			remoteFile.appProperties?.h &&
			remoteFile.appProperties.h === localSha.slice(0, 32)
		) {
			// Identical plaintext content -> link in index without conflict or transfer
			this.deps.stateStore.setEntry({
				vaultPath,
				remoteFileId: remoteFile.id,
				remotePath: remoteFile.remotePath,
				lastSyncedLocalMtime: localFile.mtime,
				lastSyncedLocalSize: localFile.size,
				lastSyncedPlainSha256: localSha,
				lastSyncedRemoteModifiedTime: remoteFile.modifiedTime,
				lastSyncedRemoteMd5: remoteFile.md5Checksum ?? "",
				lastSyncedRemoteRevisionId: remoteFile.headRevisionId,
				mode: appPropToMode(remoteFile.appProperties?.m),
			});
			this.deps.stateStore.clearPendingUpload(vaultPath);
			this.deps.stateStore.clearPendingDownload(vaultPath);
			return { action: null, stateMutated: true };
		}

		return {
			action: {
				vaultPath,
				action: "conflict",
				local: localFile,
				remote: remoteFile,
				index,
				precomputedLocalSha: localSha,
				estimatedBytes: localFile.size + remoteFile.size,
			},
			stateMutated: false,
		};
	}

	/**
	 * Pairs candidate delete+create actions into 0-byte `rename-remote` and `rename-local`
	 * moves so large attachments renamed or moved across folders incur zero data re-transfer.
	 */
	private async pairRenameActions(
		candidates: PlannedAction[],
		remoteMap: Map<string, RemoteFileRecord>,
		codecs: CodecBundle,
		signal?: AbortSignal
	): Promise<PlannedAction[]> {
		const consumed = new Set<PlannedAction>();
		const renameActions: PlannedAction[] = [];

		// --- 1. Local Rename -> rename-remote (0 upload bytes) ---
		const deleteRemoteByPath = new Map<string, PlannedAction>();
		const uploadNewByPath = new Map<string, PlannedAction>();
		for (const item of candidates) {
			if (item.action === "delete-remote" && item.remote && item.index) {
				deleteRemoteByPath.set(item.vaultPath, item);
			} else if (
				item.action === "upload-new" &&
				item.local &&
				!remoteMap.has(item.vaultPath)
			) {
				uploadNewByPath.set(item.vaultPath, item);
			}
		}

		const getLocalSha = async (item: PlannedAction): Promise<string> => {
			if (item.precomputedLocalSha) return item.precomputedLocalSha;
			const sha = await this.deps.adapter.computeSha256Hex(item.vaultPath);
			item.precomputedLocalSha = sha;
			return sha;
		};

		const canMoveRemoteModeMatch = (remoteOld: RemoteFileRecord): boolean => {
			return appPropToMode(remoteOld.appProperties?.m) === codecs.uploadCodec.mode;
		};

		// Pass 1a: Explicit recorded Obsidian rename events (highest priority)
		for (const pr of this.deps.stateStore.getPendingRenames()) {
			throwIfAborted(signal);
			const delItem = deleteRemoteByPath.get(pr.oldPath);
			const upItem = uploadNewByPath.get(pr.newPath);
			if (!delItem || !upItem || consumed.has(delItem) || consumed.has(upItem)) {
				continue;
			}
			const oldIndex = delItem.index;
			const remoteOld = delItem.remote;
			const localNew = upItem.local;
			if (!oldIndex || !remoteOld || !localNew) continue;
			if (!canMoveRemoteModeMatch(remoteOld)) continue;
			if (localNew.size !== oldIndex.lastSyncedLocalSize) continue;

			const sha = await getLocalSha(upItem);
			if (sha !== oldIndex.lastSyncedPlainSha256) continue;

			consumed.add(delItem);
			consumed.add(upItem);
			renameActions.push({
				vaultPath: upItem.vaultPath,
				action: "rename-remote",
				oldPath: delItem.vaultPath,
				newPath: upItem.vaultPath,
				local: localNew,
				remote: remoteOld,
				index: oldIndex,
				precomputedLocalSha: sha,
				estimatedBytes: 0,
			});
		}

		// Pass 1b: Content-hash fallback for external renames (e.g. moved while Obsidian was closed)
		const unpairedUploadsBySize = new Map<number, PlannedAction[]>();
		for (const upItem of uploadNewByPath.values()) {
			if (consumed.has(upItem) || !upItem.local) continue;
			const list = unpairedUploadsBySize.get(upItem.local.size);
			if (list) {
				list.push(upItem);
			} else {
				unpairedUploadsBySize.set(upItem.local.size, [upItem]);
			}
		}

		for (const delItem of deleteRemoteByPath.values()) {
			throwIfAborted(signal);
			if (consumed.has(delItem)) continue;
			const oldIndex = delItem.index;
			const remoteOld = delItem.remote;
			if (!oldIndex || !remoteOld) continue;
			if (!canMoveRemoteModeMatch(remoteOld)) continue;

			const sizeMatches = unpairedUploadsBySize.get(oldIndex.lastSyncedLocalSize);
			if (!sizeMatches || sizeMatches.length === 0) continue;

			for (const upItem of sizeMatches) {
				if (consumed.has(upItem) || !upItem.local) continue;
				const sha = await getLocalSha(upItem);
				if (sha === oldIndex.lastSyncedPlainSha256) {
					consumed.add(delItem);
					consumed.add(upItem);
					renameActions.push({
						vaultPath: upItem.vaultPath,
						action: "rename-remote",
						oldPath: delItem.vaultPath,
						newPath: upItem.vaultPath,
						local: upItem.local,
						remote: remoteOld,
						index: oldIndex,
						precomputedLocalSha: sha,
						estimatedBytes: 0,
					});
					break;
				}
			}
		}

		// --- 2. Remote Rename -> rename-local (0 download bytes) ---
		const deleteLocalList: PlannedAction[] = [];
		const downloadNewList: PlannedAction[] = [];
		for (const item of candidates) {
			if (consumed.has(item)) continue;
			if (item.action === "delete-local" && item.local && item.index) {
				deleteLocalList.push(item);
			} else if (item.action === "download-new" && item.remote) {
				downloadNewList.push(item);
			}
		}

		// Pass 2a: Exact Drive fileId match (with unchanged content)
		for (const delItem of deleteLocalList) {
			if (consumed.has(delItem) || !delItem.index || !delItem.local) continue;
			const oldIndex = delItem.index;

			for (const dlItem of downloadNewList) {
				if (consumed.has(dlItem) || !dlItem.remote) continue;
				const remoteNew = dlItem.remote;
				if (remoteNew.id !== oldIndex.remoteFileId) continue;

				const contentUnchanged =
					!this.hasRemoteChanged(remoteNew, oldIndex) ||
					(Boolean(remoteNew.md5Checksum) &&
						remoteNew.md5Checksum === oldIndex.lastSyncedRemoteMd5) ||
					(Boolean(remoteNew.appProperties?.h) &&
						remoteNew.appProperties!.h === oldIndex.lastSyncedPlainSha256.slice(0, 32));

				if (!contentUnchanged) continue;

				consumed.add(delItem);
				consumed.add(dlItem);
				renameActions.push({
					vaultPath: dlItem.vaultPath,
					action: "rename-local",
					oldPath: delItem.vaultPath,
					newPath: dlItem.vaultPath,
					local: delItem.local,
					remote: remoteNew,
					index: oldIndex,
					estimatedBytes: 0,
				});
				break;
			}
		}

		// Pass 2b: Plaintext SHA-256 prefix match on appProperties.h (covers cross-ID cloud moves)
		for (const delItem of deleteLocalList) {
			if (consumed.has(delItem) || !delItem.index || !delItem.local) continue;
			const oldIndex = delItem.index;
			if (!oldIndex.lastSyncedPlainSha256) continue;
			const expectedHashPrefix = oldIndex.lastSyncedPlainSha256.slice(0, 32);

			for (const dlItem of downloadNewList) {
				if (consumed.has(dlItem) || !dlItem.remote) continue;
				const remoteNew = dlItem.remote;
				if (remoteNew.appProperties?.h !== expectedHashPrefix) continue;

				consumed.add(delItem);
				consumed.add(dlItem);
				renameActions.push({
					vaultPath: dlItem.vaultPath,
					action: "rename-local",
					oldPath: delItem.vaultPath,
					newPath: dlItem.vaultPath,
					local: delItem.local,
					remote: remoteNew,
					index: oldIndex,
					estimatedBytes: 0,
				});
				break;
			}
		}

		const remaining = candidates.filter((item) => !consumed.has(item));
		return [...renameActions, ...remaining];
	}

	private async executeRenameRemote(params: {
		item: PlannedAction;
		rootFolderId: string;
		codecs: CodecBundle;
		settings: PluginSettings;
		summary: SyncRunSummary;
		onProgress: (bytes: number) => void;
		signal?: AbortSignal;
	}): Promise<void> {
		const { item, rootFolderId, codecs, settings, summary, onProgress, signal } =
			params;
		const oldPath = item.oldPath;
		const newPath = item.newPath ?? item.vaultPath;
		const localNew = item.local;
		const remoteOld = item.remote;
		if (!oldPath || !localNew || !remoteOld) return;

		const plainSha256 =
			item.precomputedLocalSha ??
			(await this.deps.adapter.computeSha256Hex(newPath));
		const newRemotePath = normalizeVaultPath(
			await codecs.uploadCodec.encodePath(newPath)
		);
		const updatedAppProperties: Record<string, string> = {
			...(remoteOld.appProperties ?? {}),
			m: modeToAppProp(codecs.uploadCodec.mode),
			fn:
				(codecs.uploadCodec.mode === "e2ee" || codecs.uploadCodec.mode === "pqc") &&
				codecs.uploadCodec.encryptFilenames
					? "1"
					: "0",
			h: plainSha256.slice(0, 32),
			t: String(localNew.mtime),
		};

		try {
			const movedRecord = await this.deps.drive.moveRemoteFile({
				rootFolderId,
				fileId: remoteOld.id,
				newRemotePath,
				appProperties: updatedAppProperties,
				expectedRemoteGuard: buildRemoteGuard(remoteOld),
				signal,
			});

			this.deps.stateStore.removeEntry(oldPath);
			this.deps.stateStore.clearPendingUpload(oldPath);
			this.deps.stateStore.clearPendingDownload(oldPath);
			await this.deps.adapter.deletePart(oldPath);
			this.deps.stateStore.removePendingRename(oldPath, newPath);
			this.deps.stateStore.setEntry({
				vaultPath: newPath,
				remoteFileId: movedRecord.id,
				remotePath: normalizeVaultPath(movedRecord.remotePath || newRemotePath),
				lastSyncedLocalMtime: localNew.mtime,
				lastSyncedLocalSize: localNew.size,
				lastSyncedPlainSha256: plainSha256,
				lastSyncedRemoteModifiedTime: movedRecord.modifiedTime,
				lastSyncedRemoteMd5:
					movedRecord.md5Checksum ?? remoteOld.md5Checksum ?? "",
				lastSyncedRemoteRevisionId:
					movedRecord.headRevisionId ?? remoteOld.headRevisionId,
				mode: codecs.uploadCodec.mode,
			});
			await this.deps.saveState();
			summary.renamedRemote += 1;
		} catch (err) {
			if (err instanceof RemotePreconditionError) {
				// Remote file at oldPath changed concurrently while we tried to move it.
				// Preserve BOTH: download the modified remote oldPath (if it still exists)
				// and upload local newPath as a brand new file with zero data loss!
				const latestOldRemote = await this.resolveLatestRemoteAfterPrecondition(
					rootFolderId,
					oldPath,
					remoteOld,
					err.currentRemote,
					codecs
				);
				if (latestOldRemote) {
					await this.downloadRemoteFile({
						vaultPath: oldPath,
						remote: latestOldRemote,
						codecs,
						settings,
						onProgress,
						signal,
					});
					summary.downloaded += 1;
				} else {
					this.deps.stateStore.removeEntry(oldPath);
					this.deps.stateStore.clearPendingUpload(oldPath);
					this.deps.stateStore.clearPendingDownload(oldPath);
					await this.deps.adapter.deletePart(oldPath);
					await this.deps.saveState();
				}

				await this.uploadLocalFile({
					rootFolderId,
					local: localNew,
					existingRemote: undefined,
					codec: codecs.uploadCodec,
					unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
					chunkSizeBytes: settings.chunkSizeBytes,
					precomputedSha: plainSha256,
					allowResume: true,
					onProgress,
					signal,
				});
				this.deps.stateStore.removePendingRename(oldPath, newPath);
				await this.deps.saveState();
				summary.uploaded += 1;
			} else {
				throw err;
			}
		}
	}

	private async executeRenameLocal(params: {
		item: PlannedAction;
		summary: SyncRunSummary;
	}): Promise<void> {
		const { item, summary } = params;
		const oldPath = item.oldPath;
		const newPath = item.newPath ?? item.vaultPath;
		const remoteNew = item.remote;
		const oldIndex = item.index;
		if (!oldPath || !remoteNew || !oldIndex) return;

		await this.deps.adapter.ensureParentFolders(newPath);
		await this.deps.adapter.renameFile(oldPath, newPath);
		await this.deps.adapter.deletePart(oldPath);
		await this.deps.adapter.deletePart(newPath);

		const renamedStat = await this.deps.adapter.stat(newPath);
		this.deps.stateStore.removeEntry(oldPath);
		this.deps.stateStore.clearPendingUpload(oldPath);
		this.deps.stateStore.clearPendingDownload(oldPath);
		this.deps.stateStore.clearPendingUpload(newPath);
		this.deps.stateStore.clearPendingDownload(newPath);
		this.deps.stateStore.setEntry({
			vaultPath: newPath,
			remoteFileId: remoteNew.id,
			remotePath: normalizeVaultPath(remoteNew.remotePath),
			lastSyncedLocalMtime: renamedStat?.mtime ?? oldIndex.lastSyncedLocalMtime,
			lastSyncedLocalSize: renamedStat?.size ?? oldIndex.lastSyncedLocalSize,
			lastSyncedPlainSha256: oldIndex.lastSyncedPlainSha256,
			lastSyncedRemoteModifiedTime: remoteNew.modifiedTime,
			lastSyncedRemoteMd5: remoteNew.md5Checksum ?? oldIndex.lastSyncedRemoteMd5,
			lastSyncedRemoteRevisionId:
				remoteNew.headRevisionId ?? oldIndex.lastSyncedRemoteRevisionId,
			mode: appPropToMode(remoteNew.appProperties?.m),
		});
		await this.deps.saveState();
		summary.renamedLocal += 1;
	}

	private async handleUploadPreconditionPivot(params: {
		item: PlannedAction;
		err: RemotePreconditionError;
		rootFolderId: string;
		codecs: CodecBundle;
		settings: PluginSettings;
		summary: SyncRunSummary;
		onProgress: (bytes: number) => void;
		signal?: AbortSignal;
	}): Promise<void> {
		const { item, err, rootFolderId, codecs, settings, summary, onProgress, signal } =
			params;
		if (!item.local) return;

		this.deps.stateStore.clearPendingUpload(item.vaultPath);
		await this.deps.saveState();

		const latestRemote = await this.resolveLatestRemoteAfterPrecondition(
			rootFolderId,
			item.vaultPath,
			item.remote,
			err.currentRemote,
			codecs
		);

		if (!latestRemote) {
			// Concurrent delete on Drive while we edited locally -> re-upload as new to preserve local edit
			await this.uploadLocalFile({
				rootFolderId,
				local: item.local,
				existingRemote: undefined,
				codec: codecs.uploadCodec,
				unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
				chunkSizeBytes: settings.chunkSizeBytes,
				precomputedSha: item.precomputedLocalSha,
				allowResume: true,
				onProgress,
				signal,
			});
			summary.uploaded += 1;
			return;
		}

		// If remote converged to identical plaintext content, simply re-link index with no conflict
		const localSha =
			item.precomputedLocalSha ??
			(await this.deps.adapter.computeSha256Hex(item.local.path));
		if (
			latestRemote.appProperties?.h &&
			latestRemote.appProperties.h === localSha.slice(0, 32)
		) {
			this.deps.stateStore.setEntry({
				vaultPath: item.vaultPath,
				remoteFileId: latestRemote.id,
				remotePath: normalizeVaultPath(latestRemote.remotePath),
				lastSyncedLocalMtime: item.local.mtime,
				lastSyncedLocalSize: item.local.size,
				lastSyncedPlainSha256: localSha,
				lastSyncedRemoteModifiedTime: latestRemote.modifiedTime,
				lastSyncedRemoteMd5: latestRemote.md5Checksum ?? "",
				lastSyncedRemoteRevisionId: latestRemote.headRevisionId,
				mode: appPropToMode(latestRemote.appProperties?.m),
			});
			await this.deps.saveState();
			return;
		}

		// Genuine concurrent modification -> pivot directly to conflictStrategy!
		await this.resolveConflict({
			vaultPath: item.vaultPath,
			local: item.local,
			remote: latestRemote,
			rootFolderId,
			codecs,
			settings,
			precomputedLocalSha: localSha,
			summary,
			onProgress,
			signal,
		});
	}

	private async resolveLatestRemoteAfterPrecondition(
		rootFolderId: string,
		vaultPath: string,
		previousRemote: RemoteFileRecord | undefined,
		fromError: RemoteFileRecord | undefined,
		codecs: CodecBundle
	): Promise<RemoteFileRecord | null> {
		if (fromError && !fromError.trashed) {
			const preservedPath =
				previousRemote && fromError.id === previousRemote.id
					? previousRemote.remotePath
					: fromError.remotePath;
			return {
				...fromError,
				remotePath: normalizeVaultPath(preservedPath || fromError.remotePath),
			};
		}

		// Fallback: query live vault tree to check whether file still exists under vaultPath or ID
		const tree = await this.deps.drive.listVaultTree(rootFolderId);
		for (const rec of tree) {
			if (rec.trashed) continue;
			if (normalizeVaultPath(rec.remotePath) === PQC_KEYRING_FILENAME) continue;
			if (previousRemote && rec.id === previousRemote.id) {
				return rec;
			}
			let decodedPath: string;
			if (rec.appProperties?.fn === "1") {
				try {
					const fnCodec =
						rec.appProperties?.m === "q"
							? await codecs.getPqcCodec(true)
							: await codecs.getE2EECodec(true);
					decodedPath = normalizeVaultPath(await fnCodec.decodePath(rec.remotePath));
				} catch {
					continue;
				}
			} else {
				decodedPath = normalizeVaultPath(rec.remotePath);
			}
			if (decodedPath === vaultPath) {
				return rec;
			}
		}
		return null;
	}

	private prunePendingRenames(localMap: Map<string, LocalFileStat>): void {
		for (const pr of this.deps.stateStore.getPendingRenames()) {
			const targetMissing = !localMap.has(pr.newPath);
			const targetSynced = this.deps.stateStore.getEntry(pr.newPath) !== undefined;
			const oldNoLongerIndexed =
				this.deps.stateStore.getEntry(pr.oldPath) === undefined;
			if (targetMissing || targetSynced || oldNoLongerIndexed) {
				this.deps.stateStore.removePendingRename(pr.oldPath, pr.newPath);
			}
		}
	}

	private async resolveConflict(params: {
		vaultPath: string;
		local: LocalFileStat;
		remote: RemoteFileRecord;
		rootFolderId: string;
		codecs: CodecBundle;
		settings: PluginSettings;
		precomputedLocalSha?: string;
		summary: SyncRunSummary;
		onProgress: (bytes: number) => void;
		signal?: AbortSignal;
	}): Promise<void> {
		const {
			vaultPath,
			local,
			remote,
			rootFolderId,
			codecs,
			settings,
			precomputedLocalSha,
			summary,
			onProgress,
			signal,
		} = params;

		const strategy = settings.conflictStrategy;

		if (strategy === "local-wins") {
			if (this.isOverMobileLimit(local.size, settings)) {
				summary.skippedMobileLimit.push(vaultPath);
				return;
			}
			summary.conflicts.push(vaultPath);
			await this.uploadLocalFile({
				rootFolderId,
				local,
				existingRemote: remote,
				codec: codecs.uploadCodec,
				unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
				chunkSizeBytes: settings.chunkSizeBytes,
				precomputedSha: precomputedLocalSha,
				allowResume: true,
				onProgress,
				signal,
			});
			summary.uploaded += 1;
			return;
		}

		if (strategy === "remote-wins") {
			if (this.isOverMobileLimit(remote.size, settings)) {
				summary.skippedMobileLimit.push(vaultPath);
				return;
			}
			summary.conflicts.push(vaultPath);
			await this.downloadRemoteFile({
				vaultPath,
				remote,
				codecs,
				settings,
				onProgress,
				signal,
			});
			summary.downloaded += 1;
			return;
		}

		if (strategy === "newer-wins") {
			const remoteMtime = getRemoteEffectiveMtime(remote);
			if (local.mtime >= remoteMtime) {
				if (this.isOverMobileLimit(local.size, settings)) {
					summary.skippedMobileLimit.push(vaultPath);
					return;
				}
				summary.conflicts.push(vaultPath);
				await this.uploadLocalFile({
					rootFolderId,
					local,
					existingRemote: remote,
					codec: codecs.uploadCodec,
					unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
					chunkSizeBytes: settings.chunkSizeBytes,
					precomputedSha: precomputedLocalSha,
					allowResume: true,
					onProgress,
					signal,
				});
				summary.uploaded += 1;
			} else {
				if (this.isOverMobileLimit(remote.size, settings)) {
					summary.skippedMobileLimit.push(vaultPath);
					return;
				}
				summary.conflicts.push(vaultPath);
				await this.downloadRemoteFile({
					vaultPath,
					remote,
					codecs,
					settings,
					onProgress,
					signal,
				});
				summary.downloaded += 1;
			}
			return;
		}

		// Default: "keep-both"
		if (this.isOverMobileLimit(remote.size, settings)) {
			summary.skippedMobileLimit.push(vaultPath);
			return;
		}

		summary.conflicts.push(vaultPath);

		// Generate a guaranteed-unique conflict copy path on local storage
		let ts = Date.now();
		let conflictPath = normalizeVaultPath(
			buildConflictPath(vaultPath, settings.deviceId || "device", ts)
		);
		while ((await this.deps.adapter.stat(conflictPath)) !== null) {
			ts += 1000;
			conflictPath = normalizeVaultPath(
				buildConflictPath(vaultPath, settings.deviceId || "device", ts)
			);
		}

		// Step 1: Move local version safely to conflictPath
		await this.deps.adapter.renameFile(vaultPath, conflictPath);

		// Step 2: Download remote version into vaultPath
		try {
			await this.downloadRemoteFile({
				vaultPath,
				remote,
				codecs,
				settings,
				onProgress: (dlBytes) => onProgress(dlBytes),
				signal,
			});
			summary.downloaded += 1;
		} catch (err) {
			// Restore local file if download failed so vault stays intact
			try {
				if ((await this.deps.adapter.stat(vaultPath)) === null) {
					await this.deps.adapter.renameFile(conflictPath, vaultPath);
				}
			} catch {
				// Conflict copy remains safely on disk at conflictPath
			}
			throw err;
		}

		// Step 3: Upload conflict copy as a new file so all devices receive both versions
		const conflictStat = await this.deps.adapter.stat(conflictPath);
		if (conflictStat) {
			if (this.isOverMobileLimit(conflictStat.size, settings)) {
				summary.skippedMobileLimit.push(conflictPath);
			} else {
				await this.uploadLocalFile({
					rootFolderId,
					local: {
						path: conflictPath,
						mtime: conflictStat.mtime,
						size: conflictStat.size,
					},
					existingRemote: undefined,
					codec: codecs.uploadCodec,
					unlockedPqcKeyring: codecs.getUnlockedPqcKeyring(),
					chunkSizeBytes: settings.chunkSizeBytes,
					precomputedSha: precomputedLocalSha,
					allowResume: true,
					onProgress: (ulBytes) => onProgress(remote.size + ulBytes),
					signal,
				});
				summary.uploaded += 1;
			}
		}
	}

	private async uploadLocalFile(params: {
		rootFolderId: string;
		local: LocalFileStat;
		existingRemote?: RemoteFileRecord;
		codec: PayloadCodec;
		unlockedPqcKeyring?: UnlockedPqcKeyring | null;
		chunkSizeBytes: number;
		precomputedSha?: string;
		allowResume: boolean;
		skipPreconditionGuard?: boolean;
		onProgress?: (uploadedBytes: number) => void;
		signal?: AbortSignal;
	}): Promise<RemoteFileRecord> {
		const {
			rootFolderId,
			local,
			existingRemote,
			codec,
			unlockedPqcKeyring,
			chunkSizeBytes,
			precomputedSha,
			allowResume,
			skipPreconditionGuard,
			onProgress,
			signal,
		} = params;

		throwIfAborted(signal);

		const vaultPath = normalizeVaultPath(local.path);
		const plainSha256 =
			precomputedSha ?? (await this.deps.adapter.computeSha256Hex(vaultPath));
		const targetRemotePath = normalizeVaultPath(await codec.encodePath(vaultPath));
		const totalEncodedBytes = codec.computeEncodedSize(local.size, chunkSizeBytes);

		const canUpdateInPlace =
			existingRemote !== undefined &&
			normalizeVaultPath(existingRemote.remotePath) === targetRemotePath;

		// Check resumable session compatibility
		let resumeSessionUri: string | undefined;
		let fileContext: EncodedFileContext | undefined;

		if (allowResume) {
			const pending = this.deps.stateStore.getPendingUpload(vaultPath);
			const isCompatible =
				pending !== undefined &&
				pending.localMtime === local.mtime &&
				pending.localSize === local.size &&
				pending.encodedTotalSize === totalEncodedBytes &&
				pending.chunkSizeBytes === chunkSizeBytes &&
				pending.mode === codec.mode &&
				(codec.mode === "plain" ||
					(codec.mode === "e2ee" &&
						typeof pending.fileSaltBase64 === "string" &&
						pending.fileSaltBase64.length > 0 &&
						typeof pending.ivPrefixBase64 === "string" &&
						pending.ivPrefixBase64.length > 0) ||
					(codec.mode === "pqc" &&
						typeof pending.pqcHeaderBase64 === "string" &&
						pending.pqcHeaderBase64.length > 0));

			if (isCompatible && pending) {
				resumeSessionUri = pending.sessionUri;
				if (codec.mode === "e2ee") {
					fileContext = {
						fileSalt: base64ToUint8(pending.fileSaltBase64 as string),
						ivPrefix: base64ToUint8(pending.ivPrefixBase64 as string),
						totalPlaintextSize: local.size,
					};
				} else if (codec.mode === "pqc") {
					fileContext = restorePqcFileContextFromHeader(
						pending.pqcHeaderBase64 as string,
						local.size
					);
				}
			} else if (pending) {
				this.deps.stateStore.clearPendingUpload(vaultPath);
				await this.deps.saveState();
			}
		}

		// Pre-generate deterministic per-file context BEFORE initiating session
		// so onSessionCreated persists exact resumable metadata immediately (zero raw DEKs on disk!).
		if (codec.mode === "e2ee" && !fileContext) {
			fileContext = createRandomE2EEFileContext(local.size);
		} else if (codec.mode === "pqc" && !fileContext) {
			if (!unlockedPqcKeyring) {
				throw new Error("Unlocked PQC keyring is required to upload in PQC mode.");
			}
			fileContext = await createPqcFileUploadContext(unlockedPqcKeyring, local.size);
		}

		const appProperties: Record<string, string> = {
			m: modeToAppProp(codec.mode),
			fn:
				(codec.mode === "e2ee" || codec.mode === "pqc") && codec.encryptFilenames
					? "1"
					: "0",
			h: plainSha256.slice(0, 32),
			t: String(local.mtime),
			cs: String(chunkSizeBytes),
		};

		const expectedRemoteGuard =
			!skipPreconditionGuard && canUpdateInPlace && existingRemote
				? buildRemoteGuard(existingRemote)
				: undefined;

		const uploadedRecord = await this.deps.drive.uploadFileChunked({
			rootFolderId,
			remotePath: targetRemotePath,
			existingFileId: canUpdateInPlace ? existingRemote?.id : undefined,
			totalEncodedBytes,
			chunkSizeBytes,
			appProperties,
			resumeSessionUri,
			expectedRemoteGuard,
			signal,
			onProgress,
			onSessionCreated: async (sessionUri: string) => {
				const sessionState: ResumableSessionState = {
					vaultPath,
					sessionUri,
					localMtime: local.mtime,
					localSize: local.size,
					encodedTotalSize: totalEncodedBytes,
					chunkSizeBytes,
					mode: codec.mode,
					fileSaltBase64:
						codec.mode === "e2ee" && fileContext
							? uint8ToBase64(fileContext.fileSalt)
							: undefined,
					ivPrefixBase64:
						codec.mode === "e2ee" && fileContext
							? uint8ToBase64(fileContext.ivPrefix)
							: undefined,
					pqcHeaderBase64:
						codec.mode === "pqc" && fileContext?.pqcHeaderBytes
							? uint8ToBase64(fileContext.pqcHeaderBytes)
							: undefined,
					createdAt: Date.now(),
				};
				this.deps.stateStore.setPendingUpload(sessionState);
				await this.deps.saveState();
			},
			readEncodedChunk: async (chunkIndex: number) => {
				throwIfAborted(signal);
				const plainOffset = getPlaintextOffsetForFrame(
					codec,
					chunkIndex,
					chunkSizeBytes
				);
				const maxPlainLen = codec.getPlaintextChunkLength(
					chunkIndex,
					chunkSizeBytes
				);
				const remainingPlain = Math.max(0, local.size - plainOffset);
				const readLen = Math.min(maxPlainLen, remainingPlain);

				const plainChunk =
					readLen > 0
						? await this.deps.adapter.readChunk(vaultPath, plainOffset, readLen)
						: new Uint8Array(0);

				const isFinal = plainOffset + plainChunk.byteLength >= local.size;
				const { frame, context } = await codec.encodeFrame(
					plainChunk,
					chunkIndex,
					isFinal,
					local.size,
					fileContext
				);
				if ((codec.mode === "e2ee" || codec.mode === "pqc") && !fileContext) {
					fileContext = context;
				}
				return frame;
			},
		});

		// If remote path changed (e.g. filename encryption toggle), trash old remote file after new upload succeeds
		if (existingRemote && existingRemote.id !== uploadedRecord.id) {
			try {
				await this.deps.drive.trashRemoteFile(existingRemote.id);
			} catch {
				// Best-effort cleanup of old remote path; new remote record is already live
			}
		}

		this.deps.stateStore.clearPendingUpload(vaultPath);
		this.deps.stateStore.clearPendingDownload(vaultPath);
		await this.deps.adapter.deletePart(vaultPath);
		this.deps.stateStore.setEntry({
			vaultPath,
			remoteFileId: uploadedRecord.id,
			remotePath: normalizeVaultPath(uploadedRecord.remotePath || targetRemotePath),
			lastSyncedLocalMtime: local.mtime,
			lastSyncedLocalSize: local.size,
			lastSyncedPlainSha256: plainSha256,
			lastSyncedRemoteModifiedTime: uploadedRecord.modifiedTime,
			lastSyncedRemoteMd5: uploadedRecord.md5Checksum ?? "",
			lastSyncedRemoteRevisionId: uploadedRecord.headRevisionId,
			mode: codec.mode,
		});
		await this.deps.saveState();

		return uploadedRecord;
	}

	private async downloadRemoteFile(params: {
		vaultPath: string;
		remote: RemoteFileRecord;
		codecs: CodecBundle;
		settings: PluginSettings;
		onProgress?: (downloadedBytes: number) => void;
		signal?: AbortSignal;
	}): Promise<void> {
		const { vaultPath, remote, codecs, settings, onProgress, signal } = params;
		throwIfAborted(signal);

		const remoteMode = appPropToMode(remote.appProperties?.m);
		const isEncryptedMode = remoteMode === "e2ee" || remoteMode === "pqc";
		const downloadCodec =
			remoteMode === "pqc"
				? await codecs.getPqcCodec(remote.appProperties?.fn === "1")
				: remoteMode === "e2ee"
					? await codecs.getE2EECodec(remote.appProperties?.fn === "1")
					: codecs.plaintextCodec;
		const downloadChunkSize = getRemoteDownloadChunkSize(
			remote,
			settings.chunkSizeBytes
		);

		// Check whether an existing `.ogdpart` partial download can be resumed cleanly
		const pending = this.deps.stateStore.getPendingDownload(vaultPath);
		const partSize = await this.deps.adapter.statPart(vaultPath);

		let startChunkIndex = 0;
		let resumeOffset = 0;
		let decodeContext: DecodedFileContext | undefined;
		let totalDecodedPlaintextBytes = 0;

		const canResume =
			pending !== undefined &&
			pending.remoteFileId === remote.id &&
			pending.remoteModifiedTime === remote.modifiedTime &&
			pending.remoteMd5 === (remote.md5Checksum ?? "") &&
			pending.remoteSize === remote.size &&
			pending.chunkSizeBytes === downloadChunkSize &&
			pending.mode === remoteMode &&
			pending.completedChunks > 0 &&
			partSize !== null &&
			partSize >= pending.writtenPlaintextBytes &&
			(remoteMode === "plain" ||
				(remoteMode === "e2ee" &&
					typeof pending.fileSaltBase64 === "string" &&
					pending.fileSaltBase64.length > 0 &&
					typeof pending.ivPrefixBase64 === "string" &&
					pending.ivPrefixBase64.length > 0 &&
					typeof pending.totalPlaintextSize === "number" &&
					pending.totalPlaintextSize >= 0) ||
				(remoteMode === "pqc" &&
					typeof pending.pqcHeaderBase64 === "string" &&
					pending.pqcHeaderBase64.length > 0 &&
					typeof pending.totalPlaintextSize === "number" &&
					pending.totalPlaintextSize >= 0));

		if (canResume && pending) {
			startChunkIndex = pending.completedChunks;
			resumeOffset = pending.writtenPlaintextBytes;
			totalDecodedPlaintextBytes = pending.writtenPlaintextBytes;
			if (remoteMode === "e2ee") {
				decodeContext = {
					fileSalt: base64ToUint8(pending.fileSaltBase64 as string),
					ivPrefix: base64ToUint8(pending.ivPrefixBase64 as string),
					totalPlaintextSize: pending.totalPlaintextSize as number,
				};
			} else if (remoteMode === "pqc") {
				decodeContext = restorePqcFileContextFromHeader(
					pending.pqcHeaderBase64 as string,
					pending.totalPlaintextSize as number
				);
			}
		} else if (pending || partSize !== null) {
			this.deps.stateStore.clearPendingDownload(vaultPath);
			await this.deps.adapter.deletePart(vaultPath);
			await this.deps.saveState();
		}

		await this.deps.adapter.ensureParentFolders(vaultPath);
		const writer = await this.deps.adapter.beginWrite(vaultPath, {
			resumable: true,
			resumeOffset,
		});
		let chunksCompleted = startChunkIndex;

		try {
			await this.deps.drive.downloadFileChunked({
				fileId: remote.id,
				totalRemoteBytes: remote.size,
				chunkSizeBytes: downloadChunkSize,
				startChunkIndex,
				signal,
				onProgress,
				onChunk: async (encodedChunk, chunkIndex, isFinal) => {
					throwIfAborted(signal);
					let decoded: { plaintext: Uint8Array; context: DecodedFileContext };
					try {
						decoded = await downloadCodec.decodeFrame(
							encodedChunk,
							chunkIndex,
							isFinal,
							decodeContext
						);
					} catch (decodeErr) {
						if (isAbortError(decodeErr) || signal?.aborted) {
							throw decodeErr;
						}
						throw new DownloadIntegrityError(errorMessage(decodeErr));
					}

					if (decoded.plaintext.byteLength > 0) {
						await writer.writeChunk(decoded.plaintext);
					}
					decodeContext = decoded.context;
					totalDecodedPlaintextBytes += decoded.plaintext.byteLength;
					chunksCompleted = chunkIndex + 1;

					if (!isFinal) {
						const dlState: ResumableDownloadState = {
							vaultPath,
							remoteFileId: remote.id,
							remoteModifiedTime: remote.modifiedTime,
							remoteMd5: remote.md5Checksum ?? "",
							remoteSize: remote.size,
							chunkSizeBytes: downloadChunkSize,
							mode: remoteMode,
							completedChunks: chunksCompleted,
							writtenPlaintextBytes: totalDecodedPlaintextBytes,
							fileSaltBase64:
								remoteMode === "e2ee" && decodeContext
									? uint8ToBase64(decodeContext.fileSalt)
									: undefined,
							ivPrefixBase64:
								remoteMode === "e2ee" && decodeContext
									? uint8ToBase64(decodeContext.ivPrefix)
									: undefined,
							pqcHeaderBase64:
								remoteMode === "pqc" && decodeContext?.pqcHeaderBytes
									? uint8ToBase64(decodeContext.pqcHeaderBytes)
									: undefined,
							totalPlaintextSize:
								isEncryptedMode && decodeContext
									? decodeContext.totalPlaintextSize
									: undefined,
							updatedAt: Date.now(),
						};
						this.deps.stateStore.setPendingDownload(dlState);
						await this.deps.saveState();
					}
				},
			});

			if (
				isEncryptedMode &&
				decodeContext &&
				totalDecodedPlaintextBytes !== decodeContext.totalPlaintextSize
			) {
				throw new DownloadIntegrityError(
					`Decrypted plaintext size (${totalDecodedPlaintextBytes}) does not match encrypted header totalPlaintextSize (${decodeContext.totalPlaintextSize}).`
				);
			}

			const targetMtime = getRemoteEffectiveMtime(remote);
			await writer.commit(targetMtime);
		} catch (err) {
			if (err instanceof DownloadIntegrityError) {
				try {
					await writer.abort();
				} catch {
					// Preserve original cryptographic/integrity error
				}
				this.deps.stateStore.clearPendingDownload(vaultPath);
				await this.deps.adapter.deletePart(vaultPath);
				await this.deps.saveState();
			} else if (chunksCompleted > 0) {
				// Transient network failure or AbortError -> preserve `.ogdpart` & checkpoint for next sync
				try {
					await writer.pause();
				} catch {
					// Preserve original network/abort error
				}
				await this.deps.saveState();
			} else {
				try {
					await writer.abort();
				} catch {
					// Preserve original error
				}
			}
			throw err;
		}

		const finalStat = await this.deps.adapter.stat(vaultPath);
		const plainSha256 = await this.deps.adapter.computeSha256Hex(vaultPath);

		this.deps.stateStore.clearPendingUpload(vaultPath);
		this.deps.stateStore.clearPendingDownload(vaultPath);
		this.deps.stateStore.setEntry({
			vaultPath,
			remoteFileId: remote.id,
			remotePath: normalizeVaultPath(remote.remotePath),
			lastSyncedLocalMtime: finalStat?.mtime ?? getRemoteEffectiveMtime(remote),
			lastSyncedLocalSize: finalStat?.size ?? 0,
			lastSyncedPlainSha256: plainSha256,
			lastSyncedRemoteModifiedTime: remote.modifiedTime,
			lastSyncedRemoteMd5: remote.md5Checksum ?? "",
			lastSyncedRemoteRevisionId: remote.headRevisionId,
			mode: remoteMode,
		});
		await this.deps.saveState();
	}

	private async hasLocalChanged(
		local: LocalFileStat,
		index: SyncIndexEntry
	): Promise<{ changed: boolean; sha256?: string }> {
		if (
			local.mtime === index.lastSyncedLocalMtime &&
			local.size === index.lastSyncedLocalSize
		) {
			return { changed: false };
		}

		const sha256 = await this.deps.adapter.computeSha256Hex(local.path);
		if (sha256 === index.lastSyncedPlainSha256) {
			return { changed: false, sha256 };
		}
		return { changed: true, sha256 };
	}

	private hasRemoteChanged(remote: RemoteFileRecord, index: SyncIndexEntry): boolean {
		if (remote.id !== index.remoteFileId) {
			return true;
		}
		if (
			remote.headRevisionId &&
			index.lastSyncedRemoteRevisionId &&
			remote.headRevisionId !== index.lastSyncedRemoteRevisionId
		) {
			return true;
		}
		if (
			remote.appProperties?.h &&
			index.lastSyncedPlainSha256 &&
			remote.appProperties.h !== index.lastSyncedPlainSha256.slice(0, 32)
		) {
			return true;
		}
		if (
			remote.md5Checksum &&
			index.lastSyncedRemoteMd5 &&
			remote.md5Checksum !== index.lastSyncedRemoteMd5
		) {
			return true;
		}
		if (remote.modifiedTime !== index.lastSyncedRemoteModifiedTime) {
			// If both sides have identical non-empty MD5 checksums on the same file ID,
			// only Drive metadata timestamp moved without byte changes.
			if (
				remote.md5Checksum &&
				index.lastSyncedRemoteMd5 &&
				remote.md5Checksum === index.lastSyncedRemoteMd5
			) {
				return false;
			}
			return true;
		}
		return false;
	}

	private isOverMobileLimit(byteSize: number, settings: PluginSettings): boolean {
		return (
			this.deps.adapter.isMobile &&
			settings.maxMobileFileSizeMB > 0 &&
			byteSize > settings.maxMobileFileSizeMB * 1048576
		);
	}

	private emitProgress(ev: SyncProgressEvent): void {
		try {
			this.deps.onProgress?.(ev);
		} catch {
			// Never allow UI progress listener errors to abort sync
		}
	}
}
