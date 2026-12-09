import { describe, expect, it } from "vitest";
import { RemotePreconditionError } from "../src/gdrive/driveClient";
import { InMemoryChunkFileAdapter } from "../src/storage/fileChunkIO";
import { PassphraseMismatchError, SyncEngine } from "../src/sync/syncEngine";
import { SyncStateStore, createEmptySyncState } from "../src/sync/syncIndex";
import {
	DEFAULT_SETTINGS,
	DRIVE_CHUNK_ALIGNMENT,
	PQC_KEYRING_FILENAME,
	buildDefaultExcludePatterns,
	type DriveBackend,
	type DriveDownloadParams,
	type DriveMoveParams,
	type DriveUploadParams,
	type PluginSettings,
	type RemoteFileRecord,
	type RemoteRevisionGuard,
} from "../src/types";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function makeDeterministicBytes(length: number, seed: number): Uint8Array {
	const out = new Uint8Array(length);
	let x = (seed >>> 0) || 1;
	for (let i = 0; i < length; i++) {
		x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
		out[i] = (x >>> 24) & 0xff;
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

async function quickHexHash32(bytes: Uint8Array): Promise<string> {
	const copy = new Uint8Array(bytes.byteLength);
	copy.set(bytes);
	const digest = await globalThis.crypto.subtle.digest("SHA-256", copy.buffer);
	const arr = new Uint8Array(digest);
	let hex = "";
	for (let i = 0; i < 16; i++) {
		hex += arr[i].toString(16).padStart(2, "0");
	}
	return hex;
}

interface StoredRemoteFile {
	record: RemoteFileRecord;
	rootFolderId: string;
	bytes: Uint8Array;
}

interface ActiveUploadSession {
	uri: string;
	rootFolderId: string;
	remotePath: string;
	existingFileId?: string;
	totalEncodedBytes: number;
	chunkSizeBytes: number;
	appProperties: Record<string, string>;
	buffer: Uint8Array;
	uploadedOffset: number;
	completedRecord?: RemoteFileRecord;
}

/**
 * In-memory DriveBackend implementation supporting:
 * - Root folder creation & appProperties persistence
 * - Optimistic concurrency CAS guard & ETag / headRevisionId checks (RemotePreconditionError)
 * - 0-byte moveRemoteFile with CAS guard
 * - Chunked resumable upload sessions with pause/resume offset tracking
 * - Chunked Range downloads with startChunkIndex & fault/corruption injection
 */
class InMemoryDriveBackend implements DriveBackend {
	private nextId = 1;
	private nextRev = 1;
	private clock = 1_700_000_000_000;
	private readonly roots = new Map<
		string,
		{ id: string; name: string; appProperties: Record<string, string> }
	>();
	private readonly files = new Map<string, StoredRemoteFile>();
	private readonly sessions = new Map<string, ActiveUploadSession>();

	// Telemetry & fault injection for testing
	public resumedSessionUris: string[] = [];
	public uploadChunkLog: Array<{ remotePath: string; chunkIndex: number; resumed: boolean }> = [];
	public downloadChunkLog: Array<{ fileId: string; chunkIndex: number }> = [];
	public moveLog: Array<{ fileId: string; oldPath: string; newPath: string }> = [];
	public failUploadOnChunk: {
		remotePath?: string;
		chunkIndex: number;
		remainingFailures: number;
		message?: string;
	} | null = null;
	public failDownloadOnChunk: {
		fileId?: string;
		chunkIndex: number;
		remainingFailures: number;
		mode?: "network" | "corrupt";
		message?: string;
	} | null = null;
	public onBeforeUploadStart: ((params: DriveUploadParams) => Promise<void>) | null = null;
	public onBeforeMove: ((params: DriveMoveParams) => Promise<void>) | null = null;
	public uploadDelayMs = 0;

	private tick(): number {
		this.clock += 1000;
		return this.clock;
	}

	private cloneRecord(rec: RemoteFileRecord): RemoteFileRecord {
		return {
			...rec,
			appProperties: rec.appProperties ? { ...rec.appProperties } : undefined,
		};
	}

	private checkRemoteGuard(
		fileId: string,
		guard: RemoteRevisionGuard | undefined
	): void {
		if (!guard) return;
		const stored = this.files.get(fileId);
		if (!stored || stored.record.trashed) {
			throw new RemotePreconditionError("Remote file was deleted concurrently.");
		}
		const live = stored.record;
		const headRevMismatch =
			Boolean(guard.headRevisionId) &&
			Boolean(live.headRevisionId) &&
			guard.headRevisionId !== live.headRevisionId;
		const md5Mismatch =
			Boolean(guard.md5Checksum) &&
			Boolean(live.md5Checksum) &&
			guard.md5Checksum !== live.md5Checksum;
		const mtimeMismatch =
			!guard.md5Checksum &&
			guard.modifiedTime !== undefined &&
			live.modifiedTime !== guard.modifiedTime;
		const etagMismatch =
			Boolean(guard.etag) && Boolean(live.etag) && guard.etag !== live.etag;

		if (headRevMismatch || md5Mismatch || mtimeMismatch || etagMismatch) {
			throw new RemotePreconditionError(
				"Remote file was modified concurrently.",
				this.cloneRecord(live)
			);
		}
	}

	async ensureRootFolder(
		folderName: string,
		cachedFolderId?: string,
		rootMeta?: Record<string, string>
	): Promise<{ id: string; appProperties: Record<string, string> }> {
		if (cachedFolderId && this.roots.has(cachedFolderId)) {
			const existing = this.roots.get(cachedFolderId)!;
			if (rootMeta) {
				existing.appProperties = { ...existing.appProperties, ...rootMeta };
			}
			return { id: existing.id, appProperties: { ...existing.appProperties } };
		}

		for (const root of this.roots.values()) {
			if (root.name === folderName) {
				if (rootMeta) {
					root.appProperties = { ...root.appProperties, ...rootMeta };
				}
				return { id: root.id, appProperties: { ...root.appProperties } };
			}
		}

		const id = `root-${this.nextId++}`;
		const created = {
			id,
			name: folderName,
			appProperties: rootMeta ? { ...rootMeta } : {},
		};
		this.roots.set(id, created);
		return { id: created.id, appProperties: { ...created.appProperties } };
	}

	async updateFileAppProperties(
		fileId: string,
		appProperties: Record<string, string>
	): Promise<void> {
		const root = this.roots.get(fileId);
		if (root) {
			root.appProperties = { ...root.appProperties, ...appProperties };
			return;
		}
		const file = this.files.get(fileId);
		if (file) {
			file.record.appProperties = {
				...(file.record.appProperties ?? {}),
				...appProperties,
			};
			return;
		}
		throw new Error(`File or root folder not found: ${fileId}`);
	}

	async listVaultTree(rootFolderId: string): Promise<RemoteFileRecord[]> {
		const out: RemoteFileRecord[] = [];
		for (const stored of this.files.values()) {
			if (stored.rootFolderId !== rootFolderId) continue;
			if (stored.record.trashed) continue;
			out.push(this.cloneRecord(stored.record));
		}
		out.sort((a, b) => a.remotePath.localeCompare(b.remotePath));
		return out;
	}

	async uploadFileChunked(params: DriveUploadParams): Promise<RemoteFileRecord> {
		if (
			params.chunkSizeBytes < DRIVE_CHUNK_ALIGNMENT ||
			params.chunkSizeBytes % DRIVE_CHUNK_ALIGNMENT !== 0
		) {
			throw new Error(`Invalid chunk size alignment: ${params.chunkSizeBytes}`);
		}

		if (this.onBeforeUploadStart) {
			await this.onBeforeUploadStart(params);
		}

		if (this.uploadDelayMs > 0) {
			await new Promise((resolve) => setTimeout(resolve, this.uploadDelayMs));
		}

		let session: ActiveUploadSession | undefined;
		let isResumed = false;

		if (params.resumeSessionUri && this.sessions.has(params.resumeSessionUri)) {
			const existing = this.sessions.get(params.resumeSessionUri)!;
			if (existing.completedRecord) {
				return this.cloneRecord(existing.completedRecord);
			}
			session = existing;
			isResumed = true;
			this.resumedSessionUris.push(params.resumeSessionUri);
		} else {
			if (params.existingFileId && params.expectedRemoteGuard) {
				this.checkRemoteGuard(params.existingFileId, params.expectedRemoteGuard);
			}

			const uri = `https://mock-drive.local/upload/session-${this.nextId++}`;
			session = {
				uri,
				rootFolderId: params.rootFolderId,
				remotePath: params.remotePath,
				existingFileId: params.existingFileId,
				totalEncodedBytes: params.totalEncodedBytes,
				chunkSizeBytes: params.chunkSizeBytes,
				appProperties: { ...params.appProperties },
				buffer: new Uint8Array(params.totalEncodedBytes),
				uploadedOffset: 0,
			};
			this.sessions.set(uri, session);
			if (params.onSessionCreated) {
				await params.onSessionCreated(uri);
			}
		}

		// Handle 0-byte upload cleanly
		if (params.totalEncodedBytes === 0) {
			const record = await this.commitUploadedSession(session);
			params.onProgress?.(0);
			return record;
		}

		let offset = session.uploadedOffset;
		while (offset < params.totalEncodedBytes) {
			if (params.signal?.aborted) {
				const err = new Error("Upload aborted");
				err.name = "AbortError";
				throw err;
			}

			const chunkIndex = Math.floor(offset / params.chunkSizeBytes);
			const expectedLen = Math.min(
				params.chunkSizeBytes,
				params.totalEncodedBytes - offset
			);

			if (
				this.failUploadOnChunk &&
				this.failUploadOnChunk.remainingFailures > 0 &&
				this.failUploadOnChunk.chunkIndex === chunkIndex &&
				(!this.failUploadOnChunk.remotePath ||
					this.failUploadOnChunk.remotePath === params.remotePath)
			) {
				this.failUploadOnChunk.remainingFailures -= 1;
				throw new Error(
					this.failUploadOnChunk.message ??
						`Simulated network failure on chunk ${chunkIndex}`
				);
			}

			const chunkBytes = await params.readEncodedChunk(
				chunkIndex,
				offset,
				expectedLen
			);
			if (chunkBytes.byteLength !== expectedLen) {
				throw new Error(
					`Encoded chunk ${chunkIndex} size mismatch: expected ${expectedLen}, got ${chunkBytes.byteLength}`
				);
			}

			session.buffer.set(chunkBytes, offset);
			offset += chunkBytes.byteLength;
			session.uploadedOffset = offset;

			this.uploadChunkLog.push({
				remotePath: params.remotePath,
				chunkIndex,
				resumed: isResumed,
			});
			params.onProgress?.(offset);
		}

		return this.commitUploadedSession(session);
	}

	private async commitUploadedSession(
		session: ActiveUploadSession
	): Promise<RemoteFileRecord> {
		const id = session.existingFileId || `file-${this.nextId++}`;
		const name = session.remotePath.split("/").pop() ?? session.remotePath;
		const md5Checksum = await quickHexHash32(session.buffer);
		const modifiedTime = this.tick();
		const revNum = this.nextRev++;

		const record: RemoteFileRecord = {
			id,
			name,
			remotePath: session.remotePath,
			mimeType: "application/octet-stream",
			size: session.buffer.byteLength,
			md5Checksum,
			modifiedTime,
			trashed: false,
			appProperties: { ...session.appProperties },
			headRevisionId: `rev-${revNum}`,
			version: String(revNum),
			etag: `"etag-${revNum}"`,
		};

		this.files.set(id, {
			record,
			rootFolderId: session.rootFolderId,
			bytes: new Uint8Array(session.buffer),
		});
		session.completedRecord = record;

		return this.cloneRecord(record);
	}

	async moveRemoteFile(params: DriveMoveParams): Promise<RemoteFileRecord> {
		if (params.signal?.aborted) {
			const err = new Error("Move aborted");
			err.name = "AbortError";
			throw err;
		}
		if (this.onBeforeMove) {
			await this.onBeforeMove(params);
		}

		const stored = this.files.get(params.fileId);
		if (!stored || stored.record.trashed) {
			throw new RemotePreconditionError("Remote file was deleted concurrently.");
		}
		this.checkRemoteGuard(params.fileId, params.expectedRemoteGuard);

		const oldPath = stored.record.remotePath;
		const newPath = params.newRemotePath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
		const newName = newPath.split("/").pop() ?? newPath;
		const revNum = this.nextRev++;

		stored.record = {
			...stored.record,
			name: newName,
			remotePath: newPath,
			modifiedTime: this.tick(),
			version: String(revNum),
			etag: `"etag-${revNum}"`,
			appProperties: params.appProperties
				? { ...(stored.record.appProperties ?? {}), ...params.appProperties }
				: stored.record.appProperties,
		};

		this.moveLog.push({
			fileId: params.fileId,
			oldPath,
			newPath,
		});

		return this.cloneRecord(stored.record);
	}

	async downloadFileChunked(params: DriveDownloadParams): Promise<void> {
		const stored = this.files.get(params.fileId);
		if (!stored || stored.record.trashed) {
			throw new Error(`Remote file not found: ${params.fileId}`);
		}

		if (params.totalRemoteBytes === 0) {
			await params.onChunk(new Uint8Array(0), 0, true);
			params.onProgress?.(0);
			return;
		}

		const startChunk = params.startChunkIndex ?? 0;
		let offset = startChunk * params.chunkSizeBytes;
		let chunkIndex = startChunk;

		while (offset < params.totalRemoteBytes) {
			if (params.signal?.aborted) {
				const err = new Error("Download aborted");
				err.name = "AbortError";
				throw err;
			}
			const end = Math.min(offset + params.chunkSizeBytes, params.totalRemoteBytes);
			const slice = stored.bytes.slice(offset, end);
			const isFinal = end >= params.totalRemoteBytes;

			if (
				this.failDownloadOnChunk &&
				this.failDownloadOnChunk.remainingFailures > 0 &&
				this.failDownloadOnChunk.chunkIndex === chunkIndex &&
				(!this.failDownloadOnChunk.fileId ||
					this.failDownloadOnChunk.fileId === params.fileId)
			) {
				this.failDownloadOnChunk.remainingFailures -= 1;
				if (this.failDownloadOnChunk.mode === "corrupt") {
					if (slice.byteLength > 0) {
						slice[0] ^= 0xff;
					}
				} else {
					throw new Error(
						this.failDownloadOnChunk.message ??
							`Simulated network drop while downloading chunk ${chunkIndex}`
					);
				}
			}

			this.downloadChunkLog.push({ fileId: params.fileId, chunkIndex });
			await params.onChunk(slice, chunkIndex, isFinal);
			offset = end;
			chunkIndex += 1;
			params.onProgress?.(offset);
		}
	}

	async trashRemoteFile(fileId: string): Promise<void> {
		const stored = this.files.get(fileId);
		if (!stored) return;
		stored.record.trashed = true;
		stored.record.modifiedTime = this.tick();
	}

	// --- Test inspection helpers ---

	getRootAppProperties(rootId: string): Record<string, string> {
		const root = this.roots.get(rootId);
		return root ? { ...root.appProperties } : {};
	}

	getAllRecords(includeTrashed = false): RemoteFileRecord[] {
		const out: RemoteFileRecord[] = [];
		for (const stored of this.files.values()) {
			if (!includeTrashed && stored.record.trashed) continue;
			out.push(this.cloneRecord(stored.record));
		}
		return out;
	}

	getRawBytesByRemotePath(remotePath: string): Uint8Array | undefined {
		for (const stored of this.files.values()) {
			if (!stored.record.trashed && stored.record.remotePath === remotePath) {
				return new Uint8Array(stored.bytes);
			}
		}
		return undefined;
	}

	getRawBytesById(fileId: string): Uint8Array | undefined {
		const stored = this.files.get(fileId);
		return stored ? new Uint8Array(stored.bytes) : undefined;
	}

	async injectForeignFile(params: {
		rootFolderId: string;
		remotePath: string;
		bytes: Uint8Array;
		appProperties?: Record<string, string>;
	}): Promise<RemoteFileRecord> {
		const id = `foreign-${this.nextId++}`;
		const revNum = this.nextRev++;
		const record: RemoteFileRecord = {
			id,
			name: params.remotePath.split("/").pop() ?? params.remotePath,
			remotePath: params.remotePath,
			mimeType: "application/octet-stream",
			size: params.bytes.byteLength,
			md5Checksum: await quickHexHash32(params.bytes),
			modifiedTime: this.tick(),
			trashed: false,
			appProperties: params.appProperties ? { ...params.appProperties } : undefined,
			headRevisionId: `rev-${revNum}`,
			version: String(revNum),
			etag: `"etag-${revNum}"`,
		};
		this.files.set(id, {
			record,
			rootFolderId: params.rootFolderId,
			bytes: new Uint8Array(params.bytes),
		});
		return this.cloneRecord(record);
	}
}

interface SimulatedDevice {
	deviceId: string;
	adapter: InMemoryChunkFileAdapter;
	stateStore: SyncStateStore;
	engine: SyncEngine;
	getSettings: () => PluginSettings;
	setPassphrase: (p: string | null) => void;
	updateSettings: (patch: Partial<PluginSettings>) => Promise<void>;
	getSaveCount: () => number;
	readText: (path: string) => string | undefined;
}

function createDevice(
	drive: InMemoryDriveBackend,
	options: {
		deviceId: string;
		passphrase?: string | null;
		isMobile?: boolean;
		configDir?: string;
		settingsPatch?: Partial<PluginSettings>;
	}
): SimulatedDevice {
	const configDir = options.configDir ?? ".obsidian";
	const adapter = new InMemoryChunkFileAdapter({ isMobile: options.isMobile });
	const stateStore = new SyncStateStore(createEmptySyncState());
	let settings: PluginSettings = {
		...DEFAULT_SETTINGS,
		excludePatterns: buildDefaultExcludePatterns(configDir),
		deviceId: options.deviceId,
		chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT, // 256 KiB for fast multi-chunk tests
		encryptionMode: "e2ee",
		...options.settingsPatch,
	};
	let passphrase: string | null = options.passphrase ?? null;
	let saveCount = 0;

	const updateSettings = async (patch: Partial<PluginSettings>): Promise<void> => {
		settings = { ...settings, ...patch };
	};

	const engine = new SyncEngine({
		adapter,
		drive,
		stateStore,
		saveState: async () => {
			saveCount += 1;
		},
		getSettings: () => settings,
		updateSettings,
		getPassphrase: () => passphrase,
		getConfigDir: () => configDir,
		pqcKdfParams: { m: 1024, t: 1, p: 1 },
	});

	return {
		deviceId: options.deviceId,
		adapter,
		stateStore,
		engine,
		getSettings: () => settings,
		setPassphrase: (p: string | null) => {
			passphrase = p;
		},
		updateSettings,
		getSaveCount: () => saveCount,
		readText: (path: string) => {
			const raw = adapter.getRawFile(path);
			return raw ? textDecoder.decode(raw.bytes) : undefined;
		},
	};
}

describe("SyncStateStore", () => {
	it("round-trips entries, pendingUploads, pendingDownloads, pendingRenames (chain collapse + cancellation), and legacy JSON", () => {
		const store = new SyncStateStore(createEmptySyncState());
		store.setEntry({
			vaultPath: "/notes\\daily.md",
			remoteFileId: "file-1",
			remotePath: "notes/daily.md",
			lastSyncedLocalMtime: 1000,
			lastSyncedLocalSize: 42,
			lastSyncedPlainSha256: "abc123",
			lastSyncedRemoteModifiedTime: 2000,
			lastSyncedRemoteMd5: "md5-1",
			lastSyncedRemoteRevisionId: "rev-9",
			mode: "e2ee",
		});
		store.setPendingUpload({
			vaultPath: "attachments/clip.bin",
			sessionUri: "https://upload/1",
			localMtime: 3000,
			localSize: 500000,
			encodedTotalSize: 500096,
			chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
			mode: "e2ee",
			fileSaltBase64: "AAAAAAAAAAAAAAAAAAAAAA==",
			ivPrefixBase64: "AAAAAAAAAAA=",
			createdAt: 4000,
		});
		store.setPendingDownload({
			vaultPath: "attachments/dl.bin",
			remoteFileId: "file-dl",
			remoteModifiedTime: 5000,
			remoteMd5: "md5-dl",
			remoteSize: 600000,
			chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
			mode: "pqc",
			completedChunks: 2,
			writtenPlaintextBytes: 524192,
			pqcHeaderBase64: "T0dEVjIA",
			totalPlaintextSize: 599888,
			updatedAt: 5500,
		});
		store.setPendingUpload({
			vaultPath: "attachments/pqc-up.bin",
			sessionUri: "https://upload/pqc",
			localMtime: 3100,
			localSize: 500000,
			encodedTotalSize: 501680,
			chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
			mode: "pqc",
			pqcHeaderBase64: "T0dEVjIA",
			createdAt: 4100,
		});

		// Rename chains collapse: A->B + B->C => A->C; X->Y + Y->X => dropped
		store.recordLocalRename("a.md", "b.md", 10);
		store.recordLocalRename("b.md", "c.md", 20);
		store.recordLocalRename("x.md", "y.md", 30);
		store.recordLocalRename("y.md", "x.md", 40);
		store.recordLocalRename("same.md", "same.md", 50);
		expect(store.getPendingRenames()).toEqual([
			{ oldPath: "a.md", newPath: "c.md", timestamp: 20 },
		]);

		store.setLastSyncAt(9999);

		const serialized = JSON.parse(JSON.stringify(store.toJSON()));
		const restored = SyncStateStore.fromJSON(serialized);

		expect(restored.getEntry("notes/daily.md")?.remoteFileId).toBe("file-1");
		expect(restored.getEntry("notes/daily.md")?.lastSyncedRemoteRevisionId).toBe("rev-9");
		expect(restored.getAllEntries()).toHaveLength(1);
		expect(restored.getPendingUpload("attachments/clip.bin")?.sessionUri).toBe(
			"https://upload/1"
		);
		expect(restored.getPendingUpload("attachments/pqc-up.bin")?.pqcHeaderBase64).toBe(
			"T0dEVjIA"
		);
		expect(restored.getPendingDownload("attachments/dl.bin")?.completedChunks).toBe(2);
		expect(restored.getPendingDownload("attachments/dl.bin")?.mode).toBe("pqc");
		expect(restored.getPendingDownload("attachments/dl.bin")?.pqcHeaderBase64).toBe(
			"T0dEVjIA"
		);
		expect(restored.getPendingRenames()).toEqual([
			{ oldPath: "a.md", newPath: "c.md", timestamp: 20 },
		]);
		expect(restored.getLastSyncAt()).toBe(9999);

		restored.clearPendingDownload("attachments/dl.bin");
		expect(restored.getPendingDownload("attachments/dl.bin")).toBeUndefined();
		restored.removePendingRename("a.md", "c.md");
		expect(restored.getPendingRenames()).toEqual([]);
		restored.clearAllEntries();
		expect(restored.getAllEntries()).toHaveLength(0);

		// Legacy v1 JSON lacking pendingDownloads, pendingRenames, lastSyncedRemoteRevisionId
		const legacy = SyncStateStore.fromJSON({
			entries: {
				"old.md": {
					vaultPath: "old.md",
					remoteFileId: "file-old",
					remotePath: "old.md",
					lastSyncedLocalMtime: 100,
					lastSyncedLocalSize: 5,
					lastSyncedPlainSha256: "deadbeef",
					lastSyncedRemoteModifiedTime: 200,
					lastSyncedRemoteMd5: "md5old",
					mode: "plain",
				},
			},
			pendingUploads: {},
			lastSyncAt: 300,
		});
		expect(legacy.getEntry("old.md")?.remoteFileId).toBe("file-old");
		expect(legacy.getEntry("old.md")?.lastSyncedRemoteRevisionId).toBeUndefined();
		expect(legacy.getPendingRenames()).toEqual([]);

		const fromGarbage = SyncStateStore.fromJSON({
			entries: { bad: { vaultPath: 123 } },
			pendingUploads: "oops",
			pendingDownloads: 42,
			pendingRenames: [{ oldPath: "a.md", newPath: "a.md", timestamp: 1 }],
			lastSyncAt: "not-a-number",
		});
		expect(fromGarbage.getAllEntries()).toEqual([]);
		expect(fromGarbage.getPendingRenames()).toEqual([]);
		expect(fromGarbage.getLastSyncAt()).toBeNull();
	});
});

describe("SyncEngine", () => {
	it("1. 4-device asynchronous offline simulation with multi-chunk binary, delete propagation, and keep-both conflict convergence", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "vault-master-passphrase-2026!";

		const devA = createDevice(drive, { deviceId: "dev-A", passphrase });
		const devB = createDevice(drive, { deviceId: "dev-B", passphrase });
		const devC = createDevice(drive, { deviceId: "dev-C", passphrase });
		const devD = createDevice(drive, { deviceId: "dev-D", passphrase });

		// Device A creates notes & a 600 KiB multi-chunk (>2 chunks at 256 KiB) binary attachment while offline
		const binaryAttachment = makeDeterministicBytes(600_000, 0xdeadbeef);
		devA.adapter.seedFile("notes/note1.md", "# Note 1\nInitial content from A", 10_000);
		devA.adapter.seedFile("notes/note2.md", "Temporary scratchpad to be deleted", 10_000);
		devA.adapter.seedFile(
			"Dario_Amodei_视频策划案/分镜.md",
			"中文笔记内容与标点测试！",
			10_000
		);
		devA.adapter.seedFile("attachments/deck.bin", binaryAttachment, 10_000);

		const sumA1 = await devA.engine.runSync();
		expect(sumA1.errors).toEqual([]);
		expect(sumA1.uploaded).toBe(4);
		expect(sumA1.downloaded).toBe(0);

		// Confirm Google Drive holds OGDV1 ciphertext (NOT plaintext)
		const rawRemoteNote1 = drive.getRawBytesByRemotePath("notes/note1.md")!;
		expect(textDecoder.decode(rawRemoteNote1.slice(0, 6))).toBe("OGDV1\0");
		expect(textDecoder.decode(rawRemoteNote1)).not.toContain("Initial content from A");

		// Device B comes online later -> downloads everything & verifies exact bytes
		const sumB1 = await devB.engine.runSync();
		expect(sumB1.errors).toEqual([]);
		expect(sumB1.downloaded).toBe(4);
		expect(devB.readText("notes/note1.md")).toBe("# Note 1\nInitial content from A");
		expect(devB.readText("notes/note2.md")).toBe("Temporary scratchpad to be deleted");
		expect(devB.readText("Dario_Amodei_视频策划案/分镜.md")).toBe(
			"中文笔记内容与标点测试！"
		);
		expect(
			bytesEqual(devB.adapter.getRawFile("attachments/deck.bin")!.bytes, binaryAttachment)
		).toBe(true);

		// Device B edits note1 & deletes note2 while offline -> syncs
		devB.adapter.seedFile("notes/note1.md", "# Note 1\nEdited by Device B", 20_000);
		await devB.adapter.deleteFile("notes/note2.md");

		const sumB2 = await devB.engine.runSync();
		expect(sumB2.errors).toEqual([]);
		expect(sumB2.uploaded).toBe(1);
		expect(sumB2.deletedRemote).toBe(1);

		// Device C & Device D both come online at different times to get baseline, then go offline
		await devC.engine.runSync();
		await devD.engine.runSync();
		expect(devC.readText("notes/note1.md")).toBe("# Note 1\nEdited by Device B");
		expect(devD.readText("notes/note1.md")).toBe("# Note 1\nEdited by Device B");
		expect(devC.adapter.getRawFile("notes/note2.md")).toBeUndefined();

		// Both Device C & Device D edit notes/note1.md independently while OFFLINE
		devC.adapter.seedFile(
			"notes/note1.md",
			"# Note 1\nOffline edit from Device C",
			30_000
		);
		devD.adapter.seedFile(
			"notes/note1.md",
			"# Note 1\nOffline edit from Device D",
			31_000
		);

		// Device C syncs first (clean update)
		const sumC2 = await devC.engine.runSync();
		expect(sumC2.errors).toEqual([]);
		expect(sumC2.uploaded).toBe(1);
		expect(sumC2.conflicts).toEqual([]);

		// Device D syncs next -> keep-both preserves BOTH Device C and Device D edits!
		const sumD2 = await devD.engine.runSync();
		expect(sumD2.errors).toEqual([]);
		expect(sumD2.conflicts).toEqual(["notes/note1.md"]);
		expect(sumD2.downloaded).toBe(1);
		expect(sumD2.uploaded).toBe(1);

		expect(devD.readText("notes/note1.md")).toBe(
			"# Note 1\nOffline edit from Device C"
		);
		const devDFiles = await devD.adapter.listFiles();
		const conflictFile = devDFiles.find((f) =>
			f.path.startsWith("notes/note1.conflict-dev-D-")
		);
		expect(conflictFile).toBeDefined();
		expect(devD.readText(conflictFile!.path)).toBe(
			"# Note 1\nOffline edit from Device D"
		);

		// Device A finally comes back online -> receives BOTH conflict versions & propagates Device B's delete of note2!
		const sumA2 = await devA.engine.runSync();
		expect(sumA2.errors).toEqual([]);
		expect(sumA2.deletedLocal).toBe(1);
		expect(sumA2.downloaded).toBe(2);

		expect(devA.adapter.getRawFile("notes/note2.md")).toBeUndefined();
		expect(devA.readText("notes/note1.md")).toBe(
			"# Note 1\nOffline edit from Device C"
		);
		expect(devA.readText(conflictFile!.path)).toBe(
			"# Note 1\nOffline edit from Device D"
		);
		expect(
			bytesEqual(devA.adapter.getRawFile("attachments/deck.bin")!.bytes, binaryAttachment)
		).toBe(true);
	});

	it("2. wrong passphrase on Device 4 throws PassphraseMismatchError without corrupting local or remote files", async () => {
		const drive = new InMemoryDriveBackend();
		const devA = createDevice(drive, {
			deviceId: "dev-A",
			passphrase: "correct-vault-passphrase",
		});

		devA.adapter.seedFile("secrets/journal.md", "Top secret thoughts", 10_000);
		await devA.engine.runSync();

		const remoteBefore = drive.getRawBytesByRemotePath("secrets/journal.md")!;
		const remoteCountBefore = drive.getAllRecords().length;

		const dev4 = createDevice(drive, {
			deviceId: "dev-4",
			passphrase: "WRONG-passphrase-attempt",
		});
		dev4.adapter.seedFile("local-only.md", "Untouched local draft", 15_000);

		await expect(dev4.engine.runSync()).rejects.toThrow(PassphraseMismatchError);

		// Local vault on Device 4 must remain completely untouched
		expect(dev4.readText("local-only.md")).toBe("Untouched local draft");
		expect(dev4.adapter.getRawFile("secrets/journal.md")).toBeUndefined();

		// Remote Drive must remain completely untouched
		expect(drive.getAllRecords()).toHaveLength(remoteCountBefore);
		expect(
			bytesEqual(drive.getRawBytesByRemotePath("secrets/journal.md")!, remoteBefore)
		).toBe(true);
	});

	it("3. interrupted multi-chunk E2EE upload resumes via saved ResumableSessionState and decrypts bit-for-bit on Device B", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "resume-e2ee-passphrase!";

		const devA = createDevice(drive, {
			deviceId: "dev-A",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});
		const devB = createDevice(drive, {
			deviceId: "dev-B",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});

		// 620,000 bytes across 3 chunks (262144-byte chunks)
		const payload = makeDeterministicBytes(620_000, 0x12345678);
		devA.adapter.seedFile("attachments/large-clip.bin", payload, 50_000);

		// Fail on chunk index 2 (after chunks 0 and 1 already succeeded!)
		drive.failUploadOnChunk = {
			remotePath: "attachments/large-clip.bin",
			chunkIndex: 2,
			remainingFailures: 1,
			message: "Simulated connection reset at chunk 2",
		};

		const firstRun = await devA.engine.runSync();
		expect(firstRun.uploaded).toBe(0);
		expect(firstRun.errors).toHaveLength(1);
		expect(firstRun.errors[0].path).toBe("attachments/large-clip.bin");

		// Verify resumable E2EE session state was persisted with fileSalt + ivPrefix
		const pending = devA.stateStore.getPendingUpload("attachments/large-clip.bin");
		expect(pending).toBeDefined();
		expect(pending!.sessionUri).toContain("https://mock-drive.local/upload/session-");
		expect(pending!.fileSaltBase64).toBeTruthy();
		expect(pending!.ivPrefixBase64).toBeTruthy();
		expect(pending!.mode).toBe("e2ee");

		const firstAttemptChunks = drive.uploadChunkLog.map((e) => e.chunkIndex);
		expect(firstAttemptChunks).toEqual([0, 1]);

		// Next runSync() resumes the exact session without re-uploading chunks 0 & 1
		drive.uploadChunkLog = [];
		const secondRun = await devA.engine.runSync();
		expect(secondRun.errors).toEqual([]);
		expect(secondRun.uploaded).toBe(1);
		expect(drive.resumedSessionUris).toEqual([pending!.sessionUri]);
		expect(drive.uploadChunkLog.every((e) => e.resumed)).toBe(true);
		expect(drive.uploadChunkLog.map((e) => e.chunkIndex)).toEqual([2]);

		// Pending session must be cleared once finished
		expect(devA.stateStore.getPendingUpload("attachments/large-clip.bin")).toBeUndefined();

		// Device B downloads and decrypts the resumed multi-chunk file bit-for-bit!
		const sumB = await devB.engine.runSync();
		expect(sumB.errors).toEqual([]);
		expect(sumB.downloaded).toBe(1);

		const restoredBytes = devB.adapter.getRawFile("attachments/large-clip.bin")!.bytes;
		expect(restoredBytes.byteLength).toBe(payload.byteLength);
		expect(bytesEqual(restoredBytes, payload)).toBe(true);
	});

	it("4. mobile maxMobileFileSizeMB skips oversized uploads & downloads while syncing regular notes", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "mobile-limit-passphrase";

		const desktop = createDevice(drive, {
			deviceId: "desktop-1",
			passphrase,
			isMobile: false,
		});
		const mobile = createDevice(drive, {
			deviceId: "ios-1",
			passphrase,
			isMobile: true,
			settingsPatch: { maxMobileFileSizeMB: 1 }, // 1 MiB limit
		});

		const oversizedRemote = makeDeterministicBytes(1_200_000, 77);
		desktop.adapter.seedFile("notes/regular.md", "Small note for mobile", 10_000);
		desktop.adapter.seedFile("attachments/huge-video.bin", oversizedRemote, 10_000);
		await desktop.engine.runSync();

		const oversizedLocal = makeDeterministicBytes(1_150_000, 88);
		mobile.adapter.seedFile("notes/mobile-note.md", "Written on iPhone", 12_000);
		mobile.adapter.seedFile("attachments/local-big.bin", oversizedLocal, 12_000);

		const mobileSummary = await mobile.engine.runSync();
		expect(mobileSummary.errors).toEqual([]);
		expect(mobileSummary.downloaded).toBe(1);
		expect(mobileSummary.uploaded).toBe(1);
		expect(mobileSummary.skippedMobileLimit.sort()).toEqual([
			"attachments/huge-video.bin",
			"attachments/local-big.bin",
		]);

		// Regular notes synced both ways
		expect(mobile.readText("notes/regular.md")).toBe("Small note for mobile");
		expect(drive.getRawBytesByRemotePath("notes/mobile-note.md")).toBeDefined();

		// Oversized remote file was NOT downloaded onto mobile
		expect(mobile.adapter.getRawFile("attachments/huge-video.bin")).toBeUndefined();
		// Oversized local file was NOT uploaded, yet stays safe on mobile
		expect(drive.getRawBytesByRemotePath("attachments/local-big.bin")).toBeUndefined();
		expect(mobile.adapter.getRawFile("attachments/local-big.bin")).toBeDefined();
	});

	it("5. live Plaintext <-> E2EE migrateEncryptionMode round-trip including filename encryption toggle", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "migration-roundtrip-secret!";

		const devA = createDevice(drive, {
			deviceId: "dev-A",
			passphrase: null,
			settingsPatch: { encryptionMode: "plain", encryptFilenames: false },
		});

		const noteContent = "# Architecture Plan\nReadable in plaintext first.";
		const binaryPayload = makeDeterministicBytes(320_000, 4242);
		devA.adapter.seedFile("docs/plan.md", noteContent, 10_000);
		devA.adapter.seedFile("assets/model.bin", binaryPayload, 10_000);

		// Step 1: Initial sync in Plaintext mode
		const plainSync = await devA.engine.runSync();
		expect(plainSync.errors).toEqual([]);
		expect(plainSync.uploaded).toBe(2);

		const plainRemoteNote = drive.getRawBytesByRemotePath("docs/plan.md")!;
		expect(textDecoder.decode(plainRemoteNote)).toBe(noteContent);
		expect(
			bytesEqual(drive.getRawBytesByRemotePath("assets/model.bin")!, binaryPayload)
		).toBe(true);
		const rootId = devA.getSettings().remoteRootFolderId;
		expect(drive.getRootAppProperties(rootId).m).toBe("p");

		// Step 2: Live migrate Plaintext -> E2EE (plaintext filenames)
		devA.setPassphrase(passphrase);
		const toE2EE = await devA.engine.migrateEncryptionMode("e2ee", passphrase);
		expect(toE2EE.errors).toEqual([]);
		expect(toE2EE.uploaded).toBe(2);
		expect(devA.getSettings().encryptionMode).toBe("e2ee");
		expect(devA.getSettings().vaultSaltBase64).toBeTruthy();

		const rootPropsE2EE = drive.getRootAppProperties(rootId);
		expect(rootPropsE2EE.m).toBe("e");
		expect(rootPropsE2EE.s).toBe(devA.getSettings().vaultSaltBase64);
		expect(rootPropsE2EE.kc).toHaveLength(16);

		const encRemoteNote = drive.getRawBytesByRemotePath("docs/plan.md")!;
		expect(textDecoder.decode(encRemoteNote.slice(0, 6))).toBe("OGDV1\0");
		expect(textDecoder.decode(encRemoteNote)).not.toContain("Architecture Plan");

		const encRemoteBin = drive.getRawBytesByRemotePath("assets/model.bin")!;
		expect(textDecoder.decode(encRemoteBin.slice(0, 6))).toBe("OGDV1\0");

		// Verify fresh Device B decrypts E2EE migrated files accurately
		const devB = createDevice(drive, {
			deviceId: "dev-B",
			passphrase,
			settingsPatch: { encryptionMode: "e2ee" },
		});
		const sumB = await devB.engine.runSync();
		expect(sumB.errors).toEqual([]);
		expect(devB.readText("docs/plan.md")).toBe(noteContent);
		expect(
			bytesEqual(devB.adapter.getRawFile("assets/model.bin")!.bytes, binaryPayload)
		).toBe(true);

		// Step 3: Migrate to encrypted filenames (encryptFilenames: true)
		const toEncNames = await devA.engine.migrateEncryptionMode(
			"e2ee",
			passphrase,
			undefined,
			true
		);
		expect(toEncNames.errors).toEqual([]);
		expect(toEncNames.uploaded).toBe(2);
		const activeAfterEncNames = drive.getAllRecords(false);
		expect(activeAfterEncNames).toHaveLength(2);
		expect(activeAfterEncNames.every((r) => r.remotePath.endsWith(".ogd"))).toBe(true);
		expect(activeAfterEncNames.every((r) => r.appProperties?.fn === "1")).toBe(true);

		// Fresh Device C (even with encryptFilenames: false locally!) decodes fn="1" files cleanly
		const devC = createDevice(drive, {
			deviceId: "dev-C",
			passphrase,
			settingsPatch: { encryptionMode: "e2ee", encryptFilenames: false },
		});
		const sumC = await devC.engine.runSync();
		expect(sumC.errors).toEqual([]);
		expect(devC.readText("docs/plan.md")).toBe(noteContent);
		expect(
			bytesEqual(devC.adapter.getRawFile("assets/model.bin")!.bytes, binaryPayload)
		).toBe(true);

		// Step 4: Live migrate E2EE -> Plaintext
		const backToPlain = await devA.engine.migrateEncryptionMode(
			"plain",
			null,
			undefined,
			false
		);
		expect(backToPlain.errors).toEqual([]);
		expect(backToPlain.uploaded).toBe(2);
		expect(devA.getSettings().encryptionMode).toBe("plain");
		expect(drive.getRootAppProperties(rootId).m).toBe("p");

		const activePlainRecords = drive.getAllRecords(false);
		expect(activePlainRecords.map((r) => r.remotePath).sort()).toEqual([
			"assets/model.bin",
			"docs/plan.md",
		]);
		expect(textDecoder.decode(drive.getRawBytesByRemotePath("docs/plan.md")!)).toBe(
			noteContent
		);
		expect(
			bytesEqual(drive.getRawBytesByRemotePath("assets/model.bin")!, binaryPayload)
		).toBe(true);
	});

	it("6. preserves offline edits against remote deletes AND remote edits against local deletes", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "offline-delete-safety";

		const devA = createDevice(drive, { deviceId: "dev-A", passphrase });
		const devB = createDevice(drive, { deviceId: "dev-B", passphrase });

		devA.adapter.seedFile("notes/edited-by-A.md", "v1", 10_000);
		devA.adapter.seedFile("notes/edited-by-B.md", "v1", 10_000);
		await devA.engine.runSync();
		await devB.engine.runSync();

		// Device B deletes edited-by-A.md and modifies edited-by-B.md -> syncs
		await devB.adapter.deleteFile("notes/edited-by-A.md");
		devB.adapter.seedFile("notes/edited-by-B.md", "v2 from Device B", 20_000);
		await devB.engine.runSync();

		// While offline, Device A edits edited-by-A.md and deletes edited-by-B.md
		devA.adapter.seedFile("notes/edited-by-A.md", "v2 offline edit on A", 25_000);
		await devA.adapter.deleteFile("notes/edited-by-B.md");

		const sumA = await devA.engine.runSync();
		expect(sumA.errors).toEqual([]);
		expect(sumA.uploaded).toBe(1);
		expect(sumA.downloaded).toBe(1);
		expect(sumA.deletedLocal).toBe(0);
		expect(sumA.deletedRemote).toBe(0);

		expect(devA.readText("notes/edited-by-A.md")).toBe("v2 offline edit on A");
		expect(devA.readText("notes/edited-by-B.md")).toBe("v2 from Device B");
	});

	it("7. supports identical-content first-time merge, newer-wins, local-wins, and remote-wins conflict strategies", async () => {
		const drive = new InMemoryDriveBackend();
		const devA = createDevice(drive, {
			deviceId: "dev-A",
			settingsPatch: { encryptionMode: "plain" },
		});

		devA.adapter.seedFile("same.md", "Identical text on both devices", 10_000);
		devA.adapter.seedFile("newer.md", "Older on remote", 10_000);
		devA.adapter.seedFile("local-wins.md", "Remote version", 10_000);
		devA.adapter.seedFile("remote-wins.md", "Remote winner", 10_000);
		await devA.engine.runSync();

		// First-time merge on Device B with identical same.md -> NO conflict, NO transfer
		const devB = createDevice(drive, {
			deviceId: "dev-B",
			settingsPatch: { encryptionMode: "plain", conflictStrategy: "newer-wins" },
		});
		devB.adapter.seedFile("same.md", "Identical text on both devices", 99_000);
		devB.adapter.seedFile("newer.md", "Newer on Device B", 50_000);

		const sumB = await devB.engine.runSync();
		expect(sumB.errors).toEqual([]);
		expect(sumB.conflicts).toEqual(["newer.md"]);
		expect(sumB.uploaded).toBe(1); // newer.md uploaded (local newer)
		expect(sumB.downloaded).toBe(2); // local-wins.md + remote-wins.md
		expect(devB.stateStore.getEntry("same.md")).toBeDefined();
		expect(textDecoder.decode(drive.getRawBytesByRemotePath("newer.md")!)).toBe(
			"Newer on Device B"
		);

		// local-wins test
		await devB.updateSettings({ conflictStrategy: "local-wins" });
		devA.adapter.seedFile("local-wins.md", "Remote edit A", 60_000);
		await devA.engine.runSync();
		devB.adapter.seedFile("local-wins.md", "Local edit B wins", 55_000);
		const sumLocalWins = await devB.engine.runSync();
		expect(sumLocalWins.conflicts).toContain("local-wins.md");
		expect(textDecoder.decode(drive.getRawBytesByRemotePath("local-wins.md")!)).toBe(
			"Local edit B wins"
		);

		// remote-wins test
		await devB.updateSettings({ conflictStrategy: "remote-wins" });
		devA.adapter.seedFile("remote-wins.md", "Remote edit A wins", 65_000);
		await devA.engine.runSync();
		devB.adapter.seedFile("remote-wins.md", "Local edit B discarded", 90_000);
		const sumRemoteWins = await devB.engine.runSync();
		expect(sumRemoteWins.conflicts).toContain("remote-wins.md");
		expect(devB.readText("remote-wins.md")).toBe("Remote edit A wins");
	});

	it("8. enforces single-flight mutex, validates chunk alignment, handles 0-byte files, excludes sensitive paths, and skips undecodable foreign files", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "edge-cases-passphrase";

		const devA = createDevice(drive, { deviceId: "dev-A", passphrase });

		// Invalid chunk size must throw immediately
		await devA.updateSettings({ chunkSizeBytes: 100_000 });
		await expect(devA.engine.runSync()).rejects.toThrow(/chunkSizeBytes/i);
		await devA.updateSettings({ chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT });

		// Single-flight mutex rejects concurrent runSync()
		devA.adapter.seedFile("notes/empty.md", new Uint8Array(0), 10_000);
		devA.adapter.seedFile("notes/valid.md", "Hello world", 10_000);
		// Excluded paths (must NEVER be uploaded)
		devA.adapter.seedFile(".obsidian/plugins/encrypted-drive-sync/data.json", "secret", 10_000);
		devA.adapter.seedFile(".git/HEAD", "ref: refs/heads/main", 10_000);
		devA.adapter.seedFile(".obsidian/workspace.json", "{}", 10_000);

		drive.uploadDelayMs = 40;
		const p1 = devA.engine.runSync();
		expect(devA.engine.isSyncing()).toBe(true);
		await expect(devA.engine.runSync()).rejects.toThrow(/already in progress/i);
		const sumA = await p1;
		expect(devA.engine.isSyncing()).toBe(false);
		drive.uploadDelayMs = 0;

		expect(sumA.errors).toEqual([]);
		expect(sumA.uploaded).toBe(2);
		expect(drive.getAllRecords().map((r) => r.remotePath).sort()).toEqual([
			"notes/empty.md",
			"notes/valid.md",
		]);

		// Inject a foreign undecodable fn="1" file on remote Drive
		const rootId = devA.getSettings().remoteRootFolderId;
		await drive.injectForeignFile({
			rootFolderId: rootId,
			remotePath: "not-valid-cipher.ogd",
			bytes: textEncoder.encode("garbage"),
			appProperties: { m: "e", fn: "1" },
		});

		// Device B downloads 0-byte E2EE file + valid note while isolating the foreign filename error
		const devB = createDevice(drive, { deviceId: "dev-B", passphrase });
		const sumB = await devB.engine.runSync();
		expect(sumB.downloaded).toBe(2);
		expect(sumB.errors).toHaveLength(1);
		expect(sumB.errors[0].path).toBe("not-valid-cipher.ogd");

		const emptyOnB = devB.adapter.getRawFile("notes/empty.md");
		expect(emptyOnB).toBeDefined();
		expect(emptyOnB!.bytes.byteLength).toBe(0);
		expect(devB.readText("notes/valid.md")).toBe("Hello world");
	});

	it("9. concurrent online two-device upload-update race triggers RemotePreconditionError and pivots to keep-both with zero lost edits", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "concurrent-race-passphrase!";

		const devA = createDevice(drive, { deviceId: "dev-A", passphrase });
		const devB = createDevice(drive, { deviceId: "dev-B", passphrase });

		devA.adapter.seedFile("notes/shared.md", "Baseline v1", 10_000);
		await devA.engine.runSync();
		await devB.engine.runSync();

		// Both Device A and Device B are online and edit the same note concurrently
		devA.adapter.seedFile("notes/shared.md", "Concurrent online edit from A", 20_000);
		devB.adapter.seedFile("notes/shared.md", "Concurrent online edit from B", 21_000);

		// Simulate exact race window: after Device A scans Drive (seeing rev-1),
		// Device B commits its upload (advancing Drive to rev-2) right before Device A's upload begins!
		let raceInjected = false;
		drive.onBeforeUploadStart = async (params) => {
			if (!raceInjected && params.remotePath === "notes/shared.md" && params.existingFileId) {
				raceInjected = true;
				drive.onBeforeUploadStart = null;
				const sumB = await devB.engine.runSync();
				expect(sumB.errors).toEqual([]);
				expect(sumB.uploaded).toBe(1);
			}
		};

		const sumA = await devA.engine.runSync();
		expect(raceInjected).toBe(true);
		expect(sumA.errors).toEqual([]);
		expect(sumA.conflicts).toEqual(["notes/shared.md"]);
		// Exactly 1 download (Device B's winning edit) + 1 upload (Device A's conflict copy), no double counting!
		expect(sumA.downloaded).toBe(1);
		expect(sumA.uploaded).toBe(1);

		expect(devA.readText("notes/shared.md")).toBe("Concurrent online edit from B");
		const devAFiles = await devA.adapter.listFiles();
		const conflictCopy = devAFiles.find((f) =>
			f.path.startsWith("notes/shared.conflict-dev-A-")
		);
		expect(conflictCopy).toBeDefined();
		expect(devA.readText(conflictCopy!.path)).toBe("Concurrent online edit from A");

		// Device B syncs next and receives Device A's preserved conflict copy
		const sumB2 = await devB.engine.runSync();
		expect(sumB2.errors).toEqual([]);
		expect(sumB2.downloaded).toBe(1);
		expect(devB.readText("notes/shared.md")).toBe("Concurrent online edit from B");
		expect(devB.readText(conflictCopy!.path)).toBe("Concurrent online edit from A");
	});

	it("10. 0-byte rename/move tracking works across multi-chunk E2EE attachments (event chain, external rename, encrypted filenames, and concurrent move fallback)", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "zero-byte-rename-passphrase!";

		const devA = createDevice(drive, { deviceId: "dev-A", passphrase });
		const devB = createDevice(drive, { deviceId: "dev-B", passphrase });

		const bigAttachment = makeDeterministicBytes(600_000, 0xabcdef01);
		devA.adapter.seedFile("attachments/deck.bin", bigAttachment, 10_000);
		await devA.engine.runSync();
		await devB.engine.runSync();

		// Part A: Explicit rename chain on Device A -> 0 chunk uploads via moveRemoteFile, 0 chunk downloads on Device B
		await devA.adapter.renameFile("attachments/deck.bin", "tmp/deck-temp.bin");
		devA.stateStore.recordLocalRename("attachments/deck.bin", "tmp/deck-temp.bin", 11_000);
		await devA.adapter.renameFile("tmp/deck-temp.bin", "archive/2026/deck-v1.bin");
		devA.stateStore.recordLocalRename("tmp/deck-temp.bin", "archive/2026/deck-v1.bin", 12_000);

		drive.uploadChunkLog = [];
		drive.downloadChunkLog = [];
		drive.moveLog = [];

		const sumA1 = await devA.engine.runSync();
		expect(sumA1.errors).toEqual([]);
		expect(sumA1.renamedRemote).toBe(1);
		expect(sumA1.uploaded).toBe(0);
		expect(sumA1.deletedRemote).toBe(0);
		expect(drive.uploadChunkLog).toEqual([]);
		expect(drive.moveLog).toHaveLength(1);
		expect(drive.moveLog[0].newPath).toBe("archive/2026/deck-v1.bin");
		expect(devA.stateStore.getPendingRenames()).toEqual([]);

		const sumB1 = await devB.engine.runSync();
		expect(sumB1.errors).toEqual([]);
		expect(sumB1.renamedLocal).toBe(1);
		expect(sumB1.downloaded).toBe(0);
		expect(sumB1.deletedLocal).toBe(0);
		expect(drive.downloadChunkLog).toEqual([]);
		expect(devB.adapter.getRawFile("attachments/deck.bin")).toBeUndefined();
		expect(
			bytesEqual(devB.adapter.getRawFile("archive/2026/deck-v1.bin")!.bytes, bigAttachment)
		).toBe(true);

		// Part B: External rename while Obsidian was closed (NO recordLocalRename call) -> hash fallback still achieves 0-byte move!
		await devB.adapter.renameFile("archive/2026/deck-v1.bin", "final/deck-final.bin");
		drive.uploadChunkLog = [];
		drive.downloadChunkLog = [];
		drive.moveLog = [];

		const sumB2 = await devB.engine.runSync();
		expect(sumB2.errors).toEqual([]);
		expect(sumB2.renamedRemote).toBe(1);
		expect(sumB2.uploaded).toBe(0);
		expect(drive.uploadChunkLog).toEqual([]);
		expect(drive.moveLog).toHaveLength(1);

		const sumA2 = await devA.engine.runSync();
		expect(sumA2.errors).toEqual([]);
		expect(sumA2.renamedLocal).toBe(1);
		expect(sumA2.downloaded).toBe(0);
		expect(drive.downloadChunkLog).toEqual([]);
		expect(
			bytesEqual(devA.adapter.getRawFile("final/deck-final.bin")!.bytes, bigAttachment)
		).toBe(true);

		// Part C: Encrypted filenames (`encryptFilenames: true`) 0-byte cloud rename -> 0-byte local rename
		const encDrive = new InMemoryDriveBackend();
		const devEncA = createDevice(encDrive, {
			deviceId: "enc-A",
			passphrase,
			settingsPatch: { encryptFilenames: true },
		});
		const devEncB = createDevice(encDrive, {
			deviceId: "enc-B",
			passphrase,
			settingsPatch: { encryptFilenames: true },
		});
		const encPayload = makeDeterministicBytes(320_000, 9090);
		devEncA.adapter.seedFile("media/clip.bin", encPayload, 10_000);
		await devEncA.engine.runSync();
		await devEncB.engine.runSync();

		const remoteBeforeMove = encDrive.getAllRecords(false)[0];
		expect(remoteBeforeMove.remotePath.endsWith(".ogd")).toBe(true);

		await devEncA.adapter.renameFile("media/clip.bin", "vault/moved-clip.bin");
		devEncA.stateStore.recordLocalRename("media/clip.bin", "vault/moved-clip.bin", 15_000);
		encDrive.uploadChunkLog = [];
		encDrive.downloadChunkLog = [];
		encDrive.moveLog = [];

		const sumEncA = await devEncA.engine.runSync();
		expect(sumEncA.errors).toEqual([]);
		expect(sumEncA.renamedRemote).toBe(1);
		expect(sumEncA.uploaded).toBe(0);
		expect(encDrive.uploadChunkLog).toEqual([]);
		expect(encDrive.moveLog).toHaveLength(1);
		expect(encDrive.moveLog[0].newPath.endsWith(".ogd")).toBe(true);
		expect(encDrive.moveLog[0].newPath).not.toBe(remoteBeforeMove.remotePath);

		const sumEncB = await devEncB.engine.runSync();
		expect(sumEncB.errors).toEqual([]);
		expect(sumEncB.renamedLocal).toBe(1);
		expect(sumEncB.downloaded).toBe(0);
		expect(encDrive.downloadChunkLog).toEqual([]);
		expect(devEncB.adapter.getRawFile("media/clip.bin")).toBeUndefined();
		expect(
			bytesEqual(devEncB.adapter.getRawFile("vault/moved-clip.bin")!.bytes, encPayload)
		).toBe(true);

		// Part D: Concurrent edit on old path during moveRemoteFile -> RemotePreconditionError falls back cleanly without losing either version!
		devA.adapter.seedFile("notes/move-race.md", "Initial text", 30_000);
		await devA.engine.runSync();
		await devB.engine.runSync();

		await devA.adapter.renameFile("notes/move-race.md", "notes/move-race-renamed.md");
		devA.stateStore.recordLocalRename("notes/move-race.md", "notes/move-race-renamed.md", 35_000);
		devB.adapter.seedFile("notes/move-race.md", "Edited on B right before A moved it", 36_000);

		let moveRaceInjected = false;
		drive.onBeforeMove = async () => {
			if (!moveRaceInjected) {
				moveRaceInjected = true;
				drive.onBeforeMove = null;
				await devB.engine.runSync();
			}
		};

		const sumMoveFallback = await devA.engine.runSync();
		expect(moveRaceInjected).toBe(true);
		expect(sumMoveFallback.errors).toEqual([]);
		expect(sumMoveFallback.renamedRemote).toBe(0);
		expect(sumMoveFallback.downloaded).toBe(1);
		expect(sumMoveFallback.uploaded).toBe(1);
		expect(devA.readText("notes/move-race.md")).toBe(
			"Edited on B right before A moved it"
		);
		expect(devA.readText("notes/move-race-renamed.md")).toBe("Initial text");
	});

	it("11. mid-download network failure preserves .ogdpart (excluded from scan) and resumes cleanly from startChunkIndex > 0 bit-for-bit", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "resumable-download-passphrase!";

		const devA = createDevice(drive, {
			deviceId: "dev-A",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});
		const devB = createDevice(drive, {
			deviceId: "dev-B",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});

		// 620,000 bytes => 3 E2EE chunks (0, 1, 2)
		const payload = makeDeterministicBytes(620_000, 0x55aa55aa);
		devA.adapter.seedFile("attachments/movie.bin", payload, 40_000);
		await devA.engine.runSync();

		// Fail on chunk 2 during Device B's first download attempt
		drive.downloadChunkLog = [];
		drive.failDownloadOnChunk = {
			chunkIndex: 2,
			remainingFailures: 1,
			mode: "network",
			message: "Simulated Wi-Fi disconnect at chunk 2",
		};

		const firstDl = await devB.engine.runSync();
		expect(firstDl.downloaded).toBe(0);
		expect(firstDl.errors).toHaveLength(1);
		expect(firstDl.errors[0].path).toBe("attachments/movie.bin");
		expect(drive.downloadChunkLog.map((e) => e.chunkIndex)).toEqual([0, 1]);

		// Verify `.ogdpart` exists on disk, is hidden from vault file scan, and checkpoint is persisted
		const partSize = await devB.adapter.statPart("attachments/movie.bin");
		expect(partSize).not.toBeNull();
		expect(partSize!).toBeGreaterThan(500_000);
		expect(await devB.adapter.listFiles()).toEqual([]);

		const pendingDl = devB.stateStore.getPendingDownload("attachments/movie.bin");
		expect(pendingDl).toBeDefined();
		expect(pendingDl!.completedChunks).toBe(2);
		expect(pendingDl!.writtenPlaintextBytes).toBe(partSize);
		expect(pendingDl!.fileSaltBase64).toBeTruthy();
		expect(pendingDl!.ivPrefixBase64).toBeTruthy();
		expect(pendingDl!.totalPlaintextSize).toBe(payload.byteLength);

		// Next runSync() resumes strictly from chunkIndex === 2 without re-downloading chunks 0 & 1!
		drive.downloadChunkLog = [];
		const secondDl = await devB.engine.runSync();
		expect(secondDl.errors).toEqual([]);
		expect(secondDl.downloaded).toBe(1);
		expect(drive.downloadChunkLog.map((e) => e.chunkIndex)).toEqual([2]);

		// `.ogdpart` and pendingDownload state must be cleaned up on commit
		expect(await devB.adapter.statPart("attachments/movie.bin")).toBeNull();
		expect(devB.stateStore.getPendingDownload("attachments/movie.bin")).toBeUndefined();

		const restored = devB.adapter.getRawFile("attachments/movie.bin")!.bytes;
		expect(restored.byteLength).toBe(payload.byteLength);
		expect(bytesEqual(restored, payload)).toBe(true);
	});

	it("12. corrupt chunk during resumed download triggers .ogdpart abort() cleanup and clean recovery on subsequent sync", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "corrupt-resume-cleanup!";

		const devA = createDevice(drive, {
			deviceId: "dev-A",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});
		const devC = createDevice(drive, {
			deviceId: "dev-C",
			passphrase,
			settingsPatch: { chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT },
		});

		const payload = makeDeterministicBytes(620_000, 0x99887766);
		devA.adapter.seedFile("attachments/archive.bin", payload, 50_000);
		await devA.engine.runSync();

		// Step 1: Network failure on chunk 2 -> saves `.ogdpart` and pendingDownload
		drive.failDownloadOnChunk = {
			chunkIndex: 2,
			remainingFailures: 1,
			mode: "network",
		};
		const run1 = await devC.engine.runSync();
		expect(run1.errors).toHaveLength(1);
		expect(await devC.adapter.statPart("attachments/archive.bin")).not.toBeNull();
		expect(devC.stateStore.getPendingDownload("attachments/archive.bin")?.completedChunks).toBe(2);

		// Step 2: Resumed chunk 2 arrives corrupted -> AES-GCM auth tag fails -> abort() deletes `.ogdpart` & clears checkpoint!
		drive.downloadChunkLog = [];
		drive.failDownloadOnChunk = {
			chunkIndex: 2,
			remainingFailures: 1,
			mode: "corrupt",
		};
		const run2 = await devC.engine.runSync();
		expect(run2.downloaded).toBe(0);
		expect(run2.errors).toHaveLength(1);
		expect(drive.downloadChunkLog.map((e) => e.chunkIndex)).toEqual([2]);
		expect(await devC.adapter.statPart("attachments/archive.bin")).toBeNull();
		expect(devC.stateStore.getPendingDownload("attachments/archive.bin")).toBeUndefined();
		expect(devC.adapter.getRawFile("attachments/archive.bin")).toBeUndefined();

		// Step 3: Next clean runSync() restarts from chunk 0 and completes bit-for-bit
		drive.downloadChunkLog = [];
		const run3 = await devC.engine.runSync();
		expect(run3.errors).toEqual([]);
		expect(run3.downloaded).toBe(1);
		expect(drive.downloadChunkLog.map((e) => e.chunkIndex)).toEqual([0, 1, 2]);
		expect(
			bytesEqual(devC.adapter.getRawFile("attachments/archive.bin")!.bytes, payload)
		).toBe(true);
	});

	it("13. 4-device offline sync in PQC hybrid mode (ML-KEM-1024 + X25519 + encryptFilenames), hiding .ogd-keyring.json and rejecting wrong passphrase", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "quantum-resistant-vault-passphrase!";

		const pqcOpts = { encryptionMode: "pqc" as const, encryptFilenames: true };
		const devA = createDevice(drive, { deviceId: "pqc-A", passphrase, settingsPatch: pqcOpts });
		const devB = createDevice(drive, { deviceId: "pqc-B", passphrase, settingsPatch: pqcOpts });
		const devC = createDevice(drive, { deviceId: "pqc-C", passphrase, settingsPatch: pqcOpts });
		const devD = createDevice(drive, { deviceId: "pqc-D", passphrase, settingsPatch: pqcOpts });

		const binaryPayload = makeDeterministicBytes(600_000, 0x2026abcd);
		devA.adapter.seedFile("notes/plan.md", "# PQC Plan\nCreated on A", 10_000);
		devA.adapter.seedFile("Dario_Amodei_视频策划案/研究.md", "后量子混合加密笔记！", 10_000);
		devA.adapter.seedFile("attachments/deck.bin", binaryPayload, 10_000);

		const sumA1 = await devA.engine.runSync();
		expect(sumA1.errors).toEqual([]);
		expect(sumA1.uploaded).toBe(3);

		// Verify remote Drive contains `.ogd-keyring.json` + 3 OGDV2 encrypted `.ogd` user records
		const remoteRecords = drive.getAllRecords(false);
		expect(remoteRecords).toHaveLength(4);
		const keyringRec = remoteRecords.find((r) => r.remotePath === PQC_KEYRING_FILENAME);
		expect(keyringRec).toBeDefined();
		expect(keyringRec!.appProperties?.m).toBe("q");

		const userRecords = remoteRecords.filter((r) => r.remotePath !== PQC_KEYRING_FILENAME);
		expect(userRecords).toHaveLength(3);
		for (const rec of userRecords) {
			expect(rec.remotePath.endsWith(".ogd")).toBe(true);
			expect(rec.appProperties?.m).toBe("q");
			expect(rec.appProperties?.fn).toBe("1");
			const raw = drive.getRawBytesById(rec.id)!;
			expect(textDecoder.decode(raw.slice(0, 6))).toBe("OGDV2\0");
		}

		// Device B downloads & verifies bit-for-bit, then edits notes/plan.md
		const sumB1 = await devB.engine.runSync();
		expect(sumB1.errors).toEqual([]);
		expect(sumB1.downloaded).toBe(3);
		expect(devB.readText("notes/plan.md")).toBe("# PQC Plan\nCreated on A");
		expect(devB.readText("Dario_Amodei_视频策划案/研究.md")).toBe("后量子混合加密笔记！");
		expect(
			bytesEqual(devB.adapter.getRawFile("attachments/deck.bin")!.bytes, binaryPayload)
		).toBe(true);

		// Device C & D sync baseline, then both edit notes/plan.md while offline
		await devC.engine.runSync();
		await devD.engine.runSync();
		devC.adapter.seedFile("notes/plan.md", "# PQC Plan\nOffline edit from C", 20_000);
		devD.adapter.seedFile("notes/plan.md", "# PQC Plan\nOffline edit from D", 21_000);

		const sumC2 = await devC.engine.runSync();
		expect(sumC2.errors).toEqual([]);
		expect(sumC2.uploaded).toBe(1);

		const sumD2 = await devD.engine.runSync();
		expect(sumD2.errors).toEqual([]);
		expect(sumD2.conflicts).toEqual(["notes/plan.md"]);
		expect(devD.readText("notes/plan.md")).toBe("# PQC Plan\nOffline edit from C");
		const conflictFile = (await devD.adapter.listFiles()).find((f) =>
			f.path.startsWith("notes/plan.conflict-pqc-D-")
		);
		expect(conflictFile).toBeDefined();
		expect(devD.readText(conflictFile!.path)).toBe("# PQC Plan\nOffline edit from D");

		// Device A syncs and receives both edits
		const sumA2 = await devA.engine.runSync();
		expect(sumA2.errors).toEqual([]);
		expect(devA.readText("notes/plan.md")).toBe("# PQC Plan\nOffline edit from C");
		expect(devA.readText(conflictFile!.path)).toBe("# PQC Plan\nOffline edit from D");

		// `.ogd-keyring.json` MUST NEVER appear in any device's local vault files
		for (const dev of [devA, devB, devC, devD]) {
			const files = await dev.adapter.listFiles();
			expect(files.some((f) => f.path.includes(PQC_KEYRING_FILENAME))).toBe(false);
			expect(dev.adapter.getRawFile(PQC_KEYRING_FILENAME)).toBeUndefined();
		}

		// Wrong passphrase on Device 5 throws PassphraseMismatchError without touching local/remote files
		const dev5 = createDevice(drive, {
			deviceId: "pqc-5",
			passphrase: "WRONG-pqc-passphrase",
			settingsPatch: pqcOpts,
		});
		dev5.adapter.seedFile("local-draft.md", "Must remain untouched", 30_000);
		const remoteCountBefore = drive.getAllRecords(false).length;

		await expect(dev5.engine.runSync()).rejects.toThrow(PassphraseMismatchError);
		expect(dev5.readText("local-draft.md")).toBe("Must remain untouched");
		expect(dev5.adapter.getRawFile("notes/plan.md")).toBeUndefined();
		expect(drive.getAllRecords(false)).toHaveLength(remoteCountBefore);
	});

	it("14. zero-upload PQC passphrase rotation re-wraps only .ogd-keyring.json and keeps all encrypted files & filenames decryptable", async () => {
		const drive = new InMemoryDriveBackend();
		const oldPass = "initial-pqc-passphrase-v1";
		const newPass = "rotated-pqc-passphrase-v2!";
		const pqcOpts = { encryptionMode: "pqc" as const, encryptFilenames: true };

		const devA = createDevice(drive, { deviceId: "rot-A", passphrase: oldPass, settingsPatch: pqcOpts });
		const devB = createDevice(drive, { deviceId: "rot-B", passphrase: oldPass, settingsPatch: pqcOpts });

		const bigAttachment = makeDeterministicBytes(600_000, 0x7777aaaa);
		devA.adapter.seedFile("Dario_Amodei_视频策划案/提纲.md", "零重传改密测试内容", 10_000);
		devA.adapter.seedFile("attachments/large.bin", bigAttachment, 10_000);

		await devA.engine.runSync();
		await devB.engine.runSync();

		const rootId = devA.getSettings().remoteRootFolderId;
		const oldRootProps = drive.getRootAppProperties(rootId);
		const userFilesBefore = drive
			.getAllRecords(false)
			.filter((r) => r.remotePath !== PQC_KEYRING_FILENAME)
			.map((r) => ({ id: r.id, md5: r.md5Checksum, path: r.remotePath }));

		// Wrong current passphrase must reject with PassphraseMismatchError
		await expect(
			devA.engine.rotatePqcPassphrase("not-the-old-pass", newPass)
		).rejects.toThrow(PassphraseMismatchError);

		// Rotate passphrase: ONLY `.ogd-keyring.json` may be uploaded (0 user file chunks!)
		drive.uploadChunkLog = [];
		const rotated = await devA.engine.rotatePqcPassphrase(oldPass, newPass);
		expect(rotated.keyId).toBe(oldRootProps.kid);

		expect(drive.uploadChunkLog.length).toBeGreaterThan(0);
		expect(
			drive.uploadChunkLog.every((entry) => entry.remotePath === PQC_KEYRING_FILENAME)
		).toBe(true);

		const newRootProps = drive.getRootAppProperties(rootId);
		expect(newRootProps.kid).toBe(oldRootProps.kid);
		expect(newRootProps.kc).not.toBe(oldRootProps.kc);

		// Verify user files & attachments on Drive were NOT touched at all
		const userFilesAfter = drive
			.getAllRecords(false)
			.filter((r) => r.remotePath !== PQC_KEYRING_FILENAME)
			.map((r) => ({ id: r.id, md5: r.md5Checksum, path: r.remotePath }));
		expect(userFilesAfter).toEqual(userFilesBefore);

		// Fresh device with OLD passphrase must fail with PassphraseMismatchError
		const devOldAttempt = createDevice(drive, {
			deviceId: "rot-old",
			passphrase: oldPass,
			settingsPatch: pqcOpts,
		});
		await expect(devOldAttempt.engine.runSync()).rejects.toThrow(PassphraseMismatchError);

		// Previously-synced Device B still holding old passphrase + old cached keyring also fails until updated
		await expect(devB.engine.runSync()).rejects.toThrow(PassphraseMismatchError);
		devB.setPassphrase(newPass);
		const sumBAfter = await devB.engine.runSync();
		expect(sumBAfter.errors).toEqual([]);

		// Fresh Device C unlocks with NEW passphrase and decrypts every multi-chunk file & CJK filename bit-for-bit!
		const devC = createDevice(drive, {
			deviceId: "rot-C",
			passphrase: newPass,
			settingsPatch: pqcOpts,
		});
		const sumC = await devC.engine.runSync();
		expect(sumC.errors).toEqual([]);
		expect(sumC.downloaded).toBe(2);
		expect(devC.readText("Dario_Amodei_视频策划案/提纲.md")).toBe("零重传改密测试内容");
		expect(
			bytesEqual(devC.adapter.getRawFile("attachments/large.bin")!.bytes, bigAttachment)
		).toBe(true);
	});

	it("15. interrupted multi-chunk PQC upload and .ogdpart download resume cleanly via pqcHeaderBase64", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "pqc-resumable-streams!";
		const pqcOpts = {
			encryptionMode: "pqc" as const,
			encryptFilenames: false,
			chunkSizeBytes: DRIVE_CHUNK_ALIGNMENT,
		};

		const devA = createDevice(drive, { deviceId: "pqc-up-A", passphrase, settingsPatch: pqcOpts });
		const devB = createDevice(drive, { deviceId: "pqc-dl-B", passphrase, settingsPatch: pqcOpts });

		// 620,000 bytes => 3 OGDV2 chunks (0, 1, 2)
		const payload = makeDeterministicBytes(620_000, 0xcafebabe);
		devA.adapter.seedFile("attachments/pqc-movie.bin", payload, 50_000);

		// Part 1: Interrupted multi-chunk PQC upload failing on chunk 2
		drive.uploadChunkLog = [];
		drive.failUploadOnChunk = {
			remotePath: "attachments/pqc-movie.bin",
			chunkIndex: 2,
			remainingFailures: 1,
		};

		const up1 = await devA.engine.runSync();
		expect(up1.uploaded).toBe(0);
		expect(up1.errors).toHaveLength(1);
		expect(
			drive.uploadChunkLog
				.filter((e) => e.remotePath === "attachments/pqc-movie.bin")
				.map((e) => e.chunkIndex)
		).toEqual([0, 1]);

		const pendingUp = devA.stateStore.getPendingUpload("attachments/pqc-movie.bin");
		expect(pendingUp).toBeDefined();
		expect(pendingUp!.mode).toBe("pqc");
		expect(pendingUp!.pqcHeaderBase64).toBeTruthy();

		// Resume PQC upload from chunk 2 without re-uploading chunks 0 & 1
		drive.uploadChunkLog = [];
		const up2 = await devA.engine.runSync();
		expect(up2.errors).toEqual([]);
		expect(up2.uploaded).toBe(1);
		expect(drive.resumedSessionUris).toContain(pendingUp!.sessionUri);
		expect(drive.uploadChunkLog.map((e) => e.chunkIndex)).toEqual([2]);
		expect(devA.stateStore.getPendingUpload("attachments/pqc-movie.bin")).toBeUndefined();

		// Part 2: Interrupted multi-chunk PQC download failing on chunk 2 -> `.ogdpart` + `pqcHeaderBase64`
		const movieRecord = drive
			.getAllRecords(false)
			.find((r) => r.remotePath === "attachments/pqc-movie.bin")!;
		drive.downloadChunkLog = [];
		drive.failDownloadOnChunk = {
			fileId: movieRecord.id,
			chunkIndex: 2,
			remainingFailures: 1,
			mode: "network",
		};

		const dl1 = await devB.engine.runSync();
		expect(dl1.downloaded).toBe(0);
		expect(dl1.errors).toHaveLength(1);
		expect(
			drive.downloadChunkLog
				.filter((e) => e.fileId === movieRecord.id)
				.map((e) => e.chunkIndex)
		).toEqual([0, 1]);

		const partSize = await devB.adapter.statPart("attachments/pqc-movie.bin");
		expect(partSize).not.toBeNull();
		expect(partSize!).toBeGreaterThan(500_000);
		expect(await devB.adapter.listFiles()).toEqual([]);

		const pendingDl = devB.stateStore.getPendingDownload("attachments/pqc-movie.bin");
		expect(pendingDl).toBeDefined();
		expect(pendingDl!.mode).toBe("pqc");
		expect(pendingDl!.completedChunks).toBe(2);
		expect(pendingDl!.pqcHeaderBase64).toBeTruthy();
		expect(pendingDl!.totalPlaintextSize).toBe(payload.byteLength);

		// Resume PQC download from chunk 2 and verify bit-for-bit plaintext recovery
		drive.downloadChunkLog = [];
		const dl2 = await devB.engine.runSync();
		expect(dl2.errors).toEqual([]);
		expect(dl2.downloaded).toBe(1);
		expect(
			drive.downloadChunkLog
				.filter((e) => e.fileId === movieRecord.id)
				.map((e) => e.chunkIndex)
		).toEqual([2]);
		expect(await devB.adapter.statPart("attachments/pqc-movie.bin")).toBeNull();
		expect(devB.stateStore.getPendingDownload("attachments/pqc-movie.bin")).toBeUndefined();
		expect(
			bytesEqual(devB.adapter.getRawFile("attachments/pqc-movie.bin")!.bytes, payload)
		).toBe(true);
	});

	it("16. full plain -> e2ee -> pqc -> plain live mode migration round-trip", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "three-mode-migration-secret!";

		const devA = createDevice(drive, {
			deviceId: "mig-A",
			passphrase: null,
			settingsPatch: { encryptionMode: "plain", encryptFilenames: false },
		});

		const noteText = "# Migration Note\nFull 3-mode verification.";
		const binData = makeDeterministicBytes(300_000, 0x33445566);
		devA.adapter.seedFile("notes/journey.md", noteText, 10_000);
		devA.adapter.seedFile("assets/blob.bin", binData, 10_000);

		// 1. Plaintext initial sync
		const s1 = await devA.engine.runSync();
		expect(s1.errors).toEqual([]);
		expect(s1.uploaded).toBe(2);
		const rootId = devA.getSettings().remoteRootFolderId;
		expect(drive.getRootAppProperties(rootId).m).toBe("p");
		expect(textDecoder.decode(drive.getRawBytesByRemotePath("notes/journey.md")!)).toBe(noteText);

		// 2. Migrate plain -> e2ee (OGDV1)
		devA.setPassphrase(passphrase);
		const m1 = await devA.engine.migrateEncryptionMode("e2ee", passphrase, undefined, false);
		expect(m1.errors).toEqual([]);
		expect(m1.uploaded).toBe(2);
		expect(drive.getRootAppProperties(rootId).m).toBe("e");
		expect(
			textDecoder.decode(drive.getRawBytesByRemotePath("notes/journey.md")!.slice(0, 6))
		).toBe("OGDV1\0");

		const devCheckE2EE = createDevice(drive, {
			deviceId: "chk-e2ee",
			passphrase,
			settingsPatch: { encryptionMode: "e2ee", encryptFilenames: false },
		});
		await devCheckE2EE.engine.runSync();
		expect(devCheckE2EE.readText("notes/journey.md")).toBe(noteText);
		expect(bytesEqual(devCheckE2EE.adapter.getRawFile("assets/blob.bin")!.bytes, binData)).toBe(
			true
		);

		// 3. Migrate e2ee -> pqc (OGDV2 + encrypted filenames)
		const m2 = await devA.engine.migrateEncryptionMode("pqc", passphrase, undefined, true);
		expect(m2.errors).toEqual([]);
		expect(m2.uploaded).toBe(2);
		expect(devA.getSettings().encryptionMode).toBe("pqc");
		expect(drive.getRootAppProperties(rootId).m).toBe("q");

		const activePqc = drive.getAllRecords(false);
		expect(activePqc.some((r) => r.remotePath === PQC_KEYRING_FILENAME)).toBe(true);
		const pqcUserFiles = activePqc.filter((r) => r.remotePath !== PQC_KEYRING_FILENAME);
		expect(pqcUserFiles).toHaveLength(2);
		for (const rec of pqcUserFiles) {
			expect(rec.remotePath.endsWith(".ogd")).toBe(true);
			expect(rec.appProperties?.m).toBe("q");
			expect(rec.appProperties?.fn).toBe("1");
			expect(textDecoder.decode(drive.getRawBytesById(rec.id)!.slice(0, 6))).toBe("OGDV2\0");
		}

		const devCheckPqc = createDevice(drive, {
			deviceId: "chk-pqc",
			passphrase,
			settingsPatch: { encryptionMode: "pqc", encryptFilenames: true },
		});
		const sumPqc = await devCheckPqc.engine.runSync();
		expect(sumPqc.errors).toEqual([]);
		expect(devCheckPqc.readText("notes/journey.md")).toBe(noteText);
		expect(bytesEqual(devCheckPqc.adapter.getRawFile("assets/blob.bin")!.bytes, binData)).toBe(
			true
		);

		// 4. Migrate pqc -> plain
		const m3 = await devA.engine.migrateEncryptionMode("plain", null, undefined, false);
		expect(m3.errors).toEqual([]);
		expect(m3.uploaded).toBe(2);
		expect(devA.getSettings().encryptionMode).toBe("plain");
		expect(drive.getRootAppProperties(rootId).m).toBe("p");

		const plainUserFiles = drive
			.getAllRecords(false)
			.filter((r) => r.remotePath !== PQC_KEYRING_FILENAME);
		expect(plainUserFiles.map((r) => r.remotePath).sort()).toEqual([
			"assets/blob.bin",
			"notes/journey.md",
		]);
		expect(textDecoder.decode(drive.getRawBytesByRemotePath("notes/journey.md")!)).toBe(noteText);
		expect(bytesEqual(drive.getRawBytesByRemotePath("assets/blob.bin")!, binData)).toBe(true);
	});

	it("17. custom configDir (e.g. .obsidian-mobile) excludes plugin data, legacy plugin folder, and workspace files across sync and migration", async () => {
		const drive = new InMemoryDriveBackend();
		const passphrase = "custom-config-dir-passphrase!";
		const customConfigDir = ".obsidian-mobile";

		const devA = createDevice(drive, {
			deviceId: "custom-cfg-A",
			passphrase,
			configDir: customConfigDir,
		});

		devA.adapter.seedFile("notes/mobile-sync.md", "# Mobile Note", 10_000);
		devA.adapter.seedFile(`${customConfigDir}/app.json`, '{"vimMode":true}', 10_000);
		// Sensitive & workspace files inside custom configDir (must NEVER be uploaded)
		devA.adapter.seedFile(
			`${customConfigDir}/plugins/encrypted-drive-sync/data.json`,
			'{"tokens":"secret"}',
			10_000
		);
		devA.adapter.seedFile(
			`${customConfigDir}/plugins/gdrive-e2ee-sync/data.json`,
			'{"legacy":"secret"}',
			10_000
		);
		devA.adapter.seedFile(`${customConfigDir}/workspace.json`, "{}", 10_000);
		devA.adapter.seedFile(`${customConfigDir}/workspace-mobile.json`, "{}", 10_000);
		devA.adapter.seedFile(
			`${customConfigDir}/plugins/obsidian-local-rest-api/data.json`,
			'{"apiKey":"secret"}',
			10_000
		);

		const sumA = await devA.engine.runSync();
		expect(sumA.errors).toEqual([]);
		expect(sumA.uploaded).toBe(2);
		expect(drive.getAllRecords().map((r) => r.remotePath).sort()).toEqual([
			`${customConfigDir}/app.json`,
			"notes/mobile-sync.md",
		]);

		// Verify live migration also respects custom configDir exclusions
		const mig = await devA.engine.migrateEncryptionMode("plain", null, undefined, false);
		expect(mig.errors).toEqual([]);
		expect(mig.uploaded).toBe(2);
		expect(drive.getAllRecords().map((r) => r.remotePath).sort()).toEqual([
			`${customConfigDir}/app.json`,
			"notes/mobile-sync.md",
		]);

		// Inject excluded files remotely and verify Device B with custom configDir ignores them on download
		const rootId = devA.getSettings().remoteRootFolderId;
		await drive.injectForeignFile({
			rootFolderId: rootId,
			remotePath: `${customConfigDir}/plugins/encrypted-drive-sync/data.json`,
			bytes: textEncoder.encode('{"injected":"secret"}'),
			appProperties: { m: "p", fn: "0" },
		});
		await drive.injectForeignFile({
			rootFolderId: rootId,
			remotePath: `${customConfigDir}/workspace.json`,
			bytes: textEncoder.encode('{"injected":"workspace"}'),
			appProperties: { m: "p", fn: "0" },
		});

		const devB = createDevice(drive, {
			deviceId: "custom-cfg-B",
			passphrase: null,
			configDir: customConfigDir,
			settingsPatch: { encryptionMode: "plain" },
		});
		const sumB = await devB.engine.runSync();
		expect(sumB.errors).toEqual([]);
		expect(sumB.downloaded).toBe(2);
		expect(devB.readText("notes/mobile-sync.md")).toBe("# Mobile Note");
		expect(devB.readText(`${customConfigDir}/app.json`)).toBe('{"vimMode":true}');
		expect(
			devB.adapter.getRawFile(`${customConfigDir}/plugins/encrypted-drive-sync/data.json`)
		).toBeUndefined();
		expect(devB.adapter.getRawFile(`${customConfigDir}/workspace.json`)).toBeUndefined();
	});
});
