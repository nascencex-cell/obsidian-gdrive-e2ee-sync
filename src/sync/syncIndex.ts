import type {
	EncryptionMode,
	PendingLocalRename,
	PersistedSyncState,
	ResumableDownloadState,
	ResumableSessionState,
	SyncIndexEntry,
} from "../types";
import { normalizeVaultPath } from "../utils/pathFilter";

export function createEmptySyncState(): PersistedSyncState {
	return {
		entries: {},
		pendingUploads: {},
		pendingDownloads: {},
		pendingRenames: [],
		lastSyncAt: null,
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isEncryptionMode(value: unknown): value is EncryptionMode {
	return value === "plain" || value === "e2ee" || value === "pqc";
}

function parseSyncIndexEntry(raw: unknown): SyncIndexEntry | null {
	if (!isRecord(raw)) return null;
	if (
		typeof raw.vaultPath !== "string" ||
		typeof raw.remoteFileId !== "string" ||
		typeof raw.remotePath !== "string" ||
		typeof raw.lastSyncedLocalMtime !== "number" ||
		typeof raw.lastSyncedLocalSize !== "number" ||
		typeof raw.lastSyncedPlainSha256 !== "string" ||
		typeof raw.lastSyncedRemoteModifiedTime !== "number" ||
		typeof raw.lastSyncedRemoteMd5 !== "string" ||
		!isEncryptionMode(raw.mode)
	) {
		return null;
	}

	const normalizedPath = normalizeVaultPath(raw.vaultPath);
	if (!normalizedPath) return null;

	const entry: SyncIndexEntry = {
		vaultPath: normalizedPath,
		remoteFileId: raw.remoteFileId,
		remotePath: normalizeVaultPath(raw.remotePath),
		lastSyncedLocalMtime: raw.lastSyncedLocalMtime,
		lastSyncedLocalSize: raw.lastSyncedLocalSize,
		lastSyncedPlainSha256: raw.lastSyncedPlainSha256,
		lastSyncedRemoteModifiedTime: raw.lastSyncedRemoteModifiedTime,
		lastSyncedRemoteMd5: raw.lastSyncedRemoteMd5,
		mode: raw.mode,
	};

	if (
		typeof raw.lastSyncedRemoteRevisionId === "string" &&
		raw.lastSyncedRemoteRevisionId.length > 0
	) {
		entry.lastSyncedRemoteRevisionId = raw.lastSyncedRemoteRevisionId;
	}

	return entry;
}

function parsePendingUpload(raw: unknown): ResumableSessionState | null {
	if (!isRecord(raw)) return null;
	if (
		typeof raw.vaultPath !== "string" ||
		typeof raw.sessionUri !== "string" ||
		typeof raw.localMtime !== "number" ||
		typeof raw.localSize !== "number" ||
		typeof raw.encodedTotalSize !== "number" ||
		typeof raw.chunkSizeBytes !== "number" ||
		!isEncryptionMode(raw.mode) ||
		typeof raw.createdAt !== "number"
	) {
		return null;
	}

	const normalizedPath = normalizeVaultPath(raw.vaultPath);
	if (!normalizedPath) return null;

	const parsed: ResumableSessionState = {
		vaultPath: normalizedPath,
		sessionUri: raw.sessionUri,
		localMtime: raw.localMtime,
		localSize: raw.localSize,
		encodedTotalSize: raw.encodedTotalSize,
		chunkSizeBytes: raw.chunkSizeBytes,
		mode: raw.mode,
		createdAt: raw.createdAt,
	};

	if (typeof raw.fileSaltBase64 === "string" && raw.fileSaltBase64.length > 0) {
		parsed.fileSaltBase64 = raw.fileSaltBase64;
	}
	if (typeof raw.ivPrefixBase64 === "string" && raw.ivPrefixBase64.length > 0) {
		parsed.ivPrefixBase64 = raw.ivPrefixBase64;
	}
	if (typeof raw.pqcHeaderBase64 === "string" && raw.pqcHeaderBase64.length > 0) {
		parsed.pqcHeaderBase64 = raw.pqcHeaderBase64;
	}

	return parsed;
}

function parsePendingDownload(raw: unknown): ResumableDownloadState | null {
	if (!isRecord(raw)) return null;
	if (
		typeof raw.vaultPath !== "string" ||
		typeof raw.remoteFileId !== "string" ||
		typeof raw.remoteModifiedTime !== "number" ||
		typeof raw.remoteMd5 !== "string" ||
		typeof raw.remoteSize !== "number" ||
		typeof raw.chunkSizeBytes !== "number" ||
		!isEncryptionMode(raw.mode) ||
		typeof raw.completedChunks !== "number" ||
		typeof raw.writtenPlaintextBytes !== "number" ||
		typeof raw.updatedAt !== "number"
	) {
		return null;
	}

	const normalizedPath = normalizeVaultPath(raw.vaultPath);
	if (!normalizedPath) return null;

	const parsed: ResumableDownloadState = {
		vaultPath: normalizedPath,
		remoteFileId: raw.remoteFileId,
		remoteModifiedTime: raw.remoteModifiedTime,
		remoteMd5: raw.remoteMd5,
		remoteSize: raw.remoteSize,
		chunkSizeBytes: raw.chunkSizeBytes,
		mode: raw.mode,
		completedChunks: raw.completedChunks,
		writtenPlaintextBytes: raw.writtenPlaintextBytes,
		updatedAt: raw.updatedAt,
	};

	if (typeof raw.fileSaltBase64 === "string" && raw.fileSaltBase64.length > 0) {
		parsed.fileSaltBase64 = raw.fileSaltBase64;
	}
	if (typeof raw.ivPrefixBase64 === "string" && raw.ivPrefixBase64.length > 0) {
		parsed.ivPrefixBase64 = raw.ivPrefixBase64;
	}
	if (typeof raw.pqcHeaderBase64 === "string" && raw.pqcHeaderBase64.length > 0) {
		parsed.pqcHeaderBase64 = raw.pqcHeaderBase64;
	}
	if (
		typeof raw.totalPlaintextSize === "number" &&
		Number.isFinite(raw.totalPlaintextSize) &&
		raw.totalPlaintextSize >= 0
	) {
		parsed.totalPlaintextSize = raw.totalPlaintextSize;
	}

	return parsed;
}

function parsePendingRename(raw: unknown): PendingLocalRename | null {
	if (!isRecord(raw)) return null;
	if (
		typeof raw.oldPath !== "string" ||
		typeof raw.newPath !== "string" ||
		typeof raw.timestamp !== "number" ||
		!Number.isFinite(raw.timestamp)
	) {
		return null;
	}

	const oldPath = normalizeVaultPath(raw.oldPath);
	const newPath = normalizeVaultPath(raw.newPath);
	if (!oldPath || !newPath || oldPath === newPath) {
		return null;
	}

	return {
		oldPath,
		newPath,
		timestamp: raw.timestamp,
	};
}

export class SyncStateStore {
	private readonly entries = new Map<string, SyncIndexEntry>();
	private readonly pendingUploads = new Map<string, ResumableSessionState>();
	private readonly pendingDownloads = new Map<string, ResumableDownloadState>();
	private readonly pendingRenames: PendingLocalRename[] = [];
	private lastSyncAt: number | null = null;

	constructor(initial?: PersistedSyncState) {
		if (!initial) return;

		if (initial.entries && typeof initial.entries === "object") {
			for (const entry of Object.values(initial.entries)) {
				const parsed = parseSyncIndexEntry(entry);
				if (parsed) {
					this.entries.set(parsed.vaultPath, parsed);
				}
			}
		}

		if (initial.pendingUploads && typeof initial.pendingUploads === "object") {
			for (const session of Object.values(initial.pendingUploads)) {
				const parsed = parsePendingUpload(session);
				if (parsed) {
					this.pendingUploads.set(parsed.vaultPath, parsed);
				}
			}
		}

		if (initial.pendingDownloads && typeof initial.pendingDownloads === "object") {
			for (const dl of Object.values(initial.pendingDownloads)) {
				const parsed = parsePendingDownload(dl);
				if (parsed) {
					this.pendingDownloads.set(parsed.vaultPath, parsed);
				}
			}
		}

		if (Array.isArray(initial.pendingRenames)) {
			for (const item of initial.pendingRenames) {
				const parsed = parsePendingRename(item);
				if (parsed) {
					this.recordLocalRename(parsed.oldPath, parsed.newPath, parsed.timestamp);
				}
			}
		}

		if (typeof initial.lastSyncAt === "number" && Number.isFinite(initial.lastSyncAt)) {
			this.lastSyncAt = initial.lastSyncAt;
		} else {
			this.lastSyncAt = null;
		}
	}

	getEntry(vaultPath: string): SyncIndexEntry | undefined {
		const key = normalizeVaultPath(vaultPath);
		const existing = this.entries.get(key);
		return existing ? { ...existing } : undefined;
	}

	setEntry(entry: SyncIndexEntry): void {
		const key = normalizeVaultPath(entry.vaultPath);
		if (!key) return;
		const copy: SyncIndexEntry = {
			...entry,
			vaultPath: key,
			remotePath: normalizeVaultPath(entry.remotePath),
		};
		if (!copy.lastSyncedRemoteRevisionId) {
			delete copy.lastSyncedRemoteRevisionId;
		}
		this.entries.set(key, copy);
	}

	removeEntry(vaultPath: string): void {
		const key = normalizeVaultPath(vaultPath);
		this.entries.delete(key);
	}

	getAllEntries(): SyncIndexEntry[] {
		const result: SyncIndexEntry[] = [];
		for (const entry of this.entries.values()) {
			result.push({ ...entry });
		}
		return result;
	}

	getPendingUpload(vaultPath: string): ResumableSessionState | undefined {
		const key = normalizeVaultPath(vaultPath);
		const existing = this.pendingUploads.get(key);
		return existing ? { ...existing } : undefined;
	}

	setPendingUpload(session: ResumableSessionState): void {
		const key = normalizeVaultPath(session.vaultPath);
		if (!key) return;
		this.pendingUploads.set(key, {
			...session,
			vaultPath: key,
		});
	}

	clearPendingUpload(vaultPath: string): void {
		const key = normalizeVaultPath(vaultPath);
		this.pendingUploads.delete(key);
	}

	clearAllPendingUploads(): void {
		this.pendingUploads.clear();
	}

	getPendingDownload(vaultPath: string): ResumableDownloadState | undefined {
		const key = normalizeVaultPath(vaultPath);
		const existing = this.pendingDownloads.get(key);
		return existing ? { ...existing } : undefined;
	}

	setPendingDownload(state: ResumableDownloadState): void {
		const key = normalizeVaultPath(state.vaultPath);
		if (!key) return;
		this.pendingDownloads.set(key, {
			...state,
			vaultPath: key,
		});
	}

	clearPendingDownload(vaultPath: string): void {
		const key = normalizeVaultPath(vaultPath);
		this.pendingDownloads.delete(key);
	}

	clearAllPendingDownloads(): void {
		this.pendingDownloads.clear();
	}

	getAllPendingDownloads(): ResumableDownloadState[] {
		const result: ResumableDownloadState[] = [];
		for (const state of this.pendingDownloads.values()) {
			result.push({ ...state });
		}
		return result;
	}

	/**
	 * Records a local file rename, collapsing chains (A->B + B->C => A->C)
	 * and dropping identity round-trips (A->B + B->A => removed).
	 */
	recordLocalRename(
		oldPath: string,
		newPath: string,
		timestamp: number = Date.now()
	): void {
		const oldNorm = normalizeVaultPath(oldPath);
		const newNorm = normalizeVaultPath(newPath);
		if (!oldNorm || !newNorm || oldNorm === newNorm) {
			return;
		}

		// Remove any stale rename already targeting newNorm (unless it is the chain head we are extending)
		const chainIdx = this.pendingRenames.findIndex((r) => r.newPath === oldNorm);
		if (chainIdx >= 0) {
			const chain = this.pendingRenames[chainIdx];
			if (chain.oldPath === newNorm) {
				// A -> B followed by B -> A cancels out completely
				this.pendingRenames.splice(chainIdx, 1);
				return;
			}

			// Remove any other entry currently pointing to newNorm so destinations stay unique
			for (let i = this.pendingRenames.length - 1; i >= 0; i--) {
				if (i !== chainIdx && this.pendingRenames[i].newPath === newNorm) {
					this.pendingRenames.splice(i, 1);
				}
			}

			const updatedIdx = this.pendingRenames.indexOf(chain);
			if (updatedIdx >= 0) {
				this.pendingRenames[updatedIdx] = {
					oldPath: chain.oldPath,
					newPath: newNorm,
					timestamp,
				};
			}
			return;
		}

		// Replace any duplicate source or target entries
		for (let i = this.pendingRenames.length - 1; i >= 0; i--) {
			if (
				this.pendingRenames[i].oldPath === oldNorm ||
				this.pendingRenames[i].newPath === newNorm
			) {
				this.pendingRenames.splice(i, 1);
			}
		}

		this.pendingRenames.push({
			oldPath: oldNorm,
			newPath: newNorm,
			timestamp,
		});
	}

	getPendingRenames(): PendingLocalRename[] {
		return this.pendingRenames.map((r) => ({ ...r }));
	}

	removePendingRename(oldPath: string, newPath?: string): void {
		const oldNorm = normalizeVaultPath(oldPath);
		const newNorm = newPath !== undefined ? normalizeVaultPath(newPath) : undefined;
		for (let i = this.pendingRenames.length - 1; i >= 0; i--) {
			const item = this.pendingRenames[i];
			if (
				item.oldPath === oldNorm &&
				(newNorm === undefined || item.newPath === newNorm)
			) {
				this.pendingRenames.splice(i, 1);
			}
		}
	}

	clearPendingRenames(): void {
		this.pendingRenames.length = 0;
	}

	setLastSyncAt(ts: number): void {
		this.lastSyncAt = ts;
	}

	getLastSyncAt(): number | null {
		return this.lastSyncAt;
	}

	clearAllEntries(): void {
		this.entries.clear();
	}

	toJSON(): PersistedSyncState {
		const entries: Record<string, SyncIndexEntry> = {};
		for (const [key, entry] of this.entries.entries()) {
			entries[key] = { ...entry };
		}

		const pendingUploads: Record<string, ResumableSessionState> = {};
		for (const [key, session] of this.pendingUploads.entries()) {
			pendingUploads[key] = { ...session };
		}

		const pendingDownloads: Record<string, ResumableDownloadState> = {};
		for (const [key, dl] of this.pendingDownloads.entries()) {
			pendingDownloads[key] = { ...dl };
		}

		return {
			entries,
			pendingUploads,
			pendingDownloads,
			pendingRenames: this.pendingRenames.map((r) => ({ ...r })),
			lastSyncAt: this.lastSyncAt,
		};
	}

	static fromJSON(raw: unknown): SyncStateStore {
		if (!isRecord(raw)) {
			return new SyncStateStore(createEmptySyncState());
		}

		const entries: Record<string, SyncIndexEntry> = {};
		if (isRecord(raw.entries)) {
			for (const value of Object.values(raw.entries)) {
				const parsed = parseSyncIndexEntry(value);
				if (parsed) {
					entries[parsed.vaultPath] = parsed;
				}
			}
		}

		const pendingUploads: Record<string, ResumableSessionState> = {};
		if (isRecord(raw.pendingUploads)) {
			for (const value of Object.values(raw.pendingUploads)) {
				const parsed = parsePendingUpload(value);
				if (parsed) {
					pendingUploads[parsed.vaultPath] = parsed;
				}
			}
		}

		const pendingDownloads: Record<string, ResumableDownloadState> = {};
		if (isRecord(raw.pendingDownloads)) {
			for (const value of Object.values(raw.pendingDownloads)) {
				const parsed = parsePendingDownload(value);
				if (parsed) {
					pendingDownloads[parsed.vaultPath] = parsed;
				}
			}
		}

		const pendingRenames: PendingLocalRename[] = [];
		if (Array.isArray(raw.pendingRenames)) {
			for (const value of raw.pendingRenames) {
				const parsed = parsePendingRename(value);
				if (parsed) {
					pendingRenames.push(parsed);
				}
			}
		}

		const lastSyncAt =
			typeof raw.lastSyncAt === "number" && Number.isFinite(raw.lastSyncAt)
				? raw.lastSyncAt
				: null;

		return new SyncStateStore({
			entries,
			pendingUploads,
			pendingDownloads,
			pendingRenames,
			lastSyncAt,
		});
	}
}
