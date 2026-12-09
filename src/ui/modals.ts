import { App, Modal, Notice, Setting } from "obsidian";
import { DeviceCodePrompt, EncryptionMode, SyncRunSummary } from "../types";

export interface PassphrasePromptOptions {
	title?: string;
	description?: string;
	defaultRemember?: boolean;
	confirmPassphrase?: boolean;
	submitLabel?: string;
	onSubmit: (result: PassphrasePromptResult) => void;
	onCancel?: () => void;
}

export interface PassphrasePromptResult {
	passphrase: string;
	remember: boolean;
}

export interface ModeMigrationRequest {
	targetMode: EncryptionMode;
	passphrase: string | null;
	targetEncryptFilenames: boolean;
}

export interface ConfirmModeMigrationOptions {
	currentMode: EncryptionMode;
	currentEncryptFilenames: boolean;
	hasExistingPassphrase: boolean;
	onConfirm: (request: ModeMigrationRequest) => void;
}

export interface RotatePassphraseResult {
	oldPassphrase: string;
	newPassphrase: string;
	remember: boolean;
}

export interface RotatePassphraseModalOptions {
	defaultRemember?: boolean;
	onConfirm: (result: RotatePassphraseResult) => void;
}

function formatDuration(startedAt: number, finishedAt: number): string {
	const ms = Math.max(0, finishedAt - startedAt);
	if (ms < 1000) {
		return `${ms} ms`;
	}
	const seconds = ms / 1000;
	if (seconds < 60) {
		return `${seconds.toFixed(1)} s`;
	}
	const mins = Math.floor(seconds / 60);
	const remSec = Math.round(seconds % 60);
	return `${mins}m ${remSec}s`;
}

function isEncryptedMode(mode: EncryptionMode): boolean {
	return mode === "pqc" || mode === "e2ee";
}

function describeEncryptionMode(mode: EncryptionMode): string {
	switch (mode) {
		case "pqc":
			return "Post-quantum hybrid (ML-KEM-1024 + X25519 + AES-256-GCM)";
		case "e2ee":
			return "Classic end-to-end encrypted (AES-256-GCM)";
		case "plain":
			return "Plaintext (readable in Google Drive)";
	}
}

export class DeviceCodeAuthModal extends Modal {
	private readonly prompt: DeviceCodePrompt;
	private readonly onCancelCallback: () => void;
	private statusEl: HTMLElement | null = null;
	private completed = false;
	private cancelInvoked = false;

	constructor(app: App, prompt: DeviceCodePrompt, onCancel: () => void) {
		super(app);
		this.prompt = prompt;
		this.onCancelCallback = onCancel;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText("Sign in to Google Drive");

		contentEl.createEl("p", {
			text: "Open the Google verification page in any browser and enter this one-time code to authorize your device.",
		});

		const codeBox = contentEl.createDiv({ cls: "gdrive-e2ee-device-code-box" });
		codeBox.createEl("code", {
			cls: "gdrive-e2ee-device-code-value",
			text: this.prompt.userCode,
		});
		const copyBtn = codeBox.createEl("button", { text: "Copy code" });
		copyBtn.addEventListener("click", () => {
			void this.copyUserCode();
		});

		const linkRow = contentEl.createDiv({ cls: "gdrive-e2ee-callout" });
		linkRow.createSpan({ text: "Verification page: " });
		const linkEl = linkRow.createEl("a", {
			text: this.prompt.verificationUrl,
			href: this.prompt.verificationUrl,
		});
		linkEl.setAttr("target", "_blank");
		linkEl.setAttr("rel", "noopener noreferrer");

		this.statusEl = contentEl.createEl("p", {
			cls: "gdrive-e2ee-callout",
			text: "Waiting for approval in your browser...",
		});

		const actionsEl = contentEl.createDiv({ cls: "gdrive-e2ee-modal-actions" });
		const cancelBtn = actionsEl.createEl("button", { text: "Cancel" });
		cancelBtn.addEventListener("click", () => {
			this.triggerCancel();
			this.close();
		});
		const openBtn = actionsEl.createEl("button", {
			text: "Open verification page",
			cls: "mod-cta",
		});
		openBtn.addEventListener("click", () => {
			window.open(this.prompt.verificationUrl);
		});
	}

	setStatus(message: string): void {
		if (this.statusEl) {
			this.statusEl.setText(message);
		}
	}

	markCompleted(): void {
		this.completed = true;
	}

	private async copyUserCode(): Promise<void> {
		try {
			await navigator.clipboard.writeText(this.prompt.userCode);
			new Notice("Verification code copied to clipboard.");
		} catch {
			new Notice("Could not access clipboard. Copy the code manually.");
		}
	}

	private triggerCancel(): void {
		if (!this.completed && !this.cancelInvoked) {
			this.cancelInvoked = true;
			this.onCancelCallback();
		}
	}

	onClose(): void {
		this.triggerCancel();
		this.contentEl.empty();
	}
}

export class ManualAuthCodeModal extends Modal {
	private readonly authUrl: string;
	private readonly onSubmitCallback: (input: string) => void;
	private readonly onCancelCallback?: () => void;
	private inputValue = "";
	private errorEl: HTMLElement | null = null;
	private submitted = false;
	private completedExternally = false;

	constructor(
		app: App,
		authUrl: string,
		onSubmit: (input: string) => void,
		onCancel?: () => void
	) {
		super(app);
		this.authUrl = authUrl;
		this.onSubmitCallback = onSubmit;
		this.onCancelCallback = onCancel;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText("Complete Google Drive sign-in");

		contentEl.createEl("p", {
			text: "1. Open the Google sign-in link in your browser and approve access. 2. Copy the final redirected address (even if the browser displays a localhost connection error) or the authorization code, then paste it below.",
		});

		new Setting(contentEl)
			.setName("Authorization link")
			.setDesc("Open or copy the Google OAuth URL if your browser did not open automatically.")
			.addButton((btn) =>
				btn.setButtonText("Copy sign-in URL").onClick(() => {
					void this.copyAuthUrl();
				})
			)
			.addButton((btn) =>
				btn.setButtonText("Open sign-in page").onClick(() => {
					window.open(this.authUrl);
				})
			);

		new Setting(contentEl)
			.setName("Redirected URL or code")
			.setDesc("Paste the full callback URL or the authorization code parameter.")
			.addText((text) => {
				text.setPlaceholder("http://127.0.0.1:.../callback?code=...");
				text.inputEl.addClass("ogd-full-width-input");
				text.onChange((val) => {
					this.inputValue = val;
					this.setError("");
				});
				text.inputEl.addEventListener("keydown", (ev: KeyboardEvent) => {
					if (ev.key === "Enter") {
						ev.preventDefault();
						this.handleSubmit();
					}
				});
			});

		this.errorEl = contentEl.createDiv({ cls: "gdrive-e2ee-callout is-warning" });
		this.errorEl.hide();

		new Setting(contentEl)
			.addButton((btn) =>
				btn
					.setButtonText("Complete sign-in")
					.setCta()
					.onClick(() => {
						this.handleSubmit();
					})
			)
			.addButton((btn) =>
				btn.setButtonText("Cancel").onClick(() => {
					this.close();
				})
			);
	}

	private async copyAuthUrl(): Promise<void> {
		try {
			await navigator.clipboard.writeText(this.authUrl);
			new Notice("Sign-in URL copied to clipboard.");
		} catch {
			new Notice("Could not copy URL to clipboard.");
		}
	}

	markCompletedAndClose(): void {
		this.completedExternally = true;
		this.close();
	}

	private setError(message: string): void {
		if (this.errorEl) {
			this.errorEl.setText(message);
			if (message) {
				this.errorEl.show();
			} else {
				this.errorEl.hide();
			}
		}
	}

	private handleSubmit(): void {
		const trimmed = this.inputValue.trim();
		if (!trimmed) {
			this.setError("Paste the redirected callback URL or authorization code first.");
			return;
		}
		this.submitted = true;
		this.close();
		this.onSubmitCallback(trimmed);
	}

	onClose(): void {
		if (!this.submitted && !this.completedExternally && this.onCancelCallback) {
			this.onCancelCallback();
		}
		this.inputValue = "";
		this.contentEl.empty();
	}
}

export class PassphrasePromptModal extends Modal {
	private readonly options: PassphrasePromptOptions;
	private passphrase = "";
	private confirmValue = "";
	private remember: boolean;
	private errorEl: HTMLElement | null = null;
	private passphraseInputEl: HTMLInputElement | null = null;
	private confirmInputEl: HTMLInputElement | null = null;
	private submitted = false;

	constructor(app: App, options: PassphrasePromptOptions) {
		super(app);
		this.options = options;
		this.remember = options.defaultRemember ?? false;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText(this.options.title ?? "Enter encryption passphrase");

		contentEl.createEl("p", {
			text:
				this.options.description ??
				"Enter your vault encryption passphrase to unlock end-to-end encrypted Google Drive sync.",
		});

		new Setting(contentEl)
			.setName("Passphrase")
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("Enter vault passphrase");
				this.passphraseInputEl = text.inputEl;
				text.onChange((val) => {
					this.passphrase = val;
					this.setError("");
				});
				text.inputEl.addEventListener("keydown", (ev: KeyboardEvent) => {
					if (ev.key === "Enter" && !this.options.confirmPassphrase) {
						ev.preventDefault();
						this.handleSubmit();
					}
				});
			});

		if (this.options.confirmPassphrase) {
			new Setting(contentEl)
				.setName("Confirm passphrase")
				.addText((text) => {
					text.inputEl.type = "password";
					text.inputEl.autocomplete = "off";
					text.setPlaceholder("Re-enter vault passphrase");
					this.confirmInputEl = text.inputEl;
					text.onChange((val) => {
						this.confirmValue = val;
						this.setError("");
					});
					text.inputEl.addEventListener("keydown", (ev: KeyboardEvent) => {
						if (ev.key === "Enter") {
							ev.preventDefault();
							this.handleSubmit();
						}
					});
				});
		}

		new Setting(contentEl)
			.setName("Remember on this device")
			.setDesc(
				"Stores the passphrase in local plugin settings (excluded from sync). Leave off to prompt each session."
			)
			.addToggle((toggle) =>
				toggle.setValue(this.remember).onChange((val) => {
					this.remember = val;
				})
			);

		this.errorEl = contentEl.createDiv({ cls: "gdrive-e2ee-callout is-warning" });
		this.errorEl.hide();

		new Setting(contentEl)
			.addButton((btn) =>
				btn
					.setButtonText(this.options.submitLabel ?? "Unlock")
					.setCta()
					.onClick(() => {
						this.handleSubmit();
					})
			)
			.addButton((btn) =>
				btn.setButtonText("Cancel").onClick(() => {
					this.close();
				})
			);

		if (this.passphraseInputEl) {
			this.passphraseInputEl.focus();
		}
	}

	private setError(message: string): void {
		if (this.errorEl) {
			this.errorEl.setText(message);
			if (message) {
				this.errorEl.show();
			} else {
				this.errorEl.hide();
			}
		}
	}

	private handleSubmit(): void {
		if (!this.passphrase) {
			this.setError("Passphrase cannot be empty.");
			return;
		}
		if (this.options.confirmPassphrase && this.passphrase !== this.confirmValue) {
			this.setError("Passphrases do not match.");
			return;
		}
		const result: PassphrasePromptResult = {
			passphrase: this.passphrase,
			remember: this.remember,
		};
		this.submitted = true;
		this.close();
		this.options.onSubmit(result);
	}

	onClose(): void {
		if (this.passphraseInputEl) {
			this.passphraseInputEl.value = "";
		}
		if (this.confirmInputEl) {
			this.confirmInputEl.value = "";
		}
		this.passphrase = "";
		this.confirmValue = "";
		if (!this.submitted && this.options.onCancel) {
			this.options.onCancel();
		}
		this.contentEl.empty();
	}
}

export class ConfirmModeMigrationModal extends Modal {
	private readonly options: ConfirmModeMigrationOptions;
	private targetMode: EncryptionMode;
	private targetEncryptFilenames: boolean;
	private passphrase = "";
	private confirmPassphrase = "";
	private e2eeContainerEl: HTMLElement | null = null;
	private errorEl: HTMLElement | null = null;
	private passphraseInputEl: HTMLInputElement | null = null;
	private confirmInputEl: HTMLInputElement | null = null;

	constructor(app: App, options: ConfirmModeMigrationOptions) {
		super(app);
		this.options = options;
		this.targetMode = options.currentMode === "pqc" ? "plain" : "pqc";
		this.targetEncryptFilenames = isEncryptedMode(this.targetMode)
			? options.currentEncryptFilenames
			: false;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText("Switch or migrate encryption mode");

		contentEl.createEl("p", {
			text: `Current mode: ${describeEncryptionMode(this.options.currentMode)}${
				isEncryptedMode(this.options.currentMode)
					? this.options.currentEncryptFilenames
						? " with encrypted filenames"
						: " with readable filenames"
					: ""
			}.`,
		});

		contentEl.createEl("p", {
			text: "Migrating re-uploads every local non-excluded file in this vault to Google Drive using the target format and updates the remote vault metadata. Sync this device first so your local vault has the latest changes, and switch your other devices to the matching mode afterward.",
		});

		new Setting(contentEl)
			.setName("Target storage mode")
			.setDesc(
				"Choose whether remote files on Google Drive use post-quantum hybrid encryption, classic E2EE, or plaintext."
			)
			.addDropdown((dd) =>
				dd
					.addOption(
						"pqc",
						"Post-quantum hybrid (ML-KEM-1024 + X25519 + AES-256-GCM)"
					)
					.addOption("e2ee", "Classic end-to-end encrypted (AES-256-GCM)")
					.addOption("plain", "Plaintext (readable in Google Drive)")
					.setValue(this.targetMode)
					.onChange((val) => {
						this.targetMode =
							val === "plain" ? "plain" : val === "e2ee" ? "e2ee" : "pqc";
						if (!isEncryptedMode(this.targetMode)) {
							this.targetEncryptFilenames = false;
						}
						this.setError("");
						this.renderE2eeOptions();
					})
			);

		this.e2eeContainerEl = contentEl.createDiv();
		this.renderE2eeOptions();

		this.errorEl = contentEl.createDiv({ cls: "gdrive-e2ee-callout is-warning" });
		this.errorEl.hide();

		new Setting(contentEl)
			.addButton((btn) =>
				btn
					.setButtonText("Start migration")
					.setDestructive()
					.onClick(() => {
						this.handleConfirm();
					})
			)
			.addButton((btn) =>
				btn.setButtonText("Cancel").onClick(() => {
					this.close();
				})
			);
	}

	private renderE2eeOptions(): void {
		if (!this.e2eeContainerEl) {
			return;
		}
		this.e2eeContainerEl.empty();
		this.passphraseInputEl = null;
		this.confirmInputEl = null;

		if (!isEncryptedMode(this.targetMode)) {
			this.e2eeContainerEl.createEl("p", {
				cls: "gdrive-e2ee-callout is-warning",
				text: "Plaintext mode uploads unencrypted files to Google Drive so you can view or edit them directly in Google Drive web and mobile apps.",
			});
			return;
		}

		if (this.targetMode === "pqc") {
			this.e2eeContainerEl.createEl("p", {
				cls: "gdrive-e2ee-callout",
				text: "Post-quantum hybrid mode (OGDV2) creates or reuses .ogd-keyring.json protected by Argon2id, encrypts every file with ML-KEM-1024 + X25519 + AES-256-GCM, and enables zero-upload passphrase rotation later.",
			});
		}

		new Setting(this.e2eeContainerEl)
			.setName("Encrypt filenames on Google Drive")
			.setDesc(
				"Hides folder and file names on Google Drive using deterministic encrypted .ogd names."
			)
			.addToggle((toggle) =>
				toggle.setValue(this.targetEncryptFilenames).onChange((val) => {
					this.targetEncryptFilenames = val;
					this.setError("");
				})
			);

		const passDesc = this.options.hasExistingPassphrase
			? "Leave blank to keep your current session passphrase, or enter a new passphrase."
			: "Choose a strong passphrase. You will need this exact passphrase on every device.";

		new Setting(this.e2eeContainerEl)
			.setName("Encryption passphrase")
			.setDesc(passDesc)
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder(
					this.options.hasExistingPassphrase
						? "Leave blank to reuse current passphrase"
						: "Enter passphrase"
				);
				this.passphraseInputEl = text.inputEl;
				text.onChange((val) => {
					this.passphrase = val;
					this.setError("");
				});
			});

		new Setting(this.e2eeContainerEl)
			.setName("Confirm passphrase")
			.setDesc("Required when entering a new passphrase.")
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("Re-enter passphrase");
				this.confirmInputEl = text.inputEl;
				text.onChange((val) => {
					this.confirmPassphrase = val;
					this.setError("");
				});
			});
	}

	private setError(message: string): void {
		if (this.errorEl) {
			this.errorEl.setText(message);
			if (message) {
				this.errorEl.show();
			} else {
				this.errorEl.hide();
			}
		}
	}

	private handleConfirm(): void {
		const targetEncrypted = isEncryptedMode(this.targetMode);
		const isSameConfig =
			this.targetMode === this.options.currentMode &&
			(!targetEncrypted ||
				this.targetEncryptFilenames === this.options.currentEncryptFilenames) &&
			!this.passphrase;

		if (isSameConfig) {
			this.setError(
				"Select a different storage mode, toggle filename encryption, or enter a new passphrase to migrate."
			);
			return;
		}

		if (targetEncrypted) {
			if (!this.passphrase && !this.options.hasExistingPassphrase) {
				this.setError("An encryption passphrase is required for encrypted modes.");
				return;
			}
			if (this.passphrase && this.passphrase !== this.confirmPassphrase) {
				this.setError("Passphrases do not match.");
				return;
			}
		}

		const request: ModeMigrationRequest = {
			targetMode: this.targetMode,
			passphrase: targetEncrypted ? this.passphrase || null : null,
			targetEncryptFilenames: targetEncrypted ? this.targetEncryptFilenames : false,
		};
		this.close();
		this.options.onConfirm(request);
	}

	onClose(): void {
		if (this.passphraseInputEl) {
			this.passphraseInputEl.value = "";
		}
		if (this.confirmInputEl) {
			this.confirmInputEl.value = "";
		}
		this.passphrase = "";
		this.confirmPassphrase = "";
		this.contentEl.empty();
	}
}

export class RotatePassphraseModal extends Modal {
	private readonly options: RotatePassphraseModalOptions;
	private oldPassphrase = "";
	private newPassphrase = "";
	private confirmNewPassphrase = "";
	private remember: boolean;
	private errorEl: HTMLElement | null = null;
	private oldInputEl: HTMLInputElement | null = null;
	private newInputEl: HTMLInputElement | null = null;
	private confirmInputEl: HTMLInputElement | null = null;

	constructor(app: App, options: RotatePassphraseModalOptions) {
		super(app);
		this.options = options;
		this.remember = options.defaultRemember ?? false;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText("Rotate post-quantum encryption passphrase");

		contentEl.createEl("p", {
			text: "Re-wraps only .ogd-keyring.json on Google Drive under a new Argon2id passphrase. None of your encrypted notes or attachments need to be re-uploaded.",
		});

		new Setting(contentEl)
			.setName("Current passphrase")
			.setDesc("Enter your existing vault passphrase to unlock the remote keyring.")
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("Current passphrase");
				this.oldInputEl = text.inputEl;
				text.onChange((val) => {
					this.oldPassphrase = val;
					this.setError("");
				});
			});

		new Setting(contentEl)
			.setName("New passphrase")
			.setDesc("Choose a strong new passphrase. Other devices will need it on their next sync.")
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("New passphrase");
				this.newInputEl = text.inputEl;
				text.onChange((val) => {
					this.newPassphrase = val;
					this.setError("");
				});
			});

		new Setting(contentEl)
			.setName("Confirm new passphrase")
			.addText((text) => {
				text.inputEl.type = "password";
				text.inputEl.autocomplete = "off";
				text.setPlaceholder("Re-enter new passphrase");
				this.confirmInputEl = text.inputEl;
				text.onChange((val) => {
					this.confirmNewPassphrase = val;
					this.setError("");
				});
				text.inputEl.addEventListener("keydown", (ev: KeyboardEvent) => {
					if (ev.key === "Enter") {
						ev.preventDefault();
						this.handleConfirm();
					}
				});
			});

		new Setting(contentEl)
			.setName("Remember new passphrase on this device")
			.setDesc(
				"Stores the rotated passphrase in local plugin settings (excluded from sync)."
			)
			.addToggle((toggle) =>
				toggle.setValue(this.remember).onChange((val) => {
					this.remember = val;
				})
			);

		this.errorEl = contentEl.createDiv({ cls: "gdrive-e2ee-callout is-warning" });
		this.errorEl.hide();

		new Setting(contentEl)
			.addButton((btn) =>
				btn
					.setButtonText("Rotate passphrase")
					.setCta()
					.onClick(() => {
						this.handleConfirm();
					})
			)
			.addButton((btn) =>
				btn.setButtonText("Cancel").onClick(() => {
					this.close();
				})
			);

		if (this.oldInputEl) {
			this.oldInputEl.focus();
		}
	}

	private setError(message: string): void {
		if (this.errorEl) {
			this.errorEl.setText(message);
			if (message) {
				this.errorEl.show();
			} else {
				this.errorEl.hide();
			}
		}
	}

	private handleConfirm(): void {
		if (!this.oldPassphrase) {
			this.setError("Enter your current passphrase.");
			return;
		}
		if (!this.newPassphrase) {
			this.setError("New passphrase cannot be empty.");
			return;
		}
		if (this.newPassphrase === this.oldPassphrase) {
			this.setError("New passphrase must differ from the current passphrase.");
			return;
		}
		if (this.newPassphrase !== this.confirmNewPassphrase) {
			this.setError("New passphrases do not match.");
			return;
		}

		const result: RotatePassphraseResult = {
			oldPassphrase: this.oldPassphrase,
			newPassphrase: this.newPassphrase,
			remember: this.remember,
		};
		this.close();
		this.options.onConfirm(result);
	}

	onClose(): void {
		if (this.oldInputEl) {
			this.oldInputEl.value = "";
		}
		if (this.newInputEl) {
			this.newInputEl.value = "";
		}
		if (this.confirmInputEl) {
			this.confirmInputEl.value = "";
		}
		this.oldPassphrase = "";
		this.newPassphrase = "";
		this.confirmNewPassphrase = "";
		this.contentEl.empty();
	}
}

export class SyncSummaryModal extends Modal {
	private readonly summary: SyncRunSummary;

	constructor(app: App, summary: SyncRunSummary) {
		super(app);
		this.summary = summary;
	}

	onOpen(): void {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("ogd-modal");
		this.titleEl.setText("Sync summary");

		const finishedDate = new Date(this.summary.finishedAt);
		contentEl.createEl("p", {
			cls: "ogd-summary-meta",
			text: `Completed at ${finishedDate.toLocaleString()} (${formatDuration(
				this.summary.startedAt,
				this.summary.finishedAt
			)})`,
		});

		const grid = contentEl.createDiv({ cls: "gdrive-e2ee-summary-grid" });
		const stats: ReadonlyArray<{ label: string; value: number }> = [
			{ label: "Uploaded", value: this.summary.uploaded },
			{ label: "Downloaded", value: this.summary.downloaded },
			{
				label: "Renamed",
				value: this.summary.renamedLocal + this.summary.renamedRemote,
			},
			{ label: "Deleted locally", value: this.summary.deletedLocal },
			{ label: "Deleted remotely", value: this.summary.deletedRemote },
			{ label: "Conflicts preserved", value: this.summary.conflicts.length },
			{
				label: "Skipped (mobile limit)",
				value: this.summary.skippedMobileLimit.length,
			},
			{ label: "Errors", value: this.summary.errors.length },
		];
		for (const item of stats) {
			const card = grid.createDiv({ cls: "gdrive-e2ee-summary-card" });
			card.createDiv({ cls: "gdrive-e2ee-summary-label", text: item.label });
			card.createDiv({
				cls: "gdrive-e2ee-summary-value",
				text: String(item.value),
			});
		}

		if (this.summary.conflicts.length > 0) {
			new Setting(contentEl).setName("Conflicts").setHeading();
			const list = contentEl.createEl("ul", { cls: "gdrive-e2ee-list" });
			for (const path of this.summary.conflicts) {
				list.createEl("li", { text: path });
			}
		}

		if (this.summary.skippedMobileLimit.length > 0) {
			new Setting(contentEl).setName("Skipped oversized files on mobile").setHeading();
			const list = contentEl.createEl("ul", { cls: "gdrive-e2ee-list" });
			for (const path of this.summary.skippedMobileLimit) {
				list.createEl("li", { text: path });
			}
		}

		if (this.summary.errors.length > 0) {
			new Setting(contentEl).setName("Errors").setHeading();
			const list = contentEl.createEl("ul", { cls: "gdrive-e2ee-list" });
			for (const item of this.summary.errors) {
				list.createEl("li", { text: `${item.path}: ${item.error}` });
			}
		}

		new Setting(contentEl).addButton((btn) =>
			btn
				.setButtonText("Close")
				.setCta()
				.onClick(() => {
					this.close();
				})
		);
	}

	onClose(): void {
		this.contentEl.empty();
	}
}
