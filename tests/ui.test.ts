import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	App,
	ButtonComponent,
	Platform,
	Setting,
	TFile,
	Tasks,
	type Command,
	type DropdownComponent,
	type EventRef,
	type SettingDefinitionControl,
	type SettingDefinitionGroup,
	type SettingDefinitionRender,
	type TAbstractFile,
	type TextComponent,
	type ToggleComponent,
} from "obsidian";
import DriveE2EESyncPlugin from "../src/main";
import { SyncEngine } from "../src/sync/syncEngine";
import { DEFAULT_SETTINGS, type PluginSettings, type SyncRunSummary } from "../src/types";
import { DriveE2EESyncSettingTab } from "../src/ui/settingsTab";
import {
	ConfirmModeMigrationModal,
	DeviceCodeAuthModal,
	ManualAuthCodeModal,
	PassphrasePromptModal,
	RotatePassphraseModal,
	SyncSummaryModal,
} from "../src/ui/modals";

interface MockDomElement {
	tag: string;
	text: string;
	cls: Set<string>;
	attrs: Record<string, string>;
	hidden: boolean;
	children: MockDomElement[];
	listeners: Record<string, Array<(ev?: unknown) => unknown>>;
	empty: () => void;
	createEl: (
		tag: string,
		opts?: { text?: string; cls?: string; href?: string }
	) => MockDomElement;
	createDiv: (opts?: { text?: string; cls?: string }) => MockDomElement;
	createSpan: (opts?: { text?: string; cls?: string }) => MockDomElement;
	setText: (text: string) => void;
	addClass: (cls: string) => void;
	removeClass: (cls: string) => void;
	toggleClass: (cls: string, active: boolean) => void;
	setAttr: (key: string, val: string) => void;
	removeAttribute: (key: string) => void;
	hide: () => void;
	show: () => void;
	addEventListener: (event: string, cb: (ev?: unknown) => unknown) => void;
}

function createMockDomElement(tag = "div"): MockDomElement {
	const el: MockDomElement = {
		tag,
		text: "",
		cls: new Set<string>(),
		attrs: {},
		hidden: false,
		children: [],
		listeners: {},
		empty() {
			el.children = [];
			el.text = "";
		},
		createEl(childTag, opts) {
			const child = createMockDomElement(childTag);
			if (opts?.text) {
				child.text = opts.text;
			}
			if (opts?.cls) {
				for (const token of opts.cls.split(/\s+/).filter(Boolean)) {
					child.cls.add(token);
				}
			}
			if (opts?.href) {
				child.attrs.href = opts.href;
			}
			el.children.push(child);
			return child;
		},
		createDiv(opts) {
			return el.createEl("div", opts);
		},
		createSpan(opts) {
			return el.createEl("span", opts);
		},
		setText(text) {
			el.text = text;
		},
		addClass(cls) {
			el.cls.add(cls);
		},
		removeClass(cls) {
			el.cls.delete(cls);
		},
		toggleClass(cls, active) {
			if (active) {
				el.cls.add(cls);
			} else {
				el.cls.delete(cls);
			}
		},
		setAttr(key, val) {
			el.attrs[key] = val;
		},
		removeAttribute(key) {
			delete el.attrs[key];
		},
		hide() {
			el.hidden = true;
		},
		show() {
			el.hidden = false;
		},
		addEventListener(event, cb) {
			if (!el.listeners[event]) {
				el.listeners[event] = [];
			}
			el.listeners[event].push(cb);
		},
	};
	return el;
}

function findElements(
	root: MockDomElement,
	predicate: (el: MockDomElement) => boolean
): MockDomElement[] {
	const matches: MockDomElement[] = [];
	const visit = (node: MockDomElement): void => {
		if (predicate(node)) {
			matches.push(node);
		}
		for (const child of node.children) {
			visit(child);
		}
	};
	visit(root);
	return matches;
}

interface CapturedButton {
	text: string;
	isCta: boolean;
	isDestructive: boolean;
	isWarning: boolean;
	disabled: boolean;
	onClick?: (evt: MouseEvent) => unknown;
}

interface CapturedText {
	placeholder: string;
	value: string;
	disabled: boolean;
	inputEl: {
		type: string;
		autocomplete: string;
		value: string;
		focused: boolean;
		classes: Set<string>;
		listeners: Record<string, Array<(ev: unknown) => unknown>>;
		addClass: (cls: string) => void;
		focus: () => void;
		addEventListener: (event: string, cb: (ev: unknown) => unknown) => void;
	};
	onChange?: (val: string) => unknown;
}

interface CapturedToggle {
	value: boolean;
	disabled: boolean;
	onChange?: (val: boolean) => unknown;
}

interface CapturedDropdown {
	options: Record<string, string>;
	value: string;
	disabled: boolean;
	onChange?: (val: string) => unknown;
}

function installSettingComponentCapture() {
	const buttons: CapturedButton[] = [];
	const texts: CapturedText[] = [];
	const toggles: CapturedToggle[] = [];
	const dropdowns: CapturedDropdown[] = [];

	vi.spyOn(Setting.prototype, "addButton").mockImplementation(function (
		this: Setting,
		cb: (component: ButtonComponent) => unknown
	) {
		const captured: CapturedButton = {
			text: "",
			isCta: false,
			isDestructive: false,
			isWarning: false,
			disabled: false,
		};
		const comp = new ButtonComponent({} as HTMLElement);
		vi.spyOn(comp, "setButtonText").mockImplementation((name: string) => {
			captured.text = name;
			return comp;
		});
		vi.spyOn(comp, "setCta").mockImplementation(() => {
			captured.isCta = true;
			return comp;
		});
		vi.spyOn(comp, "setDestructive").mockImplementation(() => {
			captured.isDestructive = true;
			return comp;
		});
		vi.spyOn(comp, "setWarning").mockImplementation(() => {
			captured.isWarning = true;
			return comp;
		});
		vi.spyOn(comp, "setDisabled").mockImplementation((disabled: boolean) => {
			captured.disabled = disabled;
			return comp;
		});
		vi.spyOn(comp, "onClick").mockImplementation(
			(handler: (evt: MouseEvent) => unknown) => {
				captured.onClick = handler;
				return comp;
			}
		);
		buttons.push(captured);
		cb(comp);
		return this;
	});

	vi.spyOn(Setting.prototype, "addText").mockImplementation(function (
		this: Setting,
		cb: (component: TextComponent) => unknown
	) {
		const classes = new Set<string>();
		const listeners: Record<string, Array<(ev: unknown) => unknown>> = {};
		const captured: CapturedText = {
			placeholder: "",
			value: "",
			disabled: false,
			inputEl: {
				type: "text",
				autocomplete: "",
				value: "",
				focused: false,
				classes,
				listeners,
				addClass(cls: string) {
					classes.add(cls);
				},
				focus() {
					captured.inputEl.focused = true;
				},
				addEventListener(event: string, listener: (ev: unknown) => unknown) {
					if (!listeners[event]) {
						listeners[event] = [];
					}
					listeners[event].push(listener);
				},
			},
		};
		const comp: Record<string, unknown> = {
			inputEl: captured.inputEl,
			setPlaceholder(p: string) {
				captured.placeholder = p;
				return comp;
			},
			setValue(v: string) {
				captured.value = v;
				captured.inputEl.value = v;
				return comp;
			},
			setDisabled(d: boolean) {
				captured.disabled = d;
				return comp;
			},
			onChange(fn: (val: string) => unknown) {
				captured.onChange = fn;
				return comp;
			},
		};
		texts.push(captured);
		cb(comp as unknown as TextComponent);
		return this;
	});

	vi.spyOn(Setting.prototype, "addToggle").mockImplementation(function (
		this: Setting,
		cb: (component: ToggleComponent) => unknown
	) {
		const captured: CapturedToggle = {
			value: false,
			disabled: false,
		};
		const comp: Record<string, unknown> = {
			setValue(v: boolean) {
				captured.value = v;
				return comp;
			},
			setDisabled(d: boolean) {
				captured.disabled = d;
				return comp;
			},
			onChange(fn: (val: boolean) => unknown) {
				captured.onChange = fn;
				return comp;
			},
		};
		toggles.push(captured);
		cb(comp as unknown as ToggleComponent);
		return this;
	});

	vi.spyOn(Setting.prototype, "addDropdown").mockImplementation(function (
		this: Setting,
		cb: (component: DropdownComponent) => unknown
	) {
		const captured: CapturedDropdown = {
			options: {},
			value: "",
			disabled: false,
		};
		const comp: Record<string, unknown> = {
			addOption(key: string, label: string) {
				captured.options[key] = label;
				return comp;
			},
			setValue(v: string) {
				captured.value = v;
				return comp;
			},
			setDisabled(d: boolean) {
				captured.disabled = d;
				return comp;
			},
			onChange(fn: (val: string) => unknown) {
				captured.onChange = fn;
				return comp;
			},
		};
		dropdowns.push(captured);
		cb(comp as unknown as DropdownComponent);
		return this;
	});

	return { buttons, texts, toggles, dropdowns };
}

function makeMockTFile(path: string): TFile {
	const idx = path.lastIndexOf("/");
	const name = idx >= 0 ? path.slice(idx + 1) : path;
	return Object.assign(new TFile(), { path, name });
}

function createMockPlugin(configDir = ".obsidian") {
	const app = new App();
	app.vault.configDir = configDir;
	const settings: PluginSettings = {
		...DEFAULT_SETTINGS,
		excludePatterns: [
			`${configDir}/workspace*.json`,
			...DEFAULT_SETTINGS.excludePatterns,
		],
		deviceId: "dev-1234abcd",
	};
	let sessionPassphrase: string | null = null;

	const mockPlugin = {
		app,
		settings,
		saveSettings: vi.fn(async () => undefined),
		hasActivePassphrase: vi.fn(() => Boolean(sessionPassphrase)),
		getSessionPassphrase: vi.fn(() => sessionPassphrase),
		setSessionPassphrase: vi.fn(async (pass: string) => {
			sessionPassphrase = pass || null;
			if (settings.rememberPassphrase) {
				settings.savedPassphrase = pass;
			}
		}),
		setRememberPassphrase: vi.fn(async (remember: boolean) => {
			settings.rememberPassphrase = remember;
			settings.savedPassphrase = remember ? (sessionPassphrase ?? "") : "";
		}),
		reconfigureAutoSync: vi.fn(),
		startAuthFlow: vi.fn(async () => true),
		signOut: vi.fn(async () => {
			settings.tokens = null;
		}),
		syncNow: vi.fn(async () => null),
		resetSyncIndex: vi.fn(async () => undefined),
		openRotatePassphraseModal: vi.fn(),
		openMigrationModal: vi.fn(),
	};

	return {
		app,
		plugin: mockPlugin as unknown as DriveE2EESyncPlugin,
		spies: mockPlugin,
	};
}

describe("DriveE2EESyncSettingTab (Obsidian 1.14 declarative settings)", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("implements getSettingDefinitions() without overriding deprecated display()", () => {
		const { app, plugin } = createMockPlugin(".obsidian-custom");
		const tab = new DriveE2EESyncSettingTab(app, plugin);

		expect(
			Object.prototype.hasOwnProperty.call(
				DriveE2EESyncSettingTab.prototype,
				"display"
			)
		).toBe(false);

		const defs = tab.getSettingDefinitions();
		expect(defs).toHaveLength(4);

		const groups = defs as SettingDefinitionGroup[];
		expect(groups.map((g) => g.id)).toEqual([
			"account",
			"encryption",
			"large-files",
			"sync-behavior",
		]);
		expect(groups.map((g) => g.heading)).toEqual([
			"Google Drive account",
			"Encryption and privacy",
			"Large files and chunked transfers",
			"Sync behavior",
		]);

		const allItems = groups.flatMap((g) => g.items ?? []);
		const controlKeys = allItems
			.filter(
				(item): item is SettingDefinitionControl =>
					"control" in item && Boolean(item.control)
			)
			.map((item) => item.control.key);

		expect(controlKeys).toEqual([
			"clientId",
			"driveScope",
			"oauthMethod",
			"encryptionMode",
			"rememberPassphrase",
			"encryptFilenames",
			"chunkSizeBytes",
			"maxMobileFileSizeMB",
			"remoteRootFolder",
			"autoSyncEnabled",
			"autoSyncIntervalMinutes",
			"syncOnModifyDebounceSeconds",
			"syncOnStartup",
			"syncOnQuit",
			"syncOnQuitTimeoutSeconds",
			"conflictStrategy",
			"excludePatterns",
		]);

		const excludeDef = allItems.find(
			(item): item is SettingDefinitionControl =>
				"control" in item && item.control?.key === "excludePatterns"
		);
		expect(excludeDef).toBeDefined();
		if (excludeDef && excludeDef.control.type === "textarea") {
			expect(excludeDef.control.placeholder).toContain(
				".obsidian-custom/workspace*.json"
			);
			expect(excludeDef.control.placeholder).not.toMatch(
				/(^|\n)\.obsidian\/workspace/
			);
		}
	});

	it("evaluates visible, disabled, and validate callbacks across modes", async () => {
		const { app, plugin } = createMockPlugin();
		const tab = new DriveE2EESyncSettingTab(app, plugin);

		const getEncryptionItems = () => {
			const groups = tab.getSettingDefinitions() as SettingDefinitionGroup[];
			const encGroup = groups.find((g) => g.id === "encryption");
			return encGroup?.items ?? [];
		};

		// Default mode is "pqc"
		let encItems = getEncryptionItems();
		const rotateDefPqc = encItems.find(
			(item): item is SettingDefinitionRender => item.id === "rotatePassphrase"
		);
		expect(rotateDefPqc).toBeDefined();
		expect(
			typeof rotateDefPqc?.visible === "function"
				? rotateDefPqc.visible()
				: rotateDefPqc?.visible
		).toBe(true);

		const rememberControl = encItems.find(
			(item): item is SettingDefinitionControl =>
				"control" in item && item.control?.key === "rememberPassphrase"
		);
		expect(
			typeof rememberControl?.control.disabled === "function"
				? rememberControl.control.disabled()
				: rememberControl?.control.disabled
		).toBe(false);

		// Switch to "plain" mode via setControlValue
		const updateSpy = vi.spyOn(tab, "update");
		const refreshSpy = vi.spyOn(tab, "refreshDomState");
		await tab.setControlValue("encryptionMode", "plain");
		expect(plugin.settings.encryptionMode).toBe("plain");
		expect(refreshSpy).toHaveBeenCalled();
		expect(updateSpy).toHaveBeenCalled();

		encItems = getEncryptionItems();
		const rotateDefPlain = encItems.find(
			(item): item is SettingDefinitionRender => item.id === "rotatePassphrase"
		);
		expect(
			typeof rotateDefPlain?.visible === "function"
				? rotateDefPlain.visible()
				: rotateDefPlain?.visible
		).toBe(false);
		expect(
			typeof rememberControl?.control.disabled === "function"
				? rememberControl.control.disabled()
				: rememberControl?.control.disabled
		).toBe(true);

		// Validate numeric controls
		const groups = tab.getSettingDefinitions() as SettingDefinitionGroup[];
		const allControls = groups
			.flatMap((g) => g.items ?? [])
			.filter(
				(item): item is SettingDefinitionControl =>
					"control" in item && Boolean(item.control)
			);

		const intervalCtrl = allControls.find(
			(c) => c.control.key === "autoSyncIntervalMinutes"
		)?.control;
		expect(intervalCtrl?.type).toBe("number");
		if (intervalCtrl?.type === "number" && intervalCtrl.validate) {
			expect(intervalCtrl.validate(0)).toBeTypeOf("string");
			expect(intervalCtrl.validate(15)).toBeUndefined();
		}

		const mobileLimitCtrl = allControls.find(
			(c) => c.control.key === "maxMobileFileSizeMB"
		)?.control;
		if (mobileLimitCtrl?.type === "number" && mobileLimitCtrl.validate) {
			expect(mobileLimitCtrl.validate(-1)).toBeTypeOf("string");
			expect(mobileLimitCtrl.validate(0)).toBeUndefined();
		}

		const quitTimeoutItem = allControls.find(
			(c) => c.control.key === "syncOnQuitTimeoutSeconds"
		);
		expect(
			typeof quitTimeoutItem?.control.disabled === "function"
				? quitTimeoutItem.control.disabled()
				: quitTimeoutItem?.control.disabled
		).toBe(true);

		await tab.setControlValue("syncOnQuit", true);
		expect(plugin.settings.syncOnQuit).toBe(true);
		expect(
			typeof quitTimeoutItem?.control.disabled === "function"
				? quitTimeoutItem.control.disabled()
				: quitTimeoutItem?.control.disabled
		).toBe(false);

		const quitTimeoutCtrl = quitTimeoutItem?.control;
		if (quitTimeoutCtrl?.type === "number" && quitTimeoutCtrl.validate) {
			expect(quitTimeoutCtrl.validate(2)).toBeTypeOf("string");
			expect(quitTimeoutCtrl.validate(15)).toBeUndefined();
			expect(quitTimeoutCtrl.validate(121)).toBeTypeOf("string");
		}
	});

	it("reads and mutates all control keys via getControlValue / setControlValue", async () => {
		const { app, plugin, spies } = createMockPlugin(".vault-cfg");
		const tab = new DriveE2EESyncSettingTab(app, plugin);

		await tab.setControlValue("clientId", "  my-client-id  ");
		expect(tab.getControlValue("clientId")).toBe("my-client-id");

		await tab.setControlValue("clientSecret", "  secret-xyz  ");
		expect(tab.getControlValue("clientSecret")).toBe("secret-xyz");

		await tab.setControlValue("driveScope", "drive");
		expect(tab.getControlValue("driveScope")).toBe("drive");
		await tab.setControlValue("driveScope", "invalid-scope");
		expect(tab.getControlValue("driveScope")).toBe("drive");

		await tab.setControlValue("oauthMethod", "device-code");
		expect(tab.getControlValue("oauthMethod")).toBe("device-code");

		await tab.setControlValue("sessionPassphrase", "correct-horse-battery");
		expect(tab.getControlValue("sessionPassphrase")).toBe(
			"correct-horse-battery"
		);

		await tab.setControlValue("rememberPassphrase", true);
		expect(tab.getControlValue("rememberPassphrase")).toBe(true);
		expect(spies.setRememberPassphrase).toHaveBeenCalledWith(true);

		await tab.setControlValue("encryptFilenames", true);
		expect(tab.getControlValue("encryptFilenames")).toBe(true);
		await tab.setControlValue("encryptionMode", "plain");
		expect(tab.getControlValue("encryptFilenames")).toBe(false);
		await tab.setControlValue("encryptionMode", "e2ee");
		expect(tab.getControlValue("encryptFilenames")).toBe(true);

		await tab.setControlValue("chunkSizeBytes", String(8 * 1024 * 1024));
		expect(plugin.settings.chunkSizeBytes).toBe(8 * 1024 * 1024);
		expect(tab.getControlValue("chunkSizeBytes")).toBe(String(8 * 1024 * 1024));

		// Unaligned chunk size is ignored
		await tab.setControlValue("chunkSizeBytes", "12345");
		expect(plugin.settings.chunkSizeBytes).toBe(8 * 1024 * 1024);

		await tab.setControlValue("maxMobileFileSizeMB", 250.9);
		expect(tab.getControlValue("maxMobileFileSizeMB")).toBe(250);

		plugin.settings.remoteRootFolderId = "cached-folder-id";
		await tab.setControlValue("remoteRootFolder", "  WorkVault  ");
		expect(tab.getControlValue("remoteRootFolder")).toBe("WorkVault");
		expect(plugin.settings.remoteRootFolderId).toBe("");

		await tab.setControlValue("autoSyncEnabled", true);
		expect(tab.getControlValue("autoSyncEnabled")).toBe(true);
		expect(spies.reconfigureAutoSync).toHaveBeenCalled();

		await tab.setControlValue("autoSyncIntervalMinutes", 30);
		expect(tab.getControlValue("autoSyncIntervalMinutes")).toBe(30);

		await tab.setControlValue("syncOnModifyDebounceSeconds", 10);
		expect(tab.getControlValue("syncOnModifyDebounceSeconds")).toBe(10);

		await tab.setControlValue("syncOnStartup", true);
		expect(tab.getControlValue("syncOnStartup")).toBe(true);

		await tab.setControlValue("syncOnQuit", true);
		expect(tab.getControlValue("syncOnQuit")).toBe(true);

		await tab.setControlValue("syncOnQuitTimeoutSeconds", 45);
		expect(tab.getControlValue("syncOnQuitTimeoutSeconds")).toBe(45);
		await tab.setControlValue("syncOnQuitTimeoutSeconds", 1);
		expect(tab.getControlValue("syncOnQuitTimeoutSeconds")).toBe(45);

		await tab.setControlValue("conflictStrategy", "newer-wins");
		expect(tab.getControlValue("conflictStrategy")).toBe("newer-wins");

		await tab.setControlValue(
			"excludePatterns",
			"  .vault-cfg/workspace*.json \n\n  drafts/**  "
		);
		expect(plugin.settings.excludePatterns).toEqual([
			".vault-cfg/workspace*.json",
			"drafts/**",
		]);
		expect(tab.getControlValue("excludePatterns")).toBe(
			".vault-cfg/workspace*.json\ndrafts/**"
		);

		expect(tab.getControlValue("unknownKey")).toBeUndefined();
	});

	it("renders action rows with setDestructive() and void-returning click handlers", async () => {
		const captured = installSettingComponentCapture();
		const { app, plugin, spies } = createMockPlugin();
		plugin.settings.tokens = {
			accessToken: "ya29.token",
			refreshToken: "1//refresh",
			expiresAt: Date.now() + 3600_000,
			scope: "https://www.googleapis.com/auth/drive.file",
			tokenType: "Bearer",
		};

		const tab = new DriveE2EESyncSettingTab(app, plugin);
		const updateSpy = vi.spyOn(tab, "update");
		const groups = tab.getSettingDefinitions() as SettingDefinitionGroup[];
		const renderItems = groups
			.flatMap((g) => g.items ?? [])
			.filter(
				(item): item is SettingDefinitionRender =>
					"render" in item && typeof item.render === "function"
			);

		expect(renderItems.map((r) => r.id)).toEqual([
			"clientSecret",
			"connectionStatus",
			"sessionPassphrase",
			"rotatePassphrase",
			"migrateVault",
			"manualSyncMaintenance",
		]);

		for (const item of renderItems) {
			const setting = new Setting({} as HTMLElement);
			item.render(setting, {} as never);
		}

		// Password inputs must mask characters and disable autocomplete
		expect(captured.texts).toHaveLength(2);
		for (const txt of captured.texts) {
			expect(txt.inputEl.type).toBe("password");
			expect(txt.inputEl.autocomplete).toBe("off");
			const changeResult = txt.onChange?.("updated-secret");
			expect(changeResult).toBeUndefined();
		}

		// No button should ever use deprecated setWarning()
		expect(captured.buttons.some((b) => b.isWarning)).toBe(false);

		const signOutBtn = captured.buttons.find((b) => b.text === "Sign out");
		expect(signOutBtn?.isDestructive).toBe(true);

		const resetBtn = captured.buttons.find(
			(b) => b.text === "Reset local sync index"
		);
		expect(resetBtn?.isDestructive).toBe(true);

		// Every button onClick must return undefined (void), never a Promise
		for (const btn of captured.buttons) {
			expect(btn.onClick).toBeDefined();
			const ret = btn.onClick?.({} as MouseEvent);
			expect(ret).toBeUndefined();
		}

		// Allow microtasks from async void handlers to settle
		await Promise.resolve();
		await Promise.resolve();

		expect(spies.startAuthFlow).toHaveBeenCalledTimes(1);
		expect(spies.signOut).toHaveBeenCalledTimes(1);
		expect(spies.openRotatePassphraseModal).toHaveBeenCalledTimes(1);
		expect(spies.openMigrationModal).toHaveBeenCalledTimes(1);
		expect(spies.syncNow).toHaveBeenCalledTimes(1);
		expect(spies.resetSyncIndex).toHaveBeenCalledTimes(1);
		expect(updateSpy).toHaveBeenCalled();
	});
});

describe("DriveE2EESyncPlugin entrypoint compliance", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("initializes fresh excludePatterns from Vault#configDir and passes configDir to rename filter", async () => {
		const app = new App();
		app.vault.configDir = ".obsidian-mobile";
		const registeredCommands: Command[] = [];
		const vaultHandlers: Record<string, (...args: unknown[]) => unknown> = {};

		vi.spyOn(app.vault, "on").mockImplementation(
			((
				eventName: string,
				cb: (file: TAbstractFile, oldPath?: string) => unknown
			) => {
				vaultHandlers[eventName] = cb as (...args: unknown[]) => unknown;
				return {} as EventRef;
			}) as typeof app.vault.on
		);

		const plugin = new DriveE2EESyncPlugin(app, {
			id: "encrypted-drive-sync",
			name: "Encrypted Drive Sync",
			version: "1.0.2",
			minAppVersion: "1.14.0",
			author: "nascencex-cell",
			description: "Test manifest.",
		} as never);

		vi.spyOn(plugin, "addStatusBarItem").mockImplementation(
			() => createMockDomElement("div") as unknown as HTMLElement
		);
		vi.spyOn(plugin, "addCommand").mockImplementation((cmd: Command) => {
			registeredCommands.push(cmd);
			return cmd;
		});

		await plugin.onload();

		expect(plugin.settings.deviceId).toMatch(/^dev-[0-9a-f]{8}$/);
		expect(plugin.settings.excludePatterns).toContain(
			".obsidian-mobile/workspace*.json"
		);
		expect(
			plugin.settings.excludePatterns.some((p) => p.startsWith(".obsidian/"))
		).toBe(false);

		// Every command callback must return void (undefined), never a Promise
		for (const cmd of registeredCommands) {
			if (cmd.callback) {
				const result = cmd.callback();
				expect(result).toBeUndefined();
			}
		}

		await Promise.resolve();

		// Rename inside custom configDir plugin folder must be excluded, while normal notes are recorded
		const saveDataSpy = vi.spyOn(plugin, "saveData");
		expect(vaultHandlers.rename).toBeDefined();

		vaultHandlers.rename(
			makeMockTFile(".obsidian-mobile/plugins/encrypted-drive-sync/data.json"),
			".obsidian-mobile/plugins/encrypted-drive-sync/data.json.bak"
		);
		expect(saveDataSpy).not.toHaveBeenCalled();

		vaultHandlers.rename(makeMockTFile("notes/renamed.md"), "notes/original.md");
		await Promise.resolve();
		expect(saveDataSpy).toHaveBeenCalled();

		plugin.onunload();
	});

	it("runs silent startup sync only when syncOnStartup is enabled", async () => {
		const makeToken = () => ({
			accessToken: "ya29.startup",
			refreshToken: "1//refresh",
			expiresAt: Date.now() + 3600_000,
			scope: "https://www.googleapis.com/auth/drive.file",
			tokenType: "Bearer",
		});

		const dummySummary: SyncRunSummary = {
			startedAt: 1,
			finishedAt: 2,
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

		// Enabled with remembered passphrase -> runs syncNow({ silent: true }) on layout ready
		const app1 = new App();
		const plugin1 = new DriveE2EESyncPlugin(app1, {
			id: "encrypted-drive-sync",
			name: "Encrypted Drive Sync",
			version: "1.0.3",
			minAppVersion: "1.14.0",
			author: "nascencex-cell",
			description: "Test manifest.",
		} as never);
		vi.spyOn(plugin1, "addStatusBarItem").mockImplementation(
			() => createMockDomElement("div") as unknown as HTMLElement
		);
		await plugin1.saveData({
			settings: {
				...DEFAULT_SETTINGS,
				tokens: makeToken(),
				encryptionMode: "pqc",
				rememberPassphrase: true,
				savedPassphrase: "my-secret-passphrase",
				syncOnStartup: true,
			},
			syncState: { entries: {}, pendingUploads: {}, lastSyncAt: null },
		});
		const runSyncSpy1 = vi
			.spyOn(SyncEngine.prototype, "runSync")
			.mockResolvedValue(dummySummary);

		await plugin1.onload();
		await Promise.resolve();
		await Promise.resolve();
		expect(runSyncSpy1).toHaveBeenCalledTimes(1);
		plugin1.onunload();

		// Disabled -> does not run startup sync
		runSyncSpy1.mockClear();
		const app2 = new App();
		const plugin2 = new DriveE2EESyncPlugin(app2, {
			id: "encrypted-drive-sync",
			name: "Encrypted Drive Sync",
			version: "1.0.3",
			minAppVersion: "1.14.0",
			author: "nascencex-cell",
			description: "Test manifest.",
		} as never);
		vi.spyOn(plugin2, "addStatusBarItem").mockImplementation(
			() => createMockDomElement("div") as unknown as HTMLElement
		);
		await plugin2.saveData({
			settings: {
				...DEFAULT_SETTINGS,
				tokens: makeToken(),
				encryptionMode: "plain",
				syncOnStartup: false,
			},
			syncState: { entries: {}, pendingUploads: {}, lastSyncAt: null },
		});

		await plugin2.onload();
		await Promise.resolve();
		expect(runSyncSpy1).not.toHaveBeenCalled();
		plugin2.onunload();
	});

	it("flushes changes on workspace quit, aborts stalled sync after timeout, and skips locked vaults silently", async () => {
		const workspaceHandlers: Record<string, (...args: unknown[]) => unknown> = {};
		const app = new App();
		(app.workspace as { on: (name: string, cb: (...args: unknown[]) => unknown) => unknown }).on = (
			name,
			cb
		) => {
			workspaceHandlers[name] = cb;
			return {};
		};

		const plugin = new DriveE2EESyncPlugin(app, {
			id: "encrypted-drive-sync",
			name: "Encrypted Drive Sync",
			version: "1.0.3",
			minAppVersion: "1.14.0",
			author: "nascencex-cell",
			description: "Test manifest.",
		} as never);
		vi.spyOn(plugin, "addStatusBarItem").mockImplementation(
			() => createMockDomElement("div") as unknown as HTMLElement
		);

		await plugin.saveData({
			settings: {
				...DEFAULT_SETTINGS,
				tokens: {
					accessToken: "ya29.quit",
					refreshToken: "1//refresh",
					expiresAt: Date.now() + 3600_000,
					scope: "https://www.googleapis.com/auth/drive.file",
					tokenType: "Bearer",
				},
				encryptionMode: "pqc",
				rememberPassphrase: true,
				savedPassphrase: "quit-passphrase",
				syncOnQuit: true,
				syncOnQuitTimeoutSeconds: 3,
			},
			syncState: { entries: {}, pendingUploads: {}, lastSyncAt: null },
		});

		const dummySummary: SyncRunSummary = {
			startedAt: 1,
			finishedAt: 2,
			uploaded: 1,
			downloaded: 0,
			deletedLocal: 0,
			deletedRemote: 0,
			renamedRemote: 0,
			renamedLocal: 0,
			conflicts: [],
			skippedMobileLimit: [],
			errors: [],
		};

		const runSyncSpy = vi
			.spyOn(SyncEngine.prototype, "runSync")
			.mockResolvedValueOnce(dummySummary);

		await plugin.onload();
		expect(workspaceHandlers.quit).toBeDefined();

		// 1. Normal quit flush adds task and completes cleanly
		const tasks1 = new Tasks();
		workspaceHandlers.quit(tasks1);
		expect(tasks1.isEmpty()).toBe(false);
		await tasks1.promise();
		expect(runSyncSpy).toHaveBeenCalledTimes(1);

		// 2. Stalled quit sync aborts cleanly once syncOnQuitTimeoutSeconds elapses
		vi.useFakeTimers();
		try {
			let capturedSignal: AbortSignal | undefined;
			runSyncSpy.mockImplementationOnce(
				(signal?: AbortSignal) =>
					new Promise<SyncRunSummary>((_resolve, reject) => {
						capturedSignal = signal;
						signal?.addEventListener("abort", () => {
							reject(new Error("Aborted by quit timeout"));
						});
					})
			);

			const tasks2 = new Tasks();
			workspaceHandlers.quit(tasks2);
			expect(tasks2.isEmpty()).toBe(false);
			await vi.advanceTimersByTimeAsync(3100);
			await tasks2.promise();
			expect(capturedSignal?.aborted).toBe(true);
		} finally {
			vi.useRealTimers();
		}

		// 3. Locked vault (no session passphrase in encrypted mode) skips without queuing or prompting
		await plugin.setRememberPassphrase(false);
		await plugin.setSessionPassphrase("");
		runSyncSpy.mockClear();

		const tasks3 = new Tasks();
		workspaceHandlers.quit(tasks3);
		expect(tasks3.isEmpty()).toBe(true);
		expect(runSyncSpy).not.toHaveBeenCalled();

		plugin.onunload();
	});

	it("triggers background flush on mobile visibilitychange hidden when syncOnQuit is enabled", async () => {
		const originalDesktop = Platform.isDesktop;
		const originalDesktopApp = Platform.isDesktopApp;
		const originalMobile = Platform.isMobile;
		const originalMobileApp = Platform.isMobileApp;
		const docObj = activeDocument as unknown as {
			visibilityState: string;
			dispatchEvent: (ev: { type: string }) => boolean;
		};

		try {
			Platform.isDesktop = false;
			Platform.isDesktopApp = false;
			Platform.isMobile = true;
			Platform.isMobileApp = true;
			docObj.visibilityState = "visible";

			const app = new App();
			const plugin = new DriveE2EESyncPlugin(app, {
				id: "encrypted-drive-sync",
				name: "Encrypted Drive Sync",
				version: "1.0.3",
				minAppVersion: "1.14.0",
				author: "nascencex-cell",
				description: "Test manifest.",
			} as never);
			vi.spyOn(plugin, "addStatusBarItem").mockImplementation(
				() => createMockDomElement("div") as unknown as HTMLElement
			);

			await plugin.saveData({
				settings: {
					...DEFAULT_SETTINGS,
					tokens: {
						accessToken: "ya29.mobile",
						refreshToken: "1//refresh",
						expiresAt: Date.now() + 3600_000,
						scope: "https://www.googleapis.com/auth/drive.file",
						tokenType: "Bearer",
					},
					encryptionMode: "plain",
					syncOnQuit: true,
				},
				syncState: { entries: {}, pendingUploads: {}, lastSyncAt: null },
			});

			const runSyncSpy = vi.spyOn(SyncEngine.prototype, "runSync").mockResolvedValue({
				startedAt: 1,
				finishedAt: 2,
				uploaded: 0,
				downloaded: 1,
				deletedLocal: 0,
				deletedRemote: 0,
				renamedRemote: 0,
				renamedLocal: 0,
				conflicts: [],
				skippedMobileLimit: [],
				errors: [],
			});

			await plugin.onload();
			docObj.visibilityState = "hidden";
			docObj.dispatchEvent({ type: "visibilitychange" });
			await Promise.resolve();
			await Promise.resolve();

			expect(runSyncSpy).toHaveBeenCalledTimes(1);
			plugin.onunload();
		} finally {
			Platform.isDesktop = originalDesktop;
			Platform.isDesktopApp = originalDesktopApp;
			Platform.isMobile = originalMobile;
			Platform.isMobileApp = originalMobileApp;
			docObj.visibilityState = "visible";
		}
	});
});

describe("Obsidian 1.14 modals compliance", () => {
	beforeEach(() => {
		Object.defineProperty(globalThis, "navigator", {
			value: {
				clipboard: {
					writeText: vi.fn(async () => undefined),
				},
			},
			configurable: true,
			writable: true,
		});
	});

	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("DeviceCodeAuthModal wraps clipboard listener as void and handles cancel vs completion", async () => {
		const app = new App();
		const onCancel = vi.fn();
		const modal = new DeviceCodeAuthModal(
			app,
			{
				deviceCode: "dev-code",
				userCode: "ABCD-EFGH",
				verificationUrl: "https://www.google.com/device",
				expiresIn: 1800,
				intervalSeconds: 5,
			},
			onCancel
		);
		const mockContent = createMockDomElement("div");
		modal.contentEl = mockContent as unknown as HTMLElement;
		modal.titleEl = createMockDomElement("div") as unknown as HTMLElement;

		modal.open();

		const copyButtons = findElements(
			mockContent,
			(el) => el.tag === "button" && el.text === "Copy code"
		);
		expect(copyButtons).toHaveLength(1);
		const clickListeners = copyButtons[0].listeners.click ?? [];
		expect(clickListeners).toHaveLength(1);

		// DOM listener MUST return undefined (void), never a Promise
		const clickReturn = clickListeners[0]();
		expect(clickReturn).toBeUndefined();
		await Promise.resolve();
		expect(navigator.clipboard.writeText).toHaveBeenCalledWith("ABCD-EFGH");

		modal.setStatus("Still waiting...");
		modal.close();
		expect(onCancel).toHaveBeenCalledTimes(1);

		// Completed modal does not fire onCancel
		const onCancelCompleted = vi.fn();
		const completedModal = new DeviceCodeAuthModal(
			app,
			{
				deviceCode: "dev-code-2",
				userCode: "WXYZ-1234",
				verificationUrl: "https://www.google.com/device",
				expiresIn: 1800,
				intervalSeconds: 5,
			},
			onCancelCompleted
		);
		completedModal.contentEl = createMockDomElement("div") as unknown as HTMLElement;
		completedModal.titleEl = createMockDomElement("div") as unknown as HTMLElement;
		completedModal.open();
		completedModal.markCompleted();
		completedModal.close();
		expect(onCancelCompleted).not.toHaveBeenCalled();
	});

	it("ManualAuthCodeModal copies URL with void callback and submits callback code", async () => {
		const captured = installSettingComponentCapture();
		const app = new App();
		const onSubmit = vi.fn();
		const onCancel = vi.fn();
		const modal = new ManualAuthCodeModal(
			app,
			"https://accounts.google.com/o/oauth2/v2/auth?client_id=test",
			onSubmit,
			onCancel
		);
		const mockContent = createMockDomElement("div");
		modal.contentEl = mockContent as unknown as HTMLElement;
		modal.titleEl = createMockDomElement("div") as unknown as HTMLElement;

		modal.open();

		const copyBtn = captured.buttons.find((b) => b.text === "Copy sign-in URL");
		expect(copyBtn).toBeDefined();
		const copyRet = copyBtn?.onClick?.({} as MouseEvent);
		expect(copyRet).toBeUndefined();
		await Promise.resolve();
		expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
			"https://accounts.google.com/o/oauth2/v2/auth?client_id=test"
		);

		const submitBtn = captured.buttons.find(
			(b) => b.text === "Complete sign-in"
		);
		submitBtn?.onClick?.({} as MouseEvent);
		expect(onSubmit).not.toHaveBeenCalled();

		captured.texts[0].onChange?.(
			"  http://127.0.0.1:53682/callback?code=auth123&state=s1  "
		);
		submitBtn?.onClick?.({} as MouseEvent);
		expect(onSubmit).toHaveBeenCalledWith(
			"http://127.0.0.1:53682/callback?code=auth123&state=s1"
		);
		expect(onCancel).not.toHaveBeenCalled();
	});

	it("PassphrasePromptModal validates confirmation match and clears sensitive inputs on close", () => {
		const captured = installSettingComponentCapture();
		const app = new App();
		const onSubmit = vi.fn();
		const modal = new PassphrasePromptModal(app, {
			defaultRemember: false,
			confirmPassphrase: true,
			onSubmit,
		});
		modal.contentEl = createMockDomElement("div") as unknown as HTMLElement;
		modal.titleEl = createMockDomElement("div") as unknown as HTMLElement;

		modal.open();
		expect(captured.texts).toHaveLength(2);

		const unlockBtn = captured.buttons.find((b) => b.text === "Unlock");
		captured.texts[0].onChange?.("alpha-pass");
		captured.texts[1].onChange?.("mismatch-pass");
		unlockBtn?.onClick?.({} as MouseEvent);
		expect(onSubmit).not.toHaveBeenCalled();

		captured.texts[1].onChange?.("alpha-pass");
		captured.toggles[0].onChange?.(true);
		unlockBtn?.onClick?.({} as MouseEvent);
		expect(onSubmit).toHaveBeenCalledWith({
			passphrase: "alpha-pass",
			remember: true,
		});
		expect(captured.texts[0].inputEl.value).toBe("");
		expect(captured.texts[1].inputEl.value).toBe("");
	});

	it("ConfirmModeMigrationModal uses setDestructive() and validates mode migration inputs", () => {
		const captured = installSettingComponentCapture();
		const app = new App();
		const onConfirm = vi.fn();
		const modal = new ConfirmModeMigrationModal(app, {
			currentMode: "plain",
			currentEncryptFilenames: false,
			hasExistingPassphrase: false,
			onConfirm,
		});
		modal.contentEl = createMockDomElement("div") as unknown as HTMLElement;
		modal.titleEl = createMockDomElement("div") as unknown as HTMLElement;

		modal.open();

		const startBtn = captured.buttons.find((b) => b.text === "Start migration");
		expect(startBtn?.isDestructive).toBe(true);
		expect(startBtn?.isWarning).toBe(false);

		// Missing passphrase in encrypted target mode fails validation
		startBtn?.onClick?.({} as MouseEvent);
		expect(onConfirm).not.toHaveBeenCalled();

		// Enter matching passphrase and toggle filename encryption
		const latestTexts = captured.texts.slice(-2);
		latestTexts[0].onChange?.("quantum-safe-secret");
		latestTexts[1].onChange?.("quantum-safe-secret");
		captured.toggles[captured.toggles.length - 1].onChange?.(true);

		startBtn?.onClick?.({} as MouseEvent);
		expect(onConfirm).toHaveBeenCalledWith({
			targetMode: "pqc",
			passphrase: "quantum-safe-secret",
			targetEncryptFilenames: true,
		});
	});

	it("RotatePassphraseModal and SyncSummaryModal validate and render cleanly", () => {
		const captured = installSettingComponentCapture();
		const app = new App();
		const onConfirm = vi.fn();
		const rotateModal = new RotatePassphraseModal(app, {
			defaultRemember: true,
			onConfirm,
		});
		rotateModal.contentEl = createMockDomElement("div") as unknown as HTMLElement;
		rotateModal.titleEl = createMockDomElement("div") as unknown as HTMLElement;

		rotateModal.open();
		const rotateBtn = captured.buttons.find(
			(b) => b.text === "Rotate passphrase"
		);

		captured.texts[0].onChange?.("same-pass");
		captured.texts[1].onChange?.("same-pass");
		captured.texts[2].onChange?.("same-pass");
		rotateBtn?.onClick?.({} as MouseEvent);
		expect(onConfirm).not.toHaveBeenCalled();

		captured.texts[1].onChange?.("rotated-new-pass");
		captured.texts[2].onChange?.("rotated-new-pass");
		rotateBtn?.onClick?.({} as MouseEvent);
		expect(onConfirm).toHaveBeenCalledWith({
			oldPassphrase: "same-pass",
			newPassphrase: "rotated-new-pass",
			remember: true,
		});

		const summaryContent = createMockDomElement("div");
		const summaryModal = new SyncSummaryModal(app, {
			startedAt: 1000,
			finishedAt: 3500,
			uploaded: 3,
			downloaded: 2,
			deletedLocal: 1,
			deletedRemote: 0,
			renamedRemote: 1,
			renamedLocal: 0,
			conflicts: ["notes/conflict.md"],
			skippedMobileLimit: ["videos/huge.mp4"],
			errors: [{ path: "broken.md", error: "HTTP 500" }],
		});
		summaryModal.contentEl = summaryContent as unknown as HTMLElement;
		summaryModal.titleEl = createMockDomElement("div") as unknown as HTMLElement;
		summaryModal.open();

		const listItems = findElements(summaryContent, (el) => el.tag === "li");
		expect(listItems.map((li) => li.text)).toEqual([
			"notes/conflict.md",
			"videos/huge.mp4",
			"broken.md: HTTP 500",
		]);
		summaryModal.close();
	});
});
