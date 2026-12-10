/* Minimal Obsidian API mocks for Vitest unit tests */

export const Platform = {
  isDesktop: true,
  isDesktopApp: true,
  isMobile: false,
  isMobileApp: false,
  isIosApp: false,
  isAndroidApp: false,
  isMacOS: false,
  isWin: process.platform === "win32",
  isLinux: process.platform === "linux",
};

export function requireApiVersion(_version: string): boolean {
  return true;
}

export function normalizePath(path: string): string {
  if (!path) {
    return "/";
  }
  const normalized = path
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+|\/+$/g, "");
  return normalized || "/";
}

export interface DataWriteOptions {
  ctime?: number;
  mtime?: number;
}

export interface Stat {
  type: "file" | "folder";
  ctime: number;
  mtime: number;
  size: number;
}

export interface ListedFiles {
  files: string[];
  folders: string[];
}

export interface DataAdapter {
  getName(): string;
  exists(normalizedPath: string, sensitive?: boolean): Promise<boolean>;
  stat(normalizedPath: string): Promise<Stat | null>;
  list(normalizedPath: string): Promise<ListedFiles>;
  read(normalizedPath: string): Promise<string>;
  readBinary(normalizedPath: string): Promise<ArrayBuffer>;
  write(
    normalizedPath: string,
    data: string,
    options?: DataWriteOptions
  ): Promise<void>;
  writeBinary(
    normalizedPath: string,
    data: ArrayBuffer,
    options?: DataWriteOptions
  ): Promise<void>;
  append(
    normalizedPath: string,
    data: string,
    options?: DataWriteOptions
  ): Promise<void>;
  appendBinary(
    normalizedPath: string,
    data: ArrayBuffer,
    options?: DataWriteOptions
  ): Promise<void>;
  process(
    normalizedPath: string,
    fn: (data: string) => string,
    options?: DataWriteOptions
  ): Promise<string>;
  getResourcePath(normalizedPath: string): string;
  mkdir(normalizedPath: string): Promise<void>;
  trashSystem(normalizedPath: string): Promise<boolean>;
  trashLocal(normalizedPath: string): Promise<void>;
  rmdir(normalizedPath: string, recursive: boolean): Promise<void>;
  remove(normalizedPath: string): Promise<void>;
  rename(normalizedPath: string, normalizedNewPath: string): Promise<void>;
  copy(normalizedPath: string, normalizedNewPath: string): Promise<void>;
}

export class FileSystemAdapter implements DataAdapter {
  private basePath: string;

  constructor(basePath = "") {
    this.basePath = basePath;
  }

  getName(): string {
    return "FileSystemAdapter";
  }

  getBasePath(): string {
    return this.basePath;
  }

  getFullPath(normalizedPath: string): string {
    const cleanBase = this.basePath.replace(/[\\/]+$/, "");
    const cleanRel = normalizedPath.replace(/^\/+/, "");
    if (!cleanRel) {
      return cleanBase;
    }
    const sep = cleanBase.includes("\\") ? "\\" : "/";
    return `${cleanBase}${sep}${sep === "\\" ? cleanRel.replace(/\//g, "\\") : cleanRel}`;
  }

  async exists(_normalizedPath: string): Promise<boolean> {
    return false;
  }

  async stat(_normalizedPath: string): Promise<Stat | null> {
    return null;
  }

  async list(_normalizedPath: string): Promise<ListedFiles> {
    return { files: [], folders: [] };
  }

  async read(_normalizedPath: string): Promise<string> {
    return "";
  }

  async readBinary(_normalizedPath: string): Promise<ArrayBuffer> {
    return new ArrayBuffer(0);
  }

  async write(
    _normalizedPath: string,
    _data: string,
    _options?: DataWriteOptions
  ): Promise<void> {}

  async writeBinary(
    _normalizedPath: string,
    _data: ArrayBuffer,
    _options?: DataWriteOptions
  ): Promise<void> {}

  async append(
    _normalizedPath: string,
    _data: string,
    _options?: DataWriteOptions
  ): Promise<void> {}

  async appendBinary(
    _normalizedPath: string,
    _data: ArrayBuffer,
    _options?: DataWriteOptions
  ): Promise<void> {}

  async process(
    _normalizedPath: string,
    fn: (data: string) => string,
    _options?: DataWriteOptions
  ): Promise<string> {
    return fn("");
  }

  getResourcePath(normalizedPath: string): string {
    return normalizedPath;
  }

  async mkdir(_normalizedPath: string): Promise<void> {}

  async trashSystem(_normalizedPath: string): Promise<boolean> {
    return true;
  }

  async trashLocal(_normalizedPath: string): Promise<void> {}

  async rmdir(_normalizedPath: string, _recursive: boolean): Promise<void> {}

  async remove(_normalizedPath: string): Promise<void> {}

  async rename(
    _normalizedPath: string,
    _normalizedNewPath: string
  ): Promise<void> {}

  async copy(
    _normalizedPath: string,
    _normalizedNewPath: string
  ): Promise<void> {}
}

export interface RequestUrlParam {
  url: string;
  method?: string;
  contentType?: string;
  body?: string | ArrayBuffer;
  headers?: Record<string, string>;
  throw?: boolean;
}

export interface RequestUrlResponse {
  status: number;
  headers: Record<string, string>;
  arrayBuffer: ArrayBuffer;
  json: unknown;
  text: string;
}

type RequestUrlHandler = (
  request: RequestUrlParam | string
) => Promise<RequestUrlResponse>;

let mockRequestUrlHandler: RequestUrlHandler | null = null;

export function __setMockRequestUrl(handler: RequestUrlHandler | null): void {
  mockRequestUrlHandler = handler;
}

export async function requestUrl(
  request: RequestUrlParam | string
): Promise<RequestUrlResponse> {
  if (mockRequestUrlHandler) {
    return mockRequestUrlHandler(request);
  }
  throw new Error(
    "requestUrl mock called without a configured handler in tests"
  );
}

export class TAbstractFile {
  vault: unknown;
  path: string;
  name: string;
  parent: TFolder | null = null;

  constructor(path = "") {
    this.path = path;
    const idx = path.lastIndexOf("/");
    this.name = idx >= 0 ? path.slice(idx + 1) : path;
  }
}

export class TFolder extends TAbstractFile {
  children: TAbstractFile[] = [];

  isRoot(): boolean {
    return !this.path || this.path === "/";
  }
}

export class TFile extends TAbstractFile {
  stat: { ctime: number; mtime: number; size: number };
  basename: string;
  extension: string;

  constructor(path = "", stat = { ctime: 0, mtime: 0, size: 0 }) {
    super(path);
    this.stat = stat;
    const dot = this.name.lastIndexOf(".");
    if (dot > 0) {
      this.basename = this.name.slice(0, dot);
      this.extension = this.name.slice(dot + 1);
    } else {
      this.basename = this.name;
      this.extension = "";
    }
  }
}

export class Vault {
  adapter: DataAdapter;
  configDir: string;
  private configStore = new Map<string, unknown>();

  constructor(adapter?: DataAdapter, configDir = ".obsidian") {
    this.adapter = adapter ?? new FileSystemAdapter("");
    this.configDir = configDir;
  }

  on(_name: string, _callback: (...args: unknown[]) => unknown): Record<string, unknown> {
    return {};
  }

  getFiles(): TFile[] {
    return [];
  }

  getAbstractFileByPath(_path: string): TAbstractFile | null {
    return null;
  }

  getConfig(key: string): unknown {
    return this.configStore.get(key);
  }

  setConfig(key: string, value: unknown): void {
    this.configStore.set(key, value);
  }

  async appendBinary(
    _file: TFile,
    _data: ArrayBuffer,
    _options?: DataWriteOptions
  ): Promise<void> {}
}

export class App {
  vault: Vault;
  workspace: Record<string, unknown>;
  metadataCache: Record<string, unknown>;
  fileManager: {
    trashFile: (file: TAbstractFile) => Promise<void>;
  };

  constructor(adapter?: DataAdapter, configDir = ".obsidian") {
    this.vault = new Vault(adapter, configDir);
    this.workspace = {
      onLayoutReady: (cb: () => unknown) => {
        cb();
      },
      on: (_name: string, _cb: (...args: unknown[]) => unknown) => ({}),
    };
    this.metadataCache = {};
    this.fileManager = {
      trashFile: async (_file: TAbstractFile): Promise<void> => {},
    };
  }
}

export class Tasks {
  private readonly items: Array<Promise<unknown>> = [];

  add(callback: () => Promise<unknown>): void {
    this.items.push(callback());
  }

  addPromise(promise: Promise<unknown>): void {
    this.items.push(promise);
  }

  isEmpty(): boolean {
    return this.items.length === 0;
  }

  async promise(): Promise<unknown> {
    await Promise.all(this.items);
    return undefined;
  }
}

export interface ObsidianProtocolData {
  action: string;
  [key: string]: string;
}

export class Plugin {
  app: App;
  manifest: Record<string, unknown>;
  private storedData: unknown = null;

  constructor(app?: App, manifest: Record<string, unknown> = {}) {
    this.app = app ?? new App();
    this.manifest = manifest;
  }

  async loadData(): Promise<unknown> {
    return this.storedData;
  }

  async saveData(data: unknown): Promise<void> {
    this.storedData = data;
  }

  addRibbonIcon(
    _icon: string,
    _title: string,
    _callback: (evt: MouseEvent) => unknown
  ): HTMLElement {
    return {
      setText: () => {},
      addClass: () => {},
      removeClass: () => {},
      toggleClass: () => {},
      setAttr: () => {},
      removeAttribute: () => {},
      addEventListener: () => {},
    } as unknown as HTMLElement;
  }

  addStatusBarItem(): HTMLElement {
    return {
      setText: () => {},
      addClass: () => {},
      removeClass: () => {},
      toggleClass: () => {},
      setAttr: () => {},
      removeAttribute: () => {},
      addEventListener: () => {},
    } as unknown as HTMLElement;
  }

  addCommand(_command: Record<string, unknown>): Record<string, unknown> {
    return _command;
  }

  addSettingTab(_settingTab: PluginSettingTab): void {}

  registerInterval(id: number): number {
    return id;
  }

  registerEvent(_eventRef: unknown): void {}

  registerDomEvent(
    el: EventTarget,
    type: string,
    callback: (this: HTMLElement, ev: Event) => unknown,
    options?: boolean | AddEventListenerOptions
  ): void {
    (el as { addEventListener?: (t: string, cb: unknown, opts?: unknown) => void })?.addEventListener?.(
      type,
      callback,
      options
    );
  }

  registerObsidianProtocolHandler(
    _action: string,
    _handler: (params: ObsidianProtocolData) => unknown
  ): void {}
}

export type SettingDefinitionItem<K extends string = string> = Record<
  string,
  unknown
> & {
  key?: K;
};

export class SettingTab {
  app: App;
  icon = "";
  containerEl: HTMLElement;
  settingItems: SettingDefinitionItem[] = [];

  constructor(app: App) {
    this.app = app;
    this.containerEl = {
      empty: () => {},
      createEl: () => ({}),
      createDiv: () => ({}),
    } as unknown as HTMLElement;
  }

  getSettingDefinitions(): SettingDefinitionItem[] {
    return [];
  }

  update(): void {
    this.settingItems = this.getSettingDefinitions();
  }

  refreshDomState(): void {}

  getControlValue(key: string): unknown {
    return this.app.vault.getConfig(key);
  }

  setControlValue(key: string, value: unknown): void | Promise<void> {
    this.app.vault.setConfig(key, value);
  }

  display(): void {}

  hide(): void {}
}

export class PluginSettingTab extends SettingTab {
  plugin: Plugin;

  constructor(app: App, plugin: Plugin) {
    super(app);
    this.plugin = plugin;
  }

  override getControlValue(key: string): unknown {
    const settings = (
      this.plugin as unknown as { settings?: Record<string, unknown> }
    ).settings;
    return settings ? settings[key] : undefined;
  }

  override setControlValue(key: string, value: unknown): void | Promise<void> {
    const settings = (
      this.plugin as unknown as { settings?: Record<string, unknown> }
    ).settings;
    if (settings) {
      settings[key] = value;
    }
  }
}

export class ButtonComponent {
  buttonEl: HTMLButtonElement;
  disabled = false;

  constructor(_containerEl?: HTMLElement) {
    this.buttonEl = {} as HTMLButtonElement;
  }

  setButtonText(_name: string): this {
    return this;
  }

  setIcon(_icon: string): this {
    return this;
  }

  setClass(_cls: string): this {
    return this;
  }

  setTooltip(_tooltip: string): this {
    return this;
  }

  setCta(): this {
    return this;
  }

  removeCta(): this {
    return this;
  }

  setWarning(): this {
    return this;
  }

  setDestructive(): this {
    return this;
  }

  removeDestructive(): this {
    return this;
  }

  setDisabled(disabled: boolean): this {
    this.disabled = disabled;
    return this;
  }

  onClick(_callback: (evt: MouseEvent) => unknown): this {
    return this;
  }

  then(cb: (component: this) => unknown): this {
    cb(this);
    return this;
  }
}

export class Setting {
  settingEl: HTMLElement;

  constructor(_containerEl: HTMLElement) {
    this.settingEl = {} as HTMLElement;
  }

  setName(_name: string): this {
    return this;
  }

  setDesc(_desc: string | DocumentFragment): this {
    return this;
  }

  setHeading(): this {
    return this;
  }

  setClass(_cls: string): this {
    return this;
  }

  setDisabled(_disabled: boolean): this {
    return this;
  }

  addText(cb: (component: Record<string, unknown>) => unknown): this {
    const comp: Record<string, unknown> = {
      inputEl: { type: "text" },
      setPlaceholder: () => comp,
      setValue: () => comp,
      onChange: () => comp,
      setDisabled: () => comp,
    };
    cb(comp);
    return this;
  }

  addTextArea(cb: (component: Record<string, unknown>) => unknown): this {
    const comp: Record<string, unknown> = {
      inputEl: { rows: 4, addClass: () => {}, classList: { add: () => {} } },
      setPlaceholder: () => comp,
      setValue: () => comp,
      onChange: () => comp,
      setDisabled: () => comp,
    };
    cb(comp);
    return this;
  }

  addToggle(cb: (component: Record<string, unknown>) => unknown): this {
    const comp: Record<string, unknown> = {
      setValue: () => comp,
      onChange: () => comp,
      setDisabled: () => comp,
    };
    cb(comp);
    return this;
  }

  addDropdown(cb: (component: Record<string, unknown>) => unknown): this {
    const comp: Record<string, unknown> = {
      addOption: () => comp,
      addOptions: () => comp,
      setValue: () => comp,
      onChange: () => comp,
      setDisabled: () => comp,
    };
    cb(comp);
    return this;
  }

  addButton(cb: (component: ButtonComponent) => unknown): this {
    const comp = new ButtonComponent();
    cb(comp);
    return this;
  }

  then(cb: (setting: this) => unknown): this {
    cb(this);
    return this;
  }
}

export class Modal {
  app: App;
  contentEl: HTMLElement;
  titleEl: HTMLElement;
  modalEl: HTMLElement;

  constructor(app: App) {
    this.app = app;
    const makeEl = () =>
      ({
        empty: () => {},
        createEl: () => makeEl(),
        createDiv: () => makeEl(),
        createSpan: () => makeEl(),
        setText: () => {},
        addClass: () => {},
        removeClass: () => {},
      }) as unknown as HTMLElement;
    this.contentEl = makeEl();
    this.titleEl = makeEl();
    this.modalEl = makeEl();
  }

  open(): void {
    this.onOpen();
  }

  close(): void {
    this.onClose();
  }

  onOpen(): void {}

  onClose(): void {}
}

export class Notice {
  message: string | DocumentFragment;

  constructor(message: string | DocumentFragment, _timeout?: number) {
    this.message = message;
  }

  setMessage(message: string | DocumentFragment): this {
    this.message = message;
    return this;
  }

  hide(): void {}
}

export function setIcon(_parent: HTMLElement, _iconId: string): void {}
