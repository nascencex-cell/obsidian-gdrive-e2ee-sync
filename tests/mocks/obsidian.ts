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
  mkdir(normalizedPath: string): Promise<void>;
  remove(normalizedPath: string): Promise<void>;
  rename(normalizedPath: string, normalizedNewPath: string): Promise<void>;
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

  async mkdir(_normalizedPath: string): Promise<void> {}

  async remove(_normalizedPath: string): Promise<void> {}

  async rename(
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
  parent: TAbstractFile | null = null;

  constructor(path = "") {
    this.path = path;
    const idx = path.lastIndexOf("/");
    this.name = idx >= 0 ? path.slice(idx + 1) : path;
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

export class App {
  vault: {
    adapter: DataAdapter;
    on: (name: string, callback: (...args: unknown[]) => unknown) => unknown;
    getFiles: () => TFile[];
    getAbstractFileByPath: (path: string) => TAbstractFile | null;
  };
  workspace: Record<string, unknown>;
  metadataCache: Record<string, unknown>;

  constructor(adapter?: DataAdapter) {
    this.vault = {
      adapter: adapter ?? new FileSystemAdapter(""),
      on: () => ({}),
      getFiles: () => [],
      getAbstractFileByPath: () => null,
    };
    this.workspace = {};
    this.metadataCache = {};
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
    return {} as HTMLElement;
  }

  addStatusBarItem(): HTMLElement {
    return {
      setText: () => {},
      addClass: () => {},
      removeClass: () => {},
      setAttr: () => {},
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

  registerObsidianProtocolHandler(
    _action: string,
    _handler: (params: ObsidianProtocolData) => unknown
  ): void {}
}

export class PluginSettingTab {
  app: App;
  plugin: Plugin;
  containerEl: HTMLElement;

  constructor(app: App, plugin: Plugin) {
    this.app = app;
    this.plugin = plugin;
    this.containerEl = {
      empty: () => {},
      createEl: () => ({}),
      createDiv: () => ({}),
    } as unknown as HTMLElement;
  }

  display(): void {}

  hide(): void {}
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
      inputEl: { classList: { add: () => {} } },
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

  addButton(cb: (component: Record<string, unknown>) => unknown): this {
    const comp: Record<string, unknown> = {
      setButtonText: () => comp,
      setCta: () => comp,
      setWarning: () => comp,
      setDisabled: () => comp,
      onClick: () => comp,
    };
    cb(comp);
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
        setText: () => {},
        addClass: () => {},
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
