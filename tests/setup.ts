import { webcrypto } from "node:crypto";

if (typeof globalThis.crypto === "undefined") {
  Object.defineProperty(globalThis, "crypto", {
    value: webcrypto,
    configurable: true,
    writable: true,
  });
}

if (typeof (globalThis as Record<string, unknown>).open === "undefined") {
  Object.defineProperty(globalThis, "open", {
    value: () => null,
    configurable: true,
    writable: true,
  });
}

if (typeof globalThis.window === "undefined") {
  Object.defineProperty(globalThis, "window", {
    value: globalThis,
    configurable: true,
    writable: true,
  });
}

type DocListener = (ev?: unknown) => unknown;
const activeDocListeners: Record<string, DocListener[]> = {};

const mockActiveDocument = {
  visibilityState: "visible",
  addEventListener(type: string, cb: DocListener) {
    if (!activeDocListeners[type]) {
      activeDocListeners[type] = [];
    }
    activeDocListeners[type].push(cb);
  },
  removeEventListener(type: string, cb: DocListener) {
    const list = activeDocListeners[type];
    if (!list) {
      return;
    }
    activeDocListeners[type] = list.filter((fn) => fn !== cb);
  },
  dispatchEvent(ev: { type?: string } | string) {
    const type = typeof ev === "string" ? ev : (ev?.type ?? "");
    const list = activeDocListeners[type] ?? [];
    for (const fn of [...list]) {
      fn(ev);
    }
    return true;
  },
};

if (typeof (globalThis as Record<string, unknown>).activeDocument === "undefined") {
  Object.defineProperty(globalThis, "activeDocument", {
    value: mockActiveDocument,
    configurable: true,
    writable: true,
  });
}
