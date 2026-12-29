import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decodeMetaAddress,
  deriveStealthAddress,
  encodeMetaAddress,
  metaOf,
  providerKeysFromSeed,
} from "../src/stealth.ts";
import { hexToBytes } from "../src/bytes.ts";

type Counter = { calls: string[] };

function installSpies(): { c: Counter; restore: () => void } {
  const c: Counter = { calls: [] };
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => {
    c.calls.push("fetch:" + String(a[0]));
    throw new Error("outbound fetch");
  });
  spy("XMLHttpRequest", class {
    open() {
      c.calls.push("xhr");
    }
    send() {
      c.calls.push("xhr");
    }
  });
  spy("WebSocket", class {
    constructor(u: unknown) {
      c.calls.push("ws:" + String(u));
    }
  });
  spy("indexedDB", {
    open: () => {
      c.calls.push("indexedDB.open");
    },
    deleteDatabase: () => {
      c.calls.push("indexedDB.delete");
    },
  });
  const storage = () => ({
    getItem: (k: string) => {
      c.calls.push("storage.get:" + k);
      return null;
    },
    setItem: (k: string) => {
      c.calls.push("storage.set:" + k);
    },
    removeItem: (k: string) => {
      c.calls.push("storage.remove:" + k);
    },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: {
      writeText: async () => {
        c.calls.push("clipboard.write");
      },
      readText: async () => {
        c.calls.push("clipboard.read");
        return "";
      },
    },
    sendBeacon: () => {
      c.calls.push("beacon");
      return true;
    },
  });
  return {
    c,
    restore: () => {
      for (const [name, desc] of saved) {
        if (desc) Object.defineProperty(g, name, desc);
        else delete g[name];
      }
    },
  };
}

test("deriving a stealth receive address makes 0 outbound calls and 0 writes", () => {
  const { c, restore } = installSpies();
  try {
    const keys = providerKeysFromSeed(hexToBytes("0x" + "22".repeat(32)));
    const meta = encodeMetaAddress(metaOf(keys));
    const decoded = decodeMetaAddress(meta);
    for (let i = 0; i < 8; i++) deriveStealthAddress(decoded);
    assert.deepEqual(c.calls, []);
  } finally {
    restore();
  }
});
