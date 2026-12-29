import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { canonicalJson } from "./canonical.ts";
import type { PresentationChallenge } from "./types.ts";

export type ChallengeStore = {
  issue(challenge: PresentationChallenge): void;
  /** Accept only an exact stored challenge, and consume it once. */
  inspect(challenge: PresentationChallenge): "ok" | "unknown" | "mismatch" | "replay";
  consumeExact(challenge: PresentationChallenge): "ok" | "unknown" | "mismatch" | "replay";
};

export type IssuedStore = {
  /** Reserve one receipt slot for a payment. Returns false if already reserved or issued. */
  reserve(paymentKey: string): boolean;
  release(paymentKey: string): void;
  rememberSalt(salt: string): boolean;
  forgetSalt(salt: string): void;
};

type ChallengeRecord = { challenge: PresentationChallenge; consumed: boolean };

export class MemoryChallengeStore implements ChallengeStore {
  protected readonly rows = new Map<string, ChallengeRecord>();

  issue(challenge: PresentationChallenge): void {
    const key = challenge.nonce.toLowerCase();
    if (this.rows.has(key)) throw new Error("challenge nonce already issued");
    this.rows.set(key, { challenge: structuredClone(challenge), consumed: false });
    this.persist();
  }

  inspect(challenge: PresentationChallenge): "ok" | "unknown" | "mismatch" | "replay" {
    const row = this.rows.get(challenge.nonce.toLowerCase());
    if (!row) return "unknown";
    if (canonicalJson(row.challenge) !== canonicalJson(challenge)) return "mismatch";
    if (row.consumed) return "replay";
    return "ok";
  }

  consumeExact(challenge: PresentationChallenge): "ok" | "unknown" | "mismatch" | "replay" {
    const status = this.inspect(challenge);
    if (status !== "ok") return status;
    this.rows.get(challenge.nonce.toLowerCase())!.consumed = true;
    this.persist();
    return "ok";
  }

  protected persist(): void {}
}

export class MemoryIssuedStore implements IssuedStore {
  protected readonly payments = new Set<string>();
  protected readonly salts = new Set<string>();

  reserve(paymentKey: string): boolean {
    const key = paymentKey.toLowerCase();
    if (this.payments.has(key)) return false;
    this.payments.add(key);
    this.persist();
    return true;
  }

  release(paymentKey: string): void {
    this.payments.delete(paymentKey.toLowerCase());
    this.persist();
  }

  rememberSalt(salt: string): boolean {
    const key = salt.toLowerCase();
    if (this.salts.has(key)) return false;
    this.salts.add(key);
    this.persist();
    return true;
  }

  forgetSalt(salt: string): void {
    this.salts.delete(salt.toLowerCase());
    this.persist();
  }

  protected persist(): void {}
}

function writeAtomic(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = path + ".tmp";
  writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n");
  renameSync(tmp, path);
}

function readJson<T>(path: string, fallback: T): T {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch {
    return fallback;
  }
}

export class FileChallengeStore extends MemoryChallengeStore {
  constructor(private readonly path: string) {
    super();
    const saved = readJson<Record<string, ChallengeRecord>>(path, {});
    for (const [key, row] of Object.entries(saved)) this.rows.set(key, row);
  }

  protected override persist(): void {
    writeAtomic(this.path, Object.fromEntries(this.rows));
  }
}

export class FileIssuedStore extends MemoryIssuedStore {
  constructor(private readonly path: string) {
    super();
    const saved = readJson<{ payments: string[]; salts: string[] }>(path, { payments: [], salts: [] });
    for (const key of saved.payments) this.payments.add(key);
    for (const salt of saved.salts) this.salts.add(salt);
  }

  protected override persist(): void {
    writeAtomic(this.path, { payments: [...this.payments], salts: [...this.salts] });
  }
}

export function paymentKey(chainId: number, settlement: string, txHash: string): string {
  return chainId + ":" + settlement.toLowerCase() + ":" + txHash.toLowerCase();
}
