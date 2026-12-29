import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8, type Hex } from "./bytes.ts";

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === "object") {
    const input = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(input).sort()) out[key] = sortValue(input[key]);
    return out;
  }
  return value;
}

export function canonicalDigest(value: unknown): Hex {
  return bytesToHex(keccak_256(utf8(canonicalJson(value))));
}
