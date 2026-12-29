/** Minimal ABI helpers for the settlement contract and the ERC-8004 identity registry. */
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8, type Hex } from "./bytes.ts";

export function selector(sig: string): Hex {
  return bytesToHex(keccak_256(utf8(sig)).slice(0, 4));
}

export function topic(sig: string): Hex {
  return bytesToHex(keccak_256(utf8(sig)));
}

function wordAddress(addr: string): Uint8Array {
  const hex = addr.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(hex)) throw new Error("abi: bad address");
  return hexToBytes(hex.padStart(64, "0"));
}

function wordUint(n: bigint): Uint8Array {
  return hexToBytes("0x" + n.toString(16).padStart(64, "0"));
}

function padRight(data: Uint8Array): Uint8Array {
  const n = Math.ceil(data.length / 32) * 32;
  const out = new Uint8Array(n);
  out.set(data);
  return out;
}

function encodeBytes(data: Uint8Array): Uint8Array {
  return concatBytes(wordUint(BigInt(data.length)), padRight(data));
}

export function encodePayNative(stealth: Hex, announcementPubKey: Hex, metadata: Hex, requestId: Hex): Hex {
  const pub = hexToBytes(announcementPubKey);
  const meta = hexToBytes(metadata);
  const head = concatBytes(
    hexToBytes(selector("payNative(address,bytes,bytes,bytes32)")),
    wordAddress(stealth),
    wordUint(128n),
    wordUint(128n + 32n + BigInt(padRight(pub).length)),
    hexToBytes(requestId),
  );
  return bytesToHex(concatBytes(head, encodeBytes(pub), encodeBytes(meta)));
}

export function encodeRegister(agentURI: string): Hex {
  const uri = utf8(agentURI);
  return bytesToHex(
    concatBytes(hexToBytes(selector("register(string)")), wordUint(32n), encodeBytes(uri)),
  );
}

export function encodeOwnerOf(agentId: bigint): Hex {
  return bytesToHex(concatBytes(hexToBytes(selector("ownerOf(uint256)")), wordUint(agentId)));
}

export function encodeGetAgentWallet(agentId: bigint): Hex {
  return bytesToHex(concatBytes(hexToBytes(selector("getAgentWallet(uint256)")), wordUint(agentId)));
}

export function encodeSetAgentWallet(agentId: bigint, newWallet: Hex, deadline: bigint, signature: Hex): Hex {
  const sig = hexToBytes(signature);
  return bytesToHex(
    concatBytes(
      hexToBytes(selector("setAgentWallet(uint256,address,uint256,bytes)")),
      wordUint(agentId),
      wordAddress(newWallet),
      wordUint(deadline),
      wordUint(128n),
      encodeBytes(sig),
    ),
  );
}

export function encodeIsValidSignature(digest: Hex, signature: Hex): Hex {
  const sig = hexToBytes(signature);
  return bytesToHex(
    concatBytes(
      hexToBytes(selector("isValidSignature(bytes32,bytes)")),
      hexToBytes(digest),
      wordUint(64n),
      encodeBytes(sig),
    ),
  );
}

export function encodeTransferFrom(from: Hex, to: Hex, agentId: bigint): Hex {
  return bytesToHex(
    concatBytes(hexToBytes(selector("transferFrom(address,address,uint256)")), wordAddress(from), wordAddress(to), wordUint(agentId)),
  );
}

export function decodeAddressWord(word: string): Hex {
  const h = word.startsWith("0x") ? word.slice(2) : word;
  if (h.length < 40) throw new Error("abi: short address word");
  return ("0x" + h.slice(-40)).toLowerCase() as Hex;
}

export function decodeUint(word: string): bigint {
  return BigInt(word);
}

export const TOPIC_ANNOUNCEMENT = topic("Announcement(uint256,address,address,bytes,bytes)");
export const TOPIC_STEALTH_PAYMENT = topic("StealthPayment(address,address,address,uint256,bytes32)");
export const TOPIC_TRANSFER = topic("Transfer(address,address,uint256)");
export const TOPIC_METADATA_SET = topic("MetadataSet(uint256,string,string,bytes)");
export const TOPIC_AGENT_WALLET_KEY = topic("agentWallet");

export type RpcLog = {
  address: string;
  topics: string[];
  data: string;
  logIndex: string;
  transactionHash: string;
};

function readBytes(data: Uint8Array, offset: number): Uint8Array {
  const len = Number(BigInt(bytesToHex(data.slice(offset, offset + 32))));
  return data.slice(offset + 32, offset + 32 + len);
}

export function decodeAnnouncement(log: RpcLog): {
  schemeId: bigint;
  stealthAddress: Hex;
  caller: Hex;
  announcementPubKey: Hex;
  metadata: Hex;
} {
  if (log.topics[0]?.toLowerCase() !== TOPIC_ANNOUNCEMENT) throw new Error("not an announcement");
  const data = hexToBytes(log.data);
  const pubOff = Number(BigInt(bytesToHex(data.slice(0, 32))));
  const metaOff = Number(BigInt(bytesToHex(data.slice(32, 64))));
  return {
    schemeId: BigInt(log.topics[1] ?? "0x0"),
    stealthAddress: decodeAddressWord(log.topics[2] ?? "0x"),
    caller: decodeAddressWord(log.topics[3] ?? "0x"),
    announcementPubKey: bytesToHex(readBytes(data, pubOff)),
    metadata: bytesToHex(readBytes(data, metaOff)),
  };
}

export function decodeStealthPayment(log: RpcLog): {
  stealthAddress: Hex;
  asset: Hex;
  payer: Hex;
  amount: bigint;
  requestId: Hex;
} {
  if (log.topics[0]?.toLowerCase() !== TOPIC_STEALTH_PAYMENT) throw new Error("not a stealth payment");
  const data = hexToBytes(log.data);
  return {
    stealthAddress: decodeAddressWord(log.topics[1] ?? "0x"),
    asset: decodeAddressWord(log.topics[2] ?? "0x"),
    payer: decodeAddressWord(log.topics[3] ?? "0x"),
    amount: BigInt(bytesToHex(data.slice(0, 32))),
    requestId: bytesToHex(data.slice(32, 64)),
  };
}

export function decodeMintedAgentId(logs: RpcLog[], registry: string): bigint | null {
  const reg = registry.toLowerCase();
  for (const log of logs) {
    if (log.address.toLowerCase() !== reg) continue;
    if (log.topics[0]?.toLowerCase() !== TOPIC_TRANSFER) continue;
    if (decodeAddressWord(log.topics[1] ?? "0x") !== "0x0000000000000000000000000000000000000000") continue;
    return BigInt(log.topics[3] ?? "0x0");
  }
  return null;
}
