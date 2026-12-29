/**
 * Minimal EIP-712 hashing and secp256k1 signing for the receipt types.
 * Pure and local. No RPC.
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex, concatBytes, hexToBytes, utf8, type Hex } from "./bytes.ts";
import { addressOfPrivateKey, recoverCompressed, signDigest } from "./stealth.ts";

export type TypedField = { name: string; type: string };

export type Eip712Domain = {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: Hex;
};

const DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

function keccak(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

function pad32(bytes: Uint8Array): Uint8Array {
  if (bytes.length > 32) throw new Error("eip712: value longer than 32 bytes");
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

function uintWord(value: bigint | number): Uint8Array {
  const n = typeof value === "number" ? BigInt(value) : value;
  if (n < 0n) throw new Error("eip712: negative integer");
  const hex = n.toString(16);
  return pad32(hexToBytes("0x" + (hex.length % 2 === 0 ? hex : "0" + hex)));
}

function addressWord(addr: string): Uint8Array {
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) throw new Error("eip712: bad address");
  return pad32(hexToBytes(addr));
}

function encodeField(type: string, value: unknown): Uint8Array {
  if (type === "string") {
    if (typeof value !== "string") throw new Error("eip712: expected string");
    return keccak(utf8(value));
  }
  if (type === "bytes") {
    if (typeof value !== "string") throw new Error("eip712: expected bytes hex");
    return keccak(hexToBytes(value));
  }
  if (type === "bytes32") {
    if (typeof value !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(value)) throw new Error("eip712: bad bytes32");
    return hexToBytes(value);
  }
  if (type === "address") {
    if (typeof value !== "string") throw new Error("eip712: expected address");
    return addressWord(value);
  }
  if (type === "bool") {
    if (typeof value !== "boolean") throw new Error("eip712: expected bool");
    return uintWord(value ? 1n : 0n);
  }
  if (type === "uint8" || type === "uint256" || type === "uint64") {
    if (typeof value === "bigint") return uintWord(value);
    if (typeof value === "number" && Number.isSafeInteger(value)) return uintWord(value);
    if (typeof value === "string" && /^[0-9]+$/.test(value)) return uintWord(BigInt(value));
    throw new Error("eip712: expected integer for " + type);
  }
  throw new Error("eip712: unsupported type " + type);
}

export function typeHash(primaryType: string, fields: TypedField[]): Uint8Array {
  const sig = primaryType + "(" + fields.map((f) => f.type + " " + f.name).join(",") + ")";
  return keccak(utf8(sig));
}

export function hashStruct(primaryType: string, fields: TypedField[], message: Record<string, unknown>): Uint8Array {
  const parts: Uint8Array[] = [typeHash(primaryType, fields)];
  for (const f of fields) parts.push(encodeField(f.type, message[f.name]));
  return keccak(concatBytes(...parts));
}

export function domainSeparator(domain: Eip712Domain): Uint8Array {
  return keccak(
    concatBytes(
      keccak(utf8(DOMAIN_TYPE)),
      keccak(utf8(domain.name)),
      keccak(utf8(domain.version)),
      uintWord(domain.chainId),
      addressWord(domain.verifyingContract),
    ),
  );
}

export function typedDataDigest(
  domain: Eip712Domain,
  primaryType: string,
  fields: TypedField[],
  message: Record<string, unknown>,
): Hex {
  const digest = keccak(concatBytes(new Uint8Array([0x19, 0x01]), domainSeparator(domain), hashStruct(primaryType, fields, message)));
  return bytesToHex(digest);
}

export function signTypedData(
  domain: Eip712Domain,
  primaryType: string,
  fields: TypedField[],
  message: Record<string, unknown>,
  privateKey: Uint8Array,
): Hex {
  return bytesToHex(signDigest(hexToBytes(typedDataDigest(domain, primaryType, fields, message)), privateKey));
}

export function recoverDigest(digest: Hex, signature: string): Hex | null {
  let sig: Uint8Array;
  try {
    sig = hexToBytes(signature);
  } catch {
    return null;
  }
  const pub = recoverCompressed(hexToBytes(digest), sig);
  if (pub === null) return null;
  try {
    const point = secp256k1.ProjectivePoint.fromHex(pub);
    const uncompressed = point.toRawBytes(false);
    return bytesToHex(keccak_256(uncompressed.slice(1)).slice(12));
  } catch {
    return null;
  }
}

export function recoverTypedData(
  domain: Eip712Domain,
  primaryType: string,
  fields: TypedField[],
  message: Record<string, unknown>,
  signature: string,
): Hex | null {
  let sig: Uint8Array;
  try {
    sig = hexToBytes(signature);
  } catch {
    return null;
  }
  const pub = recoverCompressed(hexToBytes(typedDataDigest(domain, primaryType, fields, message)), sig);
  if (pub === null) return null;
  try {
    const point = secp256k1.ProjectivePoint.fromHex(pub);
    const uncompressed = point.toRawBytes(false);
    return bytesToHex(keccak_256(uncompressed.slice(1)).slice(12));
  } catch {
    return null;
  }
}

export function addressOfKey(privateKey: Uint8Array): Hex {
  return addressOfPrivateKey(privateKey);
}
