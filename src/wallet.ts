import { normalizeAddress, type Hex } from "./bytes.ts";
import { recoverTypedData, type Eip712Domain, type TypedField } from "./eip712.ts";
import type { BlockTag, RegistryReader } from "./types.ts";
import { ERC1271_MAGIC, ZERO_ADDRESS } from "./types.ts";

export function isEoaCode(code: string): boolean {
  const c = code.toLowerCase();
  if (c === "0x" || c === "0x0" || c === "") return true;
  // EIP-7702 delegation indicator: 0xef0100 followed by 20 bytes.
  return /^0xef0100[0-9a-f]{40}$/.test(c);
}

export async function verifyWalletSignature(opts: {
  registry: RegistryReader;
  wallet: Hex;
  domain: Eip712Domain;
  primaryType: string;
  fields: TypedField[];
  message: Record<string, unknown>;
  signature: Hex;
  digest: Hex;
  block?: BlockTag;
}): Promise<boolean> {
  const wallet = normalizeAddress(opts.wallet);
  if (wallet === ZERO_ADDRESS) return false;
  const code = await opts.registry.code(wallet, opts.block ?? "latest");
  if (isEoaCode(code)) {
    const recovered = recoverTypedData(opts.domain, opts.primaryType, opts.fields, opts.message, opts.signature);
    return recovered !== null && recovered === wallet;
  }
  return opts.registry.isValidSignature(wallet, opts.digest, opts.signature, opts.block ?? "latest");
}

export function erc1271Accepted(result: string | null): boolean {
  if (!result || result.length < 10) return false;
  return result.slice(0, 10).toLowerCase() === ERC1271_MAGIC;
}
