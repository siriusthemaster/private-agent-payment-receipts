import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8, type Hex } from "./bytes.ts";

/** About one day of Ethereum blocks. The public anchor never names a finer payment block. */
export const EPOCH_BLOCKS = 7200;

export function epochStart(blockNumber: number): number {
  if (!Number.isInteger(blockNumber) || blockNumber < 0) throw new Error("bad block number");
  return blockNumber - (blockNumber % EPOCH_BLOCKS);
}

export function anchorBlock(paymentBlock: number, walletSetBlock: number): number {
  return Math.max(epochStart(paymentBlock), walletSetBlock);
}

export function paymentRequestId(input: {
  challengeId: Hex;
  payerAgentRegistry: string;
  payerAgentId: string;
  preimage: Hex;
}): Hex {
  return bytesToHex(
    keccak_256(
      utf8(
        JSON.stringify({
          v: 3,
          kind: "payment-bind",
          challengeId: input.challengeId.toLowerCase(),
          payerAgentRegistry: input.payerAgentRegistry,
          payerAgentId: input.payerAgentId,
          preimage: input.preimage.toLowerCase(),
        }),
      ),
    ),
  );
}

export function isBytes32(value: unknown): value is Hex {
  return typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value);
}

export function isWeakSalt(salt: unknown): boolean {
  if (!isBytes32(salt)) return true;
  const body = salt.slice(2).toLowerCase();
  if (/^0+$/.test(body) || /^f+$/.test(body)) return true;
  return new Set(body.match(/.{2}/g) ?? []).size < 4;
}
