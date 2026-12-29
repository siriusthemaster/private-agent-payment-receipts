import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, utf8, type Hex } from "./bytes.ts";
import type { PaymentOpenings, PaymentReceiptPayload } from "./types.ts";

function digest(value: unknown): Hex {
  return bytesToHex(keccak_256(utf8(JSON.stringify(value))));
}

export function locatorCommitment(payload: Pick<PaymentReceiptPayload, "chainId" | "settlement">, openings: PaymentOpenings): Hex {
  return digest({
    v: 3,
    kind: "locator",
    salt: openings.locatorSalt.toLowerCase(),
    chainId: payload.chainId,
    settlement: payload.settlement.toLowerCase(),
    txHash: openings.txHash.toLowerCase(),
    stealthAddress: openings.stealthAddress.toLowerCase(),
    announcementPubKey: openings.announcementPubKey.toLowerCase(),
    viewTag: openings.viewTag,
    requestId: openings.requestId.toLowerCase(),
    challengeId: openings.challengeId.toLowerCase(),
    preimage: openings.preimage.toLowerCase(),
    resource: openings.resource,
  });
}

export function amountCommitment(openings: PaymentOpenings): Hex {
  return digest({
    v: 3,
    kind: "amount",
    salt: openings.amountSalt.toLowerCase(),
    asset: openings.asset.toLowerCase(),
    amount: openings.amount,
  });
}

export function timeCommitment(openings: PaymentOpenings): Hex {
  return digest({
    v: 3,
    kind: "time",
    salt: openings.timeSalt.toLowerCase(),
    paidAt: openings.paidAt,
  });
}
