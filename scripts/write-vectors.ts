import { writeFileSync } from "node:fs";
import { hexToBytes, type Hex } from "../src/bytes.ts";
import { paymentRequestId } from "../src/bind.ts";
import { addressOfKey, signTypedData, typedDataDigest } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import { amountCommitment, locatorCommitment, timeCommitment } from "../src/commit.ts";
import { canonicalDigest } from "../src/canonical.ts";
import {
  PRESENTATION_FIELDS,
  RECEIPT_FIELDS,
  presentationDomain,
  receiptDigest,
  receiptDomain,
} from "../src/receipt.ts";
import { scalarFromLabel } from "../src/stealth.ts";
import { NATIVE_ASSET, type PaymentOpenings, type PaymentReceiptPayload } from "../src/types.ts";

const seed = hexToBytes("0x" + "11".repeat(32));
const payerKey = scalarFromLabel(seed, "payer-wallet");
const providerKey = scalarFromLabel(seed, "provider-wallet");
const registry = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" as Hex;
const settlement = "0x1111111111111111111111111111111111111111" as Hex;
const registryId = agentRegistryId(1, registry);
const payerWallet = addressOfKey(payerKey);
const providerWallet = addressOfKey(providerKey);
const challengeId = "0xc1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80" as Hex;
const preimage = "0xd4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c" as Hex;
const requestId = paymentRequestId({
  challengeId,
  payerAgentRegistry: registryId,
  payerAgentId: "7",
  preimage,
});

const openings: PaymentOpenings = {
  locatorSalt: "0xa1b2c3d4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f801" as Hex,
  amountSalt: "0xa2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8021" as Hex,
  timeSalt: "0xa3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708193" as Hex,
  txHash: ("0x" + "ab".repeat(32)) as Hex,
  stealthAddress: "0x3333333333333333333333333333333333333333",
  announcementPubKey: ("0x02" + "44".repeat(32)) as Hex,
  viewTag: 17,
  asset: NATIVE_ASSET,
  amount: "1000",
  requestId,
  challengeId,
  preimage,
  resource: "https://provider.example/resource",
  paidAt: 1_700_000_000,
};

const payload: PaymentReceiptPayload = {
  version: 3,
  chainId: 1,
  settlement,
  payerAgentRegistry: registryId,
  payerAgentId: "7",
  providerAgentRegistry: registryId,
  providerAgentId: "9",
  payerOwnerAtIssuance: payerWallet,
  providerOwnerAtAnchor: providerWallet,
  providerWalletAtAnchor: providerWallet,
  anchorBlock: 1,
  receiptId: ("0x" + "66".repeat(32)) as Hex,
  locatorCommitment: locatorCommitment({ chainId: 1, settlement }, openings),
  amountCommitment: amountCommitment(openings),
  timeCommitment: timeCommitment(openings),
};

const digest = receiptDigest(payload);
const receiptSignature = signTypedData(receiptDomain(1, settlement), "PaymentReceipt", RECEIPT_FIELDS, payload as unknown as Record<string, unknown>, providerKey);

const challenge = {
  audience: "marketplace.example",
  nonce: ("0x" + "77".repeat(32)) as Hex,
  expiresAt: 1_700_000_600,
  chainId: 1,
  payerAgentRegistry: registryId,
  payerAgentId: "7",
  mode: "attested",
  requireAmount: false,
  requireTime: false,
  timeFrom: 0,
  timeTo: 0,
};
const choice = { mode: "attested", revealAmount: false, revealTime: false };
const revealed = {};
const presentationMessage = {
  receiptDigest: digest,
  audience: challenge.audience,
  nonce: challenge.nonce,
  expiresAt: challenge.expiresAt,
  chainId: challenge.chainId,
  payerAgentRegistry: challenge.payerAgentRegistry,
  payerAgentId: challenge.payerAgentId,
  mode: challenge.mode,
  requireAmount: challenge.requireAmount,
  requireTime: challenge.requireTime,
  timeFrom: challenge.timeFrom,
  timeTo: challenge.timeTo,
  revealAmount: choice.revealAmount,
  revealTime: choice.revealTime,
  revealedDigest: canonicalDigest(revealed),
};
const presentationDigest = typedDataDigest(presentationDomain(1, registry), "ReceiptPresentation", PRESENTATION_FIELDS, presentationMessage);
const presentationSignature = signTypedData(presentationDomain(1, registry), "ReceiptPresentation", PRESENTATION_FIELDS, presentationMessage, payerKey);

const vectors = {
  note: "Deterministic vectors from public development keys. Not for live funds. Attested disclosure hides the transaction and stealth address.",
  payerWallet,
  providerWallet,
  openings,
  payload,
  locatorCommitment: payload.locatorCommitment,
  amountCommitment: payload.amountCommitment,
  timeCommitment: payload.timeCommitment,
  receiptDigest: digest,
  receiptSignature,
  challenge,
  choice,
  revealed,
  presentationDigest,
  presentationSignature,
};

writeFileSync(new URL("../vectors/receipt-v3.json", import.meta.url), JSON.stringify(vectors, null, 2) + "\n");
console.log("wrote vectors/receipt-v3.json");
