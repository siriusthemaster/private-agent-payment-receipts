import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { disclosureReport } from "../src/disclosure.ts";
import { verifyPresentation } from "../src/receipt.ts";
import { makeFixture, TX_HASH, verifyCtx } from "./helpers.ts";

test("attested disclosure verifies without revealing the transaction or stealth address", async () => {
  const f = await makeFixture();
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.mode, "attested");
  assert.equal(result.txHash, null);
  assert.equal(result.amount, null);
  assert.equal(result.disclosure.zeroKnowledge, false);
  const blob = JSON.stringify(f.presentation).toLowerCase();
  assert.equal(blob.includes(TX_HASH), false);
  assert.equal(blob.includes(f.facts.stealthAddress), false);
  assert.equal(blob.includes(f.facts.requestId), false);
});

test("attested disclosure can open amount and time without the locator", async () => {
  const f = await makeFixture({ choice: { mode: "attested", revealAmount: true, revealTime: true } });
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.amount, "1000");
  assert.equal(result.paidAt, 1_700_000_000);
  const blob = JSON.stringify(f.presentation).toLowerCase();
  assert.equal(blob.includes(TX_HASH), false);
  assert.equal(blob.includes(f.facts.stealthAddress), false);
});

test("on-chain disclosure opens commitments and checks the payment", async () => {
  const f = await makeFixture({ choice: { mode: "onchain", revealAmount: true, revealTime: true } });
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.txHash, TX_HASH);
  assert.equal(result.disclosure.mode, "onchain");
  assert.ok(result.disclosure.reveals.some((line) => line.includes("settlement sender")));
});

test("disclosure reports state the trust tradeoff and are not zero knowledge", () => {
  const attested = disclosureReport({ mode: "attested", revealAmount: false, revealTime: false });
  const onchain = disclosureReport({ mode: "onchain", revealAmount: true, revealTime: true });
  assert.equal(attested.zeroKnowledge, false);
  assert.equal(onchain.zeroKnowledge, false);
  assert.match(attested.trust, /trusts the provider/i);
  assert.match(onchain.trust, /checks the opened payment on chain/i);
  assert.ok(attested.hides.includes("transaction hash"));
  assert.ok(onchain.reveals.some((line) => line.includes("transaction hash")));
  assert.equal(attested.hides.includes("a zero-knowledge proof"), false);
  assert.equal(JSON.stringify(attested).toLowerCase().includes("eph"), false);
});

test("published vectors match the library digests", async () => {
  const vectors = JSON.parse(readFileSync(new URL("../vectors/receipt-v3.json", import.meta.url), "utf8")) as {
    payload: Parameters<typeof receiptDigest>[0];
    receiptDigest: string;
    presentationDigest: string;
    receiptSignature: string;
    presentationSignature: string;
    providerWallet: string;
    payerWallet: string;
    locatorCommitment: string;
    amountCommitment: string;
    timeCommitment: string;
    challenge: Record<string, unknown>;
    choice: { mode: string; revealAmount: boolean; revealTime: boolean };
    revealed: unknown;
  };
  const { receiptDigest, RECEIPT_FIELDS, PRESENTATION_FIELDS, receiptDomain, presentationDomain } = await import("../src/receipt.ts");
  const { recoverTypedData, typedDataDigest } = await import("../src/eip712.ts");
  const { canonicalDigest } = await import("../src/canonical.ts");
  assert.equal(receiptDigest(vectors.payload), vectors.receiptDigest);
  assert.equal(vectors.payload.locatorCommitment, vectors.locatorCommitment);
  const provider = recoverTypedData(
    receiptDomain(vectors.payload.chainId, vectors.payload.settlement),
    "PaymentReceipt",
    RECEIPT_FIELDS,
    vectors.payload as unknown as Record<string, unknown>,
    vectors.receiptSignature,
  );
  assert.equal(provider, vectors.providerWallet);
  const presentationDigest = typedDataDigest(
    presentationDomain(1, "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"),
    "ReceiptPresentation",
    PRESENTATION_FIELDS,
    {
      receiptDigest: vectors.receiptDigest,
      audience: vectors.challenge.audience,
      nonce: vectors.challenge.nonce,
      expiresAt: vectors.challenge.expiresAt,
      chainId: vectors.challenge.chainId,
      payerAgentRegistry: vectors.challenge.payerAgentRegistry,
      payerAgentId: vectors.challenge.payerAgentId,
      mode: vectors.challenge.mode,
      requireAmount: vectors.challenge.requireAmount,
      requireTime: vectors.challenge.requireTime,
      timeFrom: vectors.challenge.timeFrom,
      timeTo: vectors.challenge.timeTo,
      revealAmount: vectors.choice.revealAmount,
      revealTime: vectors.choice.revealTime,
      revealedDigest: canonicalDigest(vectors.revealed),
    },
  );
  assert.equal(presentationDigest, vectors.presentationDigest);
  const payer = recoverTypedData(
    presentationDomain(1, "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"),
    "ReceiptPresentation",
    PRESENTATION_FIELDS,
    {
      receiptDigest: vectors.receiptDigest,
      audience: vectors.challenge.audience,
      nonce: vectors.challenge.nonce,
      expiresAt: vectors.challenge.expiresAt,
      chainId: vectors.challenge.chainId,
      payerAgentRegistry: vectors.challenge.payerAgentRegistry,
      payerAgentId: vectors.challenge.payerAgentId,
      mode: vectors.challenge.mode,
      requireAmount: vectors.challenge.requireAmount,
      requireTime: vectors.challenge.requireTime,
      timeFrom: vectors.challenge.timeFrom,
      timeTo: vectors.challenge.timeTo,
      revealAmount: vectors.choice.revealAmount,
      revealTime: vectors.choice.revealTime,
      revealedDigest: canonicalDigest(vectors.revealed),
    },
    vectors.presentationSignature,
  );
  assert.equal(payer, vectors.payerWallet);
});
