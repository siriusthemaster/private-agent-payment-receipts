import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EPOCH_BLOCKS, anchorBlock, epochStart, paymentRequestId } from "../src/bind.ts";
import { canonicalDigest } from "../src/canonical.ts";
import { addressOfKey, signTypedData } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import {
  PRESENTATION_FIELDS,
  RECEIPT_FIELDS,
  buildChallenge,
  issueReceipt,
  presentReceipt,
  presentationDomain,
  receiptDigest,
  receiptDomain,
  signPaymentAuthorization,
  verifyPresentation,
} from "../src/receipt.ts";
import { FileChallengeStore, FileIssuedStore, MemoryChallengeStore, MemoryIssuedStore } from "../src/store.ts";
import { MemoryPayments, MemoryRegistry } from "../src/chain.ts";
import { providerKeysFromSeed } from "../src/stealth.ts";
import { hexToBytes, type Hex } from "../src/bytes.ts";
import { payPaymentRequired, ReceiptProvider } from "../src/x402.ts";
import { NATIVE_ASSET, type SignedPresentation } from "../src/types.ts";
import { CHALLENGE_ID, CHAIN_ID, key, makeFixture, PREIMAGE, REGISTRY, SETTLEMENT, TX_HASH, verifyCtx } from "./helpers.ts";

function issueInput(f: Awaited<ReturnType<typeof makeFixture>>, issued = new MemoryIssuedStore()) {
  const authorization = signPaymentAuthorization({
    requestId: f.facts.requestId,
    chainId: CHAIN_ID,
    payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    payerAgentId: "7",
    txHash: TX_HASH,
    stealthAddress: f.facts.stealthAddress,
    amount: f.facts.amount.toString(),
    registry: REGISTRY,
    agentWalletKey: f.payerKey,
  });
  return {
    chainId: CHAIN_ID,
    settlement: SETTLEMENT,
    payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    payerAgentId: "7",
    providerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    providerAgentId: "9",
    resource: "https://provider.example/resource",
    txHash: TX_HASH,
    challengeId: CHALLENGE_ID,
    preimage: PREIMAGE,
    expectedAsset: NATIVE_ASSET,
    expectedStealthAddress: f.facts.stealthAddress,
    expectedAnnouncementPubKey: f.facts.announcementPubKey,
    expectedViewTag: f.facts.viewTag,
    providerRegistry: f.providerRegistry,
    payerRegistry: f.payerRegistry,
    payments: f.payments,
    authorization,
    issued,
    providerWalletKey: f.providerKey,
  };
}

function resignReceipt(
  presentation: SignedPresentation,
  providerKey: Uint8Array,
  payerKey: Uint8Array,
  mutate: (payload: SignedPresentation["receipt"]["payload"]) => void,
): SignedPresentation {
  const payload = { ...presentation.receipt.payload };
  mutate(payload);
  const signature = signTypedData(
    receiptDomain(payload.chainId, payload.settlement),
    "PaymentReceipt",
    RECEIPT_FIELDS,
    payload as unknown as Record<string, unknown>,
    providerKey,
  );
  const receipt = { payload, signature, signer: presentation.receipt.signer };
  const challenge = presentation.challenge;
  const message = {
    receiptDigest: receiptDigest(payload),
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
    revealAmount: presentation.choice.revealAmount,
    revealTime: presentation.choice.revealTime,
    revealedDigest: canonicalDigest(presentation.revealed),
  };
  return {
    ...presentation,
    receipt,
    signature: signTypedData(
      presentationDomain(challenge.chainId, REGISTRY),
      "ReceiptPresentation",
      PRESENTATION_FIELDS,
      message,
      payerKey,
    ),
  };
}

test("a chain watcher cannot claim a payment for another agent", async () => {
  const payerKey = key("payer-wallet");
  const providerKey = key("provider-wallet");
  const attackerKey = key("other-wallet");
  const payerRegistry = new MemoryRegistry(1, REGISTRY);
  const providerRegistry = new MemoryRegistry(1, REGISTRY);
  payerRegistry.register(7n, addressOfKey(payerKey));
  payerRegistry.register(8n, addressOfKey(attackerKey));
  providerRegistry.register(9n, addressOfKey(providerKey));
  payerRegistry.block = 10;
  providerRegistry.block = 10;
  const payments = new MemoryPayments(1);
  payments.block = 10;
  const provider = new ReceiptProvider({
    keys: providerKeysFromSeed(hexToBytes("0x" + "33".repeat(32))),
    chainId: 1,
    settlement: SETTLEMENT,
    amount: "1000",
    resource: "http://127.0.0.1/resource",
    providerAgentId: "9",
    providerWalletKey: providerKey,
    providerRegistry,
    payerRegistry,
    payments,
    now: () => 1_700_000_000,
  });
  const required = provider.paymentRequired();
  const payload = await payPaymentRequired({
    required,
    payerAgentRegistry: agentRegistryId(1, REGISTRY),
    payerAgentId: "7",
    registry: REGISTRY,
    agentWalletKey: payerKey,
    now: () => 1_700_000_000,
    settle: async (p) => {
      const txHash = ("0x" + "d1".repeat(32)) as Hex;
      payments.put(txHash, {
        found: true,
        success: true,
        chainId: 1,
        settlement: SETTLEMENT,
        stealthAddress: p.stealthAddress,
        announcementPubKey: p.announcementPubKey,
        viewTag: p.viewTag,
        asset: NATIVE_ASSET,
        amount: p.amount,
        requestId: p.requestId,
        paidAt: 1_700_000_000,
        blockNumber: 10,
        settlementSender: addressOfKey(payerKey),
      });
      return txHash;
    },
  });

  const stolenPreimage = "0xe1e2e3e4e5e6e7e8e9eaebecedeeeff00112233445566778899aabbccddeeff0" as Hex;
  const attackerClaim = {
    ...payload,
    payload: {
      ...payload.payload,
      payerAgentId: "8",
      preimage: stolenPreimage,
      authorization: signPaymentAuthorization({
        requestId: payload.payload.requestId,
        chainId: 1,
        payerAgentRegistry: agentRegistryId(1, REGISTRY),
        payerAgentId: "8",
        txHash: payload.payload.txHash,
        stealthAddress: payload.payload.stealthAddress,
        amount: "1000",
        registry: REGISTRY,
        agentWalletKey: attackerKey,
      }),
    },
  };
  await assert.rejects(() => provider.settlePayload(attackerClaim), /not bound to this payer agent/);

  const settled = await provider.settlePayload(payload);
  assert.equal(settled.held.receipt.payload.payerAgentId, "7");
});

test("settlement rejects an asset that does not match the offer", async () => {
  const f = await makeFixture();
  f.payments.put(TX_HASH, { ...f.facts, asset: "0x4444444444444444444444444444444444444444" });
  await assert.rejects(() => issueReceipt(issueInput(f)), /asset mismatch/);
});

test("issuance rejects an announcement that does not match the checked payment", async () => {
  const f = await makeFixture();
  await assert.rejects(
    () =>
      issueReceipt({
        ...issueInput(f),
        expectedAnnouncementPubKey: ("0x02" + "99".repeat(32)) as Hex,
      }),
    /announcement mismatch/,
  );
});

test("a presenter-made challenge is rejected", async () => {
  const f = await makeFixture();
  const invented = buildChallenge({
    ...f.presentation.challenge,
    nonce: ("0x" + "ab".repeat(32)) as Hex,
    requireAmount: false,
    requireTime: false,
    mode: "attested",
  });
  const presentation = presentReceipt({
    held: f.held,
    challenge: invented,
    choice: { mode: "attested", revealAmount: false, revealTime: false },
    agentWalletKey: f.payerKey,
    registry: REGISTRY,
  });
  const result = await verifyPresentation(presentation, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "unknown_challenge");
});

test("a stored challenge cannot drop its amount requirement", async () => {
  const f = await makeFixture();
  const issued = buildChallenge({
    ...f.presentation.challenge,
    nonce: ("0x" + "ac".repeat(32)) as Hex,
    requireAmount: true,
    mode: "attested",
  });
  const challenges = new MemoryChallengeStore();
  challenges.issue(issued);
  const weakened = { ...issued, requireAmount: false };
  const presentation = presentReceipt({
    held: f.held,
    challenge: weakened,
    choice: { mode: "attested", revealAmount: false, revealTime: false },
    agentWalletKey: f.payerKey,
    registry: REGISTRY,
  });
  const result = await verifyPresentation(presentation, verifyCtx(f, { challenges }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "challenge_mismatch");
});

test("public receipt uses a coarse anchor and omits exact issue time", async () => {
  const f = await makeFixture();
  const payload = f.held.receipt.payload as Record<string, unknown>;
  assert.equal("issuedAt" in payload, false);
  assert.equal("issuedBlock" in payload, false);
  const walletSet = await f.providerRegistry.walletSetBlock(9n);
  assert.equal(f.held.receipt.payload.anchorBlock, anchorBlock(f.facts.blockNumber, walletSet!));
  assert.equal(f.held.receipt.payload.anchorBlock, Math.max(epochStart(f.facts.blockNumber), walletSet!));
  assert.ok(f.held.receipt.payload.anchorBlock <= f.facts.blockNumber);
});

test("a wallet set mid-epoch becomes the public anchor", async () => {
  const f = await makeFixture();
  const paymentBlock = EPOCH_BLOCKS + 40;
  const walletSet = EPOCH_BLOCKS + 10;
  f.providerRegistry.advance(walletSet);
  f.providerRegistry.setWallet(9n, addressOfKey(f.providerKey));
  f.payerRegistry.block = paymentBlock + 2;
  f.providerRegistry.block = paymentBlock + 2;
  f.payments.block = paymentBlock + 2;
  f.payments.put(TX_HASH, { ...f.facts, blockNumber: paymentBlock });
  const held = await issueReceipt(issueInput(f));
  assert.equal(held.receipt.payload.anchorBlock, walletSet);
  assert.notEqual(held.receipt.payload.anchorBlock, paymentBlock);
});

test("a fine self-asserted anchor is rejected", async () => {
  const f = await makeFixture();
  const mutated = resignReceipt(f.presentation, f.providerKey, f.payerKey, (payload) => {
    payload.anchorBlock = f.facts.blockNumber;
  });
  const result = await verifyPresentation(mutated, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "anchor_mismatch");
});

test("on-chain mode rejects a later coarse anchor that does not match the payment", async () => {
  const f = await makeFixture({ choice: { mode: "onchain", revealAmount: true, revealTime: true } });
  f.payerRegistry.block = EPOCH_BLOCKS + 5;
  f.providerRegistry.block = EPOCH_BLOCKS + 5;
  f.payments.block = EPOCH_BLOCKS + 5;
  const mutated = resignReceipt(f.presentation, f.providerKey, f.payerKey, (payload) => {
    payload.anchorBlock = EPOCH_BLOCKS;
  });
  const result = await verifyPresentation(mutated, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "anchor_mismatch");
});

test("a future anchor is rejected", async () => {
  const f = await makeFixture();
  const mutated = resignReceipt(f.presentation, f.providerKey, f.payerKey, (payload) => {
    payload.anchorBlock = 11;
  });
  const result = await verifyPresentation(mutated, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "future_anchor");
});

test("default verification rejects a retired provider wallet", async () => {
  const f = await makeFixture();
  f.providerRegistry.advance(12);
  f.providerRegistry.setWallet(9n, addressOfKey(key("provider-wallet-2")));
  f.payments.block = 12;
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "retired_signer");
});

test("retired wallet policy accepts a historical receipt within the age limit", async () => {
  const f = await makeFixture();
  f.providerRegistry.advance(12);
  f.providerRegistry.setWallet(9n, addressOfKey(key("provider-wallet-2")));
  f.payments.block = 12;
  const accepted = await verifyPresentation(
    f.presentation,
    verifyCtx(f, { retiredWallets: { acceptRetired: true, maxAnchorAgeBlocks: 100 } }),
  );
  assert.equal(accepted.ok, true);
  if (accepted.ok) assert.equal(accepted.signerStatus, "retired");

  const tooOld = await verifyPresentation(
    f.presentation,
    verifyCtx(f, { challenges: f.challenges, retiredWallets: { acceptRetired: true, maxAnchorAgeBlocks: 1 } }),
  );
  assert.equal(tooOld.ok, false);
  if (!tooOld.ok) assert.equal(tooOld.reason, "retired_signer");
});

test("on-chain mode returns the settlement sender and checks the payer link", async () => {
  const f = await makeFixture({ choice: { mode: "onchain", revealAmount: true, revealTime: true } });
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.payerLinkChecked, true);
  assert.equal(result.settlementSender, f.facts.settlementSender);
  assert.equal(
    paymentRequestId({
      challengeId: f.held.openings.challengeId,
      payerAgentRegistry: f.held.receipt.payload.payerAgentRegistry,
      payerAgentId: f.held.receipt.payload.payerAgentId,
      preimage: f.held.openings.preimage,
    }),
    f.facts.requestId,
  );
});

test("attested mode reports that the payer link was not checked", async () => {
  const f = await makeFixture();
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.payerLinkChecked, false);
  assert.equal(result.settlementSender, null);
});

test("verifier can require provider id, minimum amount, and asset", async () => {
  const f = await makeFixture({ choice: { mode: "attested", revealAmount: true, revealTime: false } });
  const ok = await verifyPresentation(
    f.presentation,
    verifyCtx(f, { expectedProviderAgentId: "9", minAmount: "1000", expectedAsset: NATIVE_ASSET }),
  );
  assert.equal(ok.ok, true);

  const wrongProvider = await verifyPresentation(f.presentation, verifyCtx(f, { expectedProviderAgentId: "11" }));
  assert.equal(wrongProvider.ok, false);
  if (!wrongProvider.ok) assert.equal(wrongProvider.reason, "provider_mismatch");

  const low = await verifyPresentation(
    f.presentation,
    verifyCtx(f, { challenges: (() => { const s = new MemoryChallengeStore(); s.issue(f.presentation.challenge); return s; })(), minAmount: "1001" }),
  );
  assert.equal(low.ok, false);
  if (!low.ok) assert.equal(low.reason, "amount_mismatch");

  const hidden = await makeFixture();
  const unmet = await verifyPresentation(hidden.presentation, verifyCtx(hidden, { minAmount: "1" }));
  assert.equal(unmet.ok, false);
  if (!unmet.ok) assert.equal(unmet.reason, "requirement_unmet");
});

test("malformed presentations return a failure instead of throwing", async () => {
  const f = await makeFixture();
  const empty = await verifyPresentation(null, verifyCtx(f));
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.equal(empty.reason, "malformed");
  const broken = await verifyPresentation({ receipt: { payload: { version: 3 } } }, verifyCtx(f));
  assert.equal(broken.ok, false);
  if (!broken.ok) assert.equal(broken.reason, "malformed");
});

test("weak and reused salts are rejected at issuance", async () => {
  const f = await makeFixture();
  await assert.rejects(
    () =>
      issueReceipt({
        ...issueInput(f),
        salts: {
          locatorSalt: ("0x" + "00".repeat(32)) as Hex,
          amountSalt: ("0x" + "a2".repeat(32)) as Hex,
          timeSalt: ("0x" + "a3".repeat(32)) as Hex,
        },
      }),
    /weak salt/,
  );
  const issued = new MemoryIssuedStore();
  await issueReceipt({
    ...issueInput(f, issued),
    salts: {
          locatorSalt: "0xb1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff01" as Hex,
          amountSalt: "0xb2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0012" as Hex,
          timeSalt: "0xb3c4d5e6f708192a3b4c5d6e7f809112233445566778899aabbccddeeff00123" as Hex,
    },
  });
  f.payments.put(("0x" + "bc".repeat(32)) as Hex, { ...f.facts });
  await assert.rejects(
    () =>
      issueReceipt({
        ...issueInput(f, issued),
        txHash: ("0x" + "bc".repeat(32)) as Hex,
        authorization: signPaymentAuthorization({
          requestId: f.facts.requestId,
          chainId: CHAIN_ID,
          payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
          payerAgentId: "7",
          txHash: ("0x" + "bc".repeat(32)) as Hex,
          stealthAddress: f.facts.stealthAddress,
          amount: f.facts.amount.toString(),
          registry: REGISTRY,
          agentWalletKey: f.payerKey,
        }),
        salts: {
          locatorSalt: "0xb1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff01" as Hex,
          amountSalt: "0xc2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff0123" as Hex,
          timeSalt: "0xc3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff012345" as Hex,
        },
      }),
    /reused salt/,
  );
});

test("the library issues at most one receipt per payment", async () => {
  const f = await makeFixture();
  await assert.rejects(() => issueReceipt(issueInput(f, f.issued)), /already issued/);
});

test("file stores keep challenges and issued payments across reload", async () => {
  const dir = mkdtempSync(join(tmpdir(), "receipt-store-"));
  const challengePath = join(dir, "challenges.json");
  const issuedPath = join(dir, "issued.json");
  const f = await makeFixture();
  const challenges = new FileChallengeStore(challengePath);
  challenges.issue(f.presentation.challenge);
  const issued = new FileIssuedStore(issuedPath);
  assert.equal(issued.reserve("1:pay"), true);

  const reloadedChallenges = new FileChallengeStore(challengePath);
  assert.equal(reloadedChallenges.inspect(f.presentation.challenge), "ok");
  const reloadedIssued = new FileIssuedStore(issuedPath);
  assert.equal(reloadedIssued.reserve("1:pay"), false);
});

test("neutral names replace the previous extension and domains", async () => {
  const { RECEIPT_EXTENSION } = await import("../src/x402.ts");
  const { receiptDomain, presentationDomain, authorizationDomain } = await import("../src/receipt.ts");
  assert.equal(RECEIPT_EXTENSION, "agent-payment-receipt");
  assert.equal(receiptDomain(1, SETTLEMENT).name, "Private Payment Receipt");
  assert.equal(presentationDomain(1, REGISTRY).name, "Receipt Presentation");
  assert.equal(authorizationDomain(1, REGISTRY).name, "Payment Authorization");
  const blob = JSON.stringify({
    extension: RECEIPT_EXTENSION,
    receipt: receiptDomain(1, SETTLEMENT),
    presentation: presentationDomain(1, REGISTRY),
    authorization: authorizationDomain(1, REGISTRY),
  }).toLowerCase();
  assert.equal(blob.includes("eph"), false);
});
