import { test } from "node:test";
import assert from "node:assert/strict";
import { addressOfKey } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import { buildChallenge, issueReceipt, presentReceipt, signPaymentAuthorization, verifyPresentation } from "../src/receipt.ts";
import type { SignedPresentation } from "../src/types.ts";
import { CHALLENGE_ID, CHAIN_ID, key, makeFixture, PREIMAGE, REGISTRY, SETTLEMENT, TX_HASH, verifyCtx } from "./helpers.ts";
import { MemoryIssuedStore } from "../src/store.ts";
import { NATIVE_ASSET } from "../src/types.ts";

test("replay of a consumed challenge is rejected", async () => {
  const f = await makeFixture();
  const challenges = f.challenges;
  const first = await verifyPresentation(f.presentation, verifyCtx(f, { challenges }));
  assert.equal(first.ok, true);
  const second = await verifyPresentation(f.presentation, verifyCtx(f, { challenges }));
  assert.equal(second.ok, false);
  if (!second.ok) assert.equal(second.reason, "replay");
});

test("concurrent presentations of one nonce accept only one", async () => {
  const f = await makeFixture();
  const challenges = f.challenges;
  const [a, b] = await Promise.all([
    verifyPresentation(f.presentation, verifyCtx(f, { challenges })),
    verifyPresentation(f.presentation, verifyCtx(f, { challenges })),
  ]);
  const accepted = [a, b].filter((r) => r.ok).length;
  const replayed = [a, b].filter((r) => !r.ok && r.reason === "replay").length;
  assert.equal(accepted, 1);
  assert.equal(replayed, 1);
});

test("receipt swapped between payments fails commitment checks", async () => {
  const f = await makeFixture({ choice: { mode: "onchain", revealAmount: true, revealTime: true } });
  const swapped: SignedPresentation = {
    ...f.presentation,
    revealed: {
      ...f.presentation.revealed,
      locator: { ...f.presentation.revealed.locator!, txHash: ("0x" + "cd".repeat(32)) as `0x${string}` },
    },
  };
  const result = await verifyPresentation(swapped, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.ok(result.reason === "bad_agent_signature" || result.reason === "commitment_mismatch");
});

test("wrong agent cannot present another agent's receipt", async () => {
  const f = await makeFixture();
  const stolen = presentReceipt({
    held: f.held,
    challenge: f.presentation.challenge,
    choice: f.presentation.choice,
    agentWalletKey: f.otherKey,
    registry: REGISTRY,
  });
  const result = await verifyPresentation(stolen, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "bad_agent_signature");
});

test("wrong chain is rejected", async () => {
  const f = await makeFixture();
  const result = await verifyPresentation(f.presentation, verifyCtx(f, { chainId: 8453 }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "wrong_chain");
});

test("wrong audience is rejected", async () => {
  const f = await makeFixture();
  const result = await verifyPresentation(f.presentation, verifyCtx(f, { audience: "other.example" }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "wrong_audience");
});

test("forged provider signature is rejected", async () => {
  const f = await makeFixture();
  const forged: SignedPresentation = {
    ...f.presentation,
    receipt: { ...f.held.receipt, signature: f.presentation.signature },
  };
  const result = await verifyPresentation(forged, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "forged_provider");
});

test("expired challenge is rejected", async () => {
  const f = await makeFixture();
  const result = await verifyPresentation(f.presentation, verifyCtx(f, { now: 1_700_000_601 }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "expired_challenge");
});

test("transferred agent identity cannot present the previous owner's receipt", async () => {
  const f = await makeFixture();
  f.payerRegistry.advance(11);
  f.payerRegistry.transfer(7n, addressOfKey(f.otherKey));
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "owner_changed");
});

test("same-owner payer wallet rotation keeps the receipt presentable", async () => {
  const f = await makeFixture();
  const nextPayer = key("payer-wallet-2");
  f.payerRegistry.advance(12);
  f.payerRegistry.setWallet(7n, addressOfKey(nextPayer));
  const challenge = buildChallenge({
    ...f.presentation.challenge,
    nonce: ("0x" + "91".repeat(32)) as `0x${string}`,
  });
  const presentation = presentReceipt({
    held: f.held,
    challenge,
    choice: f.presentation.choice,
    agentWalletKey: nextPayer,
    agentWallet: addressOfKey(nextPayer),
    registry: REGISTRY,
  });
  const challenges = f.challenges;
  challenges.issue(challenge);
  const result = await verifyPresentation(presentation, verifyCtx(f, { challenges }));
  assert.equal(result.ok, true);
  if (result.ok) assert.equal(result.signerStatus, "current");
});

test("old payer wallet cannot present after same-owner rotation", async () => {
  const f = await makeFixture();
  f.payerRegistry.advance(12);
  f.payerRegistry.setWallet(7n, addressOfKey(key("payer-wallet-2")));
  const result = await verifyPresentation(f.presentation, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "bad_agent_signature");
});

test("new owner cannot present the previous owner's receipt", async () => {
  const f = await makeFixture();
  f.payerRegistry.advance(11);
  f.payerRegistry.transfer(7n, addressOfKey(f.otherKey));
  f.payerRegistry.advance(12);
  f.payerRegistry.setWallet(7n, addressOfKey(f.otherKey));
  const challenge = buildChallenge({
    ...f.presentation.challenge,
    nonce: ("0x" + "92".repeat(32)) as `0x${string}`,
  });
  const presentation = presentReceipt({
    held: f.held,
    challenge,
    choice: f.presentation.choice,
    agentWalletKey: f.otherKey,
    agentWallet: addressOfKey(f.otherKey),
    registry: REGISTRY,
  });
  const challenges = f.challenges;
  challenges.issue(challenge);
  const result = await verifyPresentation(presentation, verifyCtx(f, { challenges }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "owner_changed");
});

test("stolen receipt without a fresh agent signature is rejected", async () => {
  const f = await makeFixture();
  const stolen: SignedPresentation = {
    ...f.presentation,
    signature: ("0x" + "11".repeat(65)) as `0x${string}`,
  };
  const result = await verifyPresentation(stolen, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "bad_agent_signature");
});

test("challenge for a different agent id is rejected", async () => {
  const f = await makeFixture();
  const challenge = buildChallenge({
    audience: "marketplace.example",
    expiresAt: 1_700_000_600,
    chainId: CHAIN_ID,
    payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    payerAgentId: "8",
    nonce: ("0x" + "88".repeat(32)) as `0x${string}`,
    mode: "attested",
  });
  assert.throws(() =>
    presentReceipt({
      held: f.held,
      challenge,
      choice: { mode: "attested", revealAmount: false, revealTime: false },
      agentWalletKey: f.payerKey,
      registry: REGISTRY,
    }),
  );
});

test("authorization that does not name the payment is rejected at issuance", async () => {
  const f = await makeFixture();
  const authorization = signPaymentAuthorization({
    requestId: f.facts.requestId,
    chainId: CHAIN_ID,
    payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    payerAgentId: "7",
    txHash: ("0x" + "ee".repeat(32)) as `0x${string}`,
    stealthAddress: f.facts.stealthAddress,
    amount: f.facts.amount.toString(),
    registry: REGISTRY,
    agentWalletKey: f.payerKey,
  });
  await assert.rejects(
    () =>
      issueReceipt({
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
        issued: new MemoryIssuedStore(),
        providerWalletKey: f.providerKey,
      }),
    /authorization payment mismatch/,
  );
});

test("time outside the challenged range is rejected", async () => {
  const f = await makeFixture({ choice: { mode: "attested", revealAmount: false, revealTime: true } });
  const challenge = buildChallenge({
    ...f.presentation.challenge,
    nonce: ("0x" + "93".repeat(32)) as `0x${string}`,
    requireTime: true,
    timeFrom: 1_800_000_000,
    timeTo: 1_800_000_100,
  });
  const presentation = presentReceipt({
    held: f.held,
    challenge,
    choice: { mode: "attested", revealAmount: false, revealTime: true },
    agentWalletKey: f.payerKey,
    registry: REGISTRY,
  });
  const challenges = f.challenges;
  challenges.issue(challenge);
  const result = await verifyPresentation(presentation, verifyCtx(f, { challenges }));
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, "time_mismatch");
});

test("tampered amount opening is rejected", async () => {
  const f = await makeFixture({ choice: { mode: "attested", revealAmount: true, revealTime: false } });
  const tampered: SignedPresentation = {
    ...f.presentation,
    revealed: { ...f.presentation.revealed, amount: "9999" },
  };
  const result = await verifyPresentation(tampered, verifyCtx(f));
  assert.equal(result.ok, false);
  if (!result.ok) assert.ok(result.reason === "bad_agent_signature" || result.reason === "commitment_mismatch");
});
