import { test } from "node:test";
import assert from "node:assert/strict";
import { paymentRequestId } from "../src/bind.ts";
import { MemoryPayments, MemoryRegistry } from "../src/chain.ts";
import { addressOfKey } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import { buildChallenge, issueReceipt, presentReceipt, signPaymentAuthorization, verifyPresentation } from "../src/receipt.ts";
import { encodeIsValidSignature } from "../src/abi.ts";
import { MemoryChallengeStore, MemoryIssuedStore } from "../src/store.ts";
import { NATIVE_ASSET } from "../src/types.ts";
import { CHALLENGE_ID, CHAIN_ID, key, PREIMAGE, REGISTRY, SETTLEMENT, TX_HASH } from "./helpers.ts";

test("isValidSignature calldata uses the ERC-1271 selector", () => {
  const data = encodeIsValidSignature(("0x" + "11".repeat(32)) as `0x${string}`, ("0x" + "22".repeat(65)) as `0x${string}`);
  assert.equal(data.slice(0, 10), "0x1626ba7e");
});

function boundRequestId(): `0x${string}` {
  return paymentRequestId({
    challengeId: CHALLENGE_ID,
    payerAgentRegistry: agentRegistryId(CHAIN_ID, REGISTRY),
    payerAgentId: "7",
    preimage: PREIMAGE,
  });
}

test("ERC-1271 provider and payer wallets can issue and present", async () => {
  const providerSigner = key("provider-1271-signer");
  const payerSigner = key("payer-1271-signer");
  const providerWallet = "0x1271000000000000000000000000000000000001" as const;
  const payerWallet = "0x1271000000000000000000000000000000000002" as const;
  const providerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  const payerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  providerRegistry.register(9n, addressOfKey(key("provider-owner")));
  payerRegistry.register(7n, addressOfKey(key("payer-owner")));
  providerRegistry.setWallet(9n, providerWallet);
  payerRegistry.setWallet(7n, payerWallet);
  providerRegistry.setCode(providerWallet, "0x6001600055", addressOfKey(providerSigner));
  payerRegistry.setCode(payerWallet, "0x6001600055", addressOfKey(payerSigner));
  providerRegistry.block = 10;
  payerRegistry.block = 10;

  const requestId = boundRequestId();
  const payments = new MemoryPayments(CHAIN_ID);
  payments.block = 10;
  payments.put(TX_HASH, {
    found: true,
    success: true,
    chainId: CHAIN_ID,
    settlement: SETTLEMENT,
    stealthAddress: "0x3333333333333333333333333333333333333333",
    announcementPubKey: ("0x02" + "44".repeat(32)) as `0x${string}`,
    viewTag: 17,
    asset: NATIVE_ASSET,
    amount: 1000n,
    requestId,
    paidAt: 1_700_000_000,
    blockNumber: 9,
    settlementSender: "0x2222222222222222222222222222222222222222",
  });

  const payerAgentRegistry = agentRegistryId(CHAIN_ID, REGISTRY);
  const authorization = signPaymentAuthorization({
    requestId,
    chainId: CHAIN_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    txHash: TX_HASH,
    stealthAddress: "0x3333333333333333333333333333333333333333",
    amount: "1000",
    registry: REGISTRY,
    agentWalletKey: payerSigner,
  });
  const held = await issueReceipt({
    chainId: CHAIN_ID,
    settlement: SETTLEMENT,
    payerAgentRegistry,
    payerAgentId: "7",
    providerAgentRegistry: payerAgentRegistry,
    providerAgentId: "9",
    resource: "https://provider.example/resource",
    txHash: TX_HASH,
    challengeId: CHALLENGE_ID,
    preimage: PREIMAGE,
    expectedAsset: NATIVE_ASSET,
    expectedStealthAddress: "0x3333333333333333333333333333333333333333",
    expectedAnnouncementPubKey: ("0x02" + "44".repeat(32)) as `0x${string}`,
    expectedViewTag: 17,
    providerRegistry,
    payerRegistry,
    payments,
    authorization,
    issued: new MemoryIssuedStore(),
    providerWalletKey: providerSigner,
  });
  assert.equal(held.receipt.signer, providerWallet);

  const challenge = buildChallenge({
    audience: "marketplace.example",
    expiresAt: 1_700_000_600,
    chainId: CHAIN_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    mode: "attested",
  });
  const presentation = presentReceipt({
    held,
    challenge,
    choice: { mode: "attested", revealAmount: false, revealTime: false },
    agentWalletKey: payerSigner,
    agentWallet: payerWallet,
    registry: REGISTRY,
  });
  const challenges = new MemoryChallengeStore();
  challenges.issue(challenge);
  const result = await verifyPresentation(presentation, {
    expectedChainId: 1,
    expectedAudience: "marketplace.example",
    settlement: SETTLEMENT,
    payerRegistry,
    providerRegistry,
    payments,
    challenges,
    now: () => 1_700_000_100,
  });
  assert.equal(result.ok, true);
});

test("a contract wallet signature from the wrong key is rejected", async () => {
  const providerSigner = key("provider-1271-signer");
  const providerWallet = "0x1271000000000000000000000000000000000001" as const;
  const providerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  const payerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  const payerKey = key("payer-wallet");
  providerRegistry.register(9n, addressOfKey(key("provider-owner")));
  payerRegistry.register(7n, addressOfKey(payerKey));
  providerRegistry.setWallet(9n, providerWallet);
  providerRegistry.setCode(providerWallet, "0x6001600055", addressOfKey(providerSigner));
  providerRegistry.block = 10;
  payerRegistry.block = 10;
  const requestId = boundRequestId();
  const payments = new MemoryPayments(CHAIN_ID);
  payments.block = 10;
  payments.put(TX_HASH, {
    found: true,
    success: true,
    chainId: CHAIN_ID,
    settlement: SETTLEMENT,
    stealthAddress: "0x3333333333333333333333333333333333333333",
    announcementPubKey: ("0x02" + "44".repeat(32)) as `0x${string}`,
    viewTag: 17,
    asset: NATIVE_ASSET,
    amount: 1000n,
    requestId,
    paidAt: 1_700_000_000,
    blockNumber: 9,
    settlementSender: null,
  });
  const payerAgentRegistry = agentRegistryId(CHAIN_ID, REGISTRY);
  const authorization = signPaymentAuthorization({
    requestId,
    chainId: CHAIN_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    txHash: TX_HASH,
    stealthAddress: "0x3333333333333333333333333333333333333333",
    amount: "1000",
    registry: REGISTRY,
    agentWalletKey: payerKey,
  });
  await assert.rejects(
    () =>
      issueReceipt({
        chainId: CHAIN_ID,
        settlement: SETTLEMENT,
        payerAgentRegistry,
        payerAgentId: "7",
        providerAgentRegistry: payerAgentRegistry,
        providerAgentId: "9",
        resource: "https://provider.example/resource",
        txHash: TX_HASH,
        challengeId: CHALLENGE_ID,
        preimage: PREIMAGE,
        expectedAsset: NATIVE_ASSET,
        expectedStealthAddress: "0x3333333333333333333333333333333333333333",
        expectedAnnouncementPubKey: ("0x02" + "44".repeat(32)) as `0x${string}`,
        expectedViewTag: 17,
        providerRegistry,
        payerRegistry,
        payments,
        authorization,
        issued: new MemoryIssuedStore(),
        providerWalletKey: key("wrong-1271-signer"),
      }),
    /provider signature is not valid/,
  );
});
