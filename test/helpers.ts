import { hexToBytes, type Hex } from "../src/bytes.ts";
import { paymentRequestId } from "../src/bind.ts";
import { MemoryPayments, MemoryRegistry } from "../src/chain.ts";
import { agentRegistryId } from "../src/identity.ts";
import { addressOfKey } from "../src/eip712.ts";
import { buildChallenge, issueReceipt, presentReceipt, signPaymentAuthorization } from "../src/receipt.ts";
import { MemoryChallengeStore, MemoryIssuedStore } from "../src/store.ts";
import { scalarFromLabel } from "../src/stealth.ts";
import type { DisclosureChoice, HeldReceipt, PaymentFacts, PresentationChallenge, SignedPresentation } from "../src/types.ts";
import { NATIVE_ASSET } from "../src/types.ts";

export const CHAIN_ID = 1;
export const REGISTRY = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" as Hex;
export const SETTLEMENT = "0x1111111111111111111111111111111111111111" as Hex;
export const TX_HASH = ("0x" + "ab".repeat(32)) as Hex;
export const CHALLENGE_ID = "0xc1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80" as Hex;
export const PREIMAGE = "0xd4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c" as Hex;

const seed = hexToBytes("0x" + "11".repeat(32));

export function key(label: string): Uint8Array {
  return scalarFromLabel(seed, label);
}

export type Fixture = {
  payerKey: Uint8Array;
  providerKey: Uint8Array;
  otherKey: Uint8Array;
  payerRegistry: MemoryRegistry;
  providerRegistry: MemoryRegistry;
  payments: MemoryPayments;
  held: HeldReceipt;
  presentation: SignedPresentation;
  challenge: PresentationChallenge;
  challengeNonce: Hex;
  facts: PaymentFacts;
  challenges: MemoryChallengeStore;
  issued: MemoryIssuedStore;
};

export async function makeFixture(overrides?: Partial<PaymentFacts> & { choice?: DisclosureChoice }): Promise<Fixture> {
  const payerKey = key("payer-wallet");
  const providerKey = key("provider-wallet");
  const otherKey = key("other-wallet");
  const payerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  const providerRegistry = new MemoryRegistry(CHAIN_ID, REGISTRY);
  payerRegistry.register(7n, addressOfKey(payerKey));
  providerRegistry.register(9n, addressOfKey(providerKey));
  payerRegistry.register(8n, addressOfKey(otherKey));
  payerRegistry.block = 10;
  providerRegistry.block = 10;

  const payerAgentRegistry = agentRegistryId(CHAIN_ID, REGISTRY);
  const requestId = paymentRequestId({
    challengeId: CHALLENGE_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    preimage: PREIMAGE,
  });

  const payments = new MemoryPayments(CHAIN_ID);
  payments.block = 10;
  const facts: PaymentFacts = {
    found: true,
    success: true,
    chainId: CHAIN_ID,
    settlement: SETTLEMENT,
    stealthAddress: "0x3333333333333333333333333333333333333333",
    announcementPubKey: ("0x02" + "44".repeat(32)) as Hex,
    viewTag: 17,
    asset: NATIVE_ASSET,
    amount: 1000n,
    requestId,
    paidAt: 1_700_000_000,
    blockNumber: 9,
    settlementSender: "0x2222222222222222222222222222222222222222",
    ...overrides,
  };
  if (!overrides?.requestId) facts.requestId = requestId;
  payments.put(TX_HASH, facts);

  const authorization = signPaymentAuthorization({
    requestId: facts.requestId,
    chainId: CHAIN_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    txHash: TX_HASH,
    stealthAddress: facts.stealthAddress,
    amount: facts.amount.toString(),
    registry: REGISTRY,
    agentWalletKey: payerKey,
  });

  const issued = new MemoryIssuedStore();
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
    expectedStealthAddress: facts.stealthAddress,
    expectedAnnouncementPubKey: facts.announcementPubKey,
    expectedViewTag: facts.viewTag,
    providerRegistry,
    payerRegistry,
    payments,
    authorization,
    issued,
    providerWalletKey: providerKey,
    receiptId: ("0x" + "66".repeat(32)) as Hex,
    salts: {
      locatorSalt: "0xa1b2c3d4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f801" as Hex,
      amountSalt: "0xa2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8021" as Hex,
      timeSalt: "0xa3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708193" as Hex,
    },
  });

  const choice = overrides?.choice ?? { mode: "attested" as const, revealAmount: false, revealTime: false };
  const challenge = buildChallenge({
    audience: "marketplace.example",
    expiresAt: 1_700_000_600,
    chainId: CHAIN_ID,
    payerAgentRegistry,
    payerAgentId: "7",
    nonce: ("0x" + "77".repeat(32)) as Hex,
    mode: choice.mode,
    requireAmount: choice.revealAmount,
    requireTime: choice.revealTime,
  });
  const challenges = new MemoryChallengeStore();
  challenges.issue(challenge);
  const presentation = presentReceipt({
    held,
    challenge,
    choice,
    agentWalletKey: payerKey,
    agentWallet: addressOfKey(payerKey),
    registry: REGISTRY,
  });

  return {
    payerKey,
    providerKey,
    otherKey,
    payerRegistry,
    providerRegistry,
    payments,
    held,
    presentation,
    challenge,
    challengeNonce: challenge.nonce,
    facts,
    challenges,
    issued,
  };
}

export function verifyCtx(
  f: Fixture,
  extra?: {
    now?: number;
    chainId?: number;
    audience?: string;
    challenges?: MemoryChallengeStore;
    expectedProviderAgentId?: string;
    minAmount?: string;
    expectedAsset?: Hex;
    retiredWallets?: { acceptRetired: true; maxAnchorAgeBlocks: number };
  },
) {
  const challenges = extra?.challenges ?? new MemoryChallengeStore();
  if (!extra?.challenges) challenges.issue(f.presentation.challenge);
  return {
    expectedChainId: extra?.chainId ?? CHAIN_ID,
    expectedAudience: extra?.audience ?? "marketplace.example",
    settlement: SETTLEMENT,
    payerRegistry: f.payerRegistry,
    providerRegistry: f.providerRegistry,
    payments: f.payments,
    challenges,
    expectedProviderAgentId: extra?.expectedProviderAgentId,
    minAmount: extra?.minAmount,
    expectedAsset: extra?.expectedAsset,
    retiredWallets: extra?.retiredWallets,
    now: () => extra?.now ?? 1_700_000_100,
  };
}
