/**
 * Issue, present, and verify payment receipts bound to ERC-8004 identity.
 *
 * The signed receipt holds salted commitments, not the transaction or stealth address.
 * The public anchor is coarse. Exact issue time is not a public field.
 * By default the verifier accepts only the provider's current wallet.
 * This is selective disclosure, not zero knowledge.
 */
import { randomBytes } from "node:crypto";
import { normalizeAddress, type Hex } from "./bytes.ts";
import { EPOCH_BLOCKS, anchorBlock, isBytes32, isWeakSalt, paymentRequestId } from "./bind.ts";
import { canonicalDigest, canonicalJson } from "./canonical.ts";
import { amountCommitment, locatorCommitment, timeCommitment } from "./commit.ts";
import { disclosureReport } from "./disclosure.ts";
import { addressOfKey, signTypedData, typedDataDigest, type Eip712Domain, type TypedField } from "./eip712.ts";
import { parseAgentId, parseAgentRegistry } from "./identity.ts";
import { paymentKey, type ChallengeStore, type IssuedStore } from "./store.ts";
import { verifyWalletSignature } from "./wallet.ts";
import type {
  DisclosureChoice,
  HeldReceipt,
  PaymentAuthorization,
  PaymentOpenings,
  PaymentReader,
  PaymentReceiptPayload,
  PresentationChallenge,
  RegistryReader,
  RevealedFields,
  SignedPresentation,
  SignedReceipt,
  VerifyFailure,
  VerifyResult,
} from "./types.ts";
import { NATIVE_ASSET, RECEIPT_VERSION, ZERO_ADDRESS } from "./types.ts";

export const RECEIPT_FIELDS: TypedField[] = [
  { name: "version", type: "uint256" },
  { name: "chainId", type: "uint256" },
  { name: "settlement", type: "address" },
  { name: "payerAgentRegistry", type: "string" },
  { name: "payerAgentId", type: "uint256" },
  { name: "providerAgentRegistry", type: "string" },
  { name: "providerAgentId", type: "uint256" },
  { name: "payerOwnerAtIssuance", type: "address" },
  { name: "providerOwnerAtAnchor", type: "address" },
  { name: "providerWalletAtAnchor", type: "address" },
  { name: "anchorBlock", type: "uint256" },
  { name: "receiptId", type: "bytes32" },
  { name: "locatorCommitment", type: "bytes32" },
  { name: "amountCommitment", type: "bytes32" },
  { name: "timeCommitment", type: "bytes32" },
];

export const PRESENTATION_FIELDS: TypedField[] = [
  { name: "receiptDigest", type: "bytes32" },
  { name: "audience", type: "string" },
  { name: "nonce", type: "bytes32" },
  { name: "expiresAt", type: "uint256" },
  { name: "chainId", type: "uint256" },
  { name: "payerAgentRegistry", type: "string" },
  { name: "payerAgentId", type: "uint256" },
  { name: "mode", type: "string" },
  { name: "requireAmount", type: "bool" },
  { name: "requireTime", type: "bool" },
  { name: "timeFrom", type: "uint256" },
  { name: "timeTo", type: "uint256" },
  { name: "revealAmount", type: "bool" },
  { name: "revealTime", type: "bool" },
  { name: "revealedDigest", type: "bytes32" },
];

export const AUTHORIZATION_FIELDS: TypedField[] = [
  { name: "requestId", type: "bytes32" },
  { name: "chainId", type: "uint256" },
  { name: "payerAgentRegistry", type: "string" },
  { name: "payerAgentId", type: "uint256" },
  { name: "txHash", type: "bytes32" },
  { name: "stealthAddress", type: "address" },
  { name: "amount", type: "uint256" },
];

export function receiptDomain(chainId: number, settlement: Hex): Eip712Domain {
  return { name: "Private Payment Receipt", version: "3", chainId, verifyingContract: settlement };
}

export function presentationDomain(chainId: number, registry: Hex): Eip712Domain {
  return { name: "Receipt Presentation", version: "3", chainId, verifyingContract: registry };
}

export function authorizationDomain(chainId: number, registry: Hex): Eip712Domain {
  return { name: "Payment Authorization", version: "3", chainId, verifyingContract: registry };
}

function payloadMessage(p: PaymentReceiptPayload): Record<string, unknown> {
  return { ...p };
}

export function receiptDigest(payload: PaymentReceiptPayload): Hex {
  return typedDataDigest(receiptDomain(payload.chainId, payload.settlement), "PaymentReceipt", RECEIPT_FIELDS, payloadMessage(payload));
}

export function newSalt(): Hex {
  return ("0x" + randomBytes(32).toString("hex")) as Hex;
}

export function newReceiptId(): Hex {
  return ("0x" + randomBytes(32).toString("hex")) as Hex;
}

export function newChallengeNonce(): Hex {
  return ("0x" + randomBytes(32).toString("hex")) as Hex;
}

export function newPreimage(): Hex {
  for (;;) {
    const value = ("0x" + randomBytes(32).toString("hex")) as Hex;
    if (!isWeakSalt(value)) return value;
  }
}

function fail(reason: VerifyFailure): VerifyResult {
  return { ok: false, reason };
}

function sameAddr(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

function sameHex(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

async function anchorIsCoarse(
  registry: RegistryReader,
  agentId: bigint,
  anchor: number,
  wallet: Hex,
): Promise<boolean> {
  if (!Number.isInteger(anchor) || anchor < 0) return false;
  const at = await registry.agentWallet(agentId, anchor);
  if (at === null || at === ZERO_ADDRESS || !sameAddr(at, wallet)) return false;
  if (anchor % EPOCH_BLOCKS === 0) return true;
  const setBlock = await registry.walletSetBlock(agentId);
  if (setBlock === anchor) return true;
  const before = await registry.agentWallet(agentId, anchor - 1);
  return before === null || before === ZERO_ADDRESS || !sameAddr(before, at);
}

function isAddress(value: unknown): value is Hex {
  return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value);
}

export function signPaymentAuthorization(opts: {
  requestId: Hex;
  chainId: number;
  payerAgentRegistry: string;
  payerAgentId: string;
  txHash: Hex;
  stealthAddress: Hex;
  amount: string;
  registry: Hex;
  agentWalletKey: Uint8Array;
}): PaymentAuthorization {
  const message = {
    requestId: opts.requestId.toLowerCase(),
    chainId: opts.chainId,
    payerAgentRegistry: opts.payerAgentRegistry,
    payerAgentId: opts.payerAgentId,
    txHash: opts.txHash.toLowerCase(),
    stealthAddress: normalizeAddress(opts.stealthAddress),
    amount: opts.amount,
  };
  return {
    ...message,
    txHash: message.txHash as Hex,
    stealthAddress: message.stealthAddress,
    requestId: message.requestId as Hex,
    signature: signTypedData(authorizationDomain(opts.chainId, opts.registry), "PaymentAuthorization", AUTHORIZATION_FIELDS, message, opts.agentWalletKey),
  };
}

export async function verifyPaymentAuthorization(auth: PaymentAuthorization, registry: RegistryReader): Promise<boolean> {
  try {
    const parsed = parseAgentRegistry(auth.payerAgentRegistry);
    if (parsed.chainId !== registry.chainId || !sameAddr(parsed.registry, registry.registry)) return false;
    if (auth.chainId !== registry.chainId) return false;
    const wallet = await registry.agentWallet(parseAgentId(auth.payerAgentId), "latest");
    if (wallet === null || wallet === ZERO_ADDRESS) return false;
    const message = {
      requestId: auth.requestId,
      chainId: auth.chainId,
      payerAgentRegistry: auth.payerAgentRegistry,
      payerAgentId: auth.payerAgentId,
      txHash: auth.txHash,
      stealthAddress: auth.stealthAddress,
      amount: auth.amount,
    };
    const digest = typedDataDigest(authorizationDomain(auth.chainId, registry.registry), "PaymentAuthorization", AUTHORIZATION_FIELDS, message);
    return verifyWalletSignature({
      registry,
      wallet,
      domain: authorizationDomain(auth.chainId, registry.registry),
      primaryType: "PaymentAuthorization",
      fields: AUTHORIZATION_FIELDS,
      message,
      signature: auth.signature,
      digest,
      block: "latest",
    });
  } catch {
    return false;
  }
}

function assertSalts(salts: { locatorSalt: Hex; amountSalt: Hex; timeSalt: Hex }, issued: IssuedStore): void {
  const list = [salts.locatorSalt, salts.amountSalt, salts.timeSalt];
  if (list.some((salt) => isWeakSalt(salt))) throw new Error("issue: weak salt");
  if (new Set(list.map((salt) => salt.toLowerCase())).size !== 3) throw new Error("issue: reused salt");
  for (const salt of list) {
    if (!issued.rememberSalt(salt)) throw new Error("issue: reused salt");
  }
}

export type IssueInput = {
  chainId: number;
  settlement: Hex;
  payerAgentRegistry: string;
  payerAgentId: string;
  providerAgentRegistry: string;
  providerAgentId: string;
  resource: string;
  txHash: Hex;
  challengeId: Hex;
  preimage: Hex;
  expectedAsset: Hex;
  expectedStealthAddress: Hex;
  expectedAnnouncementPubKey: Hex;
  expectedViewTag: number;
  providerRegistry: RegistryReader;
  payerRegistry: RegistryReader;
  payments: PaymentReader;
  authorization: PaymentAuthorization;
  issued: IssuedStore;
  providerWalletKey?: Uint8Array;
  providerSignature?: Hex;
  receiptId?: Hex;
  salts?: { locatorSalt: Hex; amountSalt: Hex; timeSalt: Hex };
};

export async function issueReceipt(input: IssueInput): Promise<HeldReceipt> {
  if (input.chainId !== input.payments.chainId) throw new Error("issue: wrong chain");
  if (!isBytes32(input.challengeId) || !isBytes32(input.preimage) || isWeakSalt(input.preimage)) {
    throw new Error("issue: weak payment binding");
  }

  const providerRef = parseAgentRegistry(input.providerAgentRegistry);
  if (providerRef.chainId !== input.providerRegistry.chainId || !sameAddr(providerRef.registry, input.providerRegistry.registry)) {
    throw new Error("issue: provider registry mismatch");
  }
  const payerRef = parseAgentRegistry(input.payerAgentRegistry);
  if (payerRef.chainId !== input.payerRegistry.chainId || !sameAddr(payerRef.registry, input.payerRegistry.registry)) {
    throw new Error("issue: payer registry mismatch");
  }

  const key = paymentKey(input.chainId, input.settlement, input.txHash);
  if (!input.issued.reserve(key)) throw new Error("issue: already issued");
  let rememberedSalts: Hex[] = [];

  try {
    const facts = await input.payments.payment(input.txHash, input.settlement);
    if (!facts.found) throw new Error("issue: payment not found");
    if (!facts.success) throw new Error("issue: payment failed");
    if (facts.chainId !== input.chainId) throw new Error("issue: payment chain mismatch");
    if (!sameAddr(facts.settlement, input.settlement)) throw new Error("issue: settlement mismatch");
    if (!sameAddr(facts.asset, input.expectedAsset)) throw new Error("issue: asset mismatch");
    if (
      !sameAddr(facts.stealthAddress, input.expectedStealthAddress) ||
      !sameHex(facts.announcementPubKey, input.expectedAnnouncementPubKey) ||
      facts.viewTag !== input.expectedViewTag
    ) {
      throw new Error("issue: announcement mismatch");
    }

    const bound = paymentRequestId({
      challengeId: input.challengeId,
      payerAgentRegistry: input.payerAgentRegistry,
      payerAgentId: input.payerAgentId,
      preimage: input.preimage,
    });
    if (!sameHex(facts.requestId, bound)) throw new Error("issue: payment is not bound to this payer agent");

    const auth = input.authorization;
    if (!sameHex(auth.requestId, facts.requestId)) throw new Error("issue: authorization request mismatch");
    if (auth.chainId !== input.chainId) throw new Error("issue: authorization chain mismatch");
    if (auth.payerAgentId !== input.payerAgentId || auth.payerAgentRegistry !== input.payerAgentRegistry) {
      throw new Error("issue: authorization agent mismatch");
    }
    if (!sameHex(auth.txHash, input.txHash)) throw new Error("issue: authorization payment mismatch");
    if (!sameAddr(auth.stealthAddress, facts.stealthAddress)) throw new Error("issue: authorization stealth mismatch");
    if (auth.amount !== facts.amount.toString()) throw new Error("issue: authorization amount mismatch");
    if (!(await verifyPaymentAuthorization(auth, input.payerRegistry))) {
      throw new Error("issue: payer authorization failed");
    }

    const latest = await input.payments.latestBlock();
    const walletSet = await input.providerRegistry.walletSetBlock(parseAgentId(input.providerAgentId));
    if (walletSet === null) throw new Error("issue: provider wallet set block unknown");
    const anchor = anchorBlock(facts.blockNumber, walletSet);
    if (anchor > latest) throw new Error("issue: future anchor");
    const walletAtAnchorPreview = await input.providerRegistry.agentWallet(parseAgentId(input.providerAgentId), anchor);
    if (
      walletAtAnchorPreview === null ||
      !(await anchorIsCoarse(input.providerRegistry, parseAgentId(input.providerAgentId), anchor, walletAtAnchorPreview))
    ) {
      throw new Error("issue: anchor is not coarse");
    }

    const providerId = parseAgentId(input.providerAgentId);
    const providerOwner = await input.providerRegistry.ownerOf(providerId, anchor);
    const providerWallet = await input.providerRegistry.agentWallet(providerId, anchor);
    const currentWallet = await input.providerRegistry.agentWallet(providerId, "latest");
    if (providerOwner === null) throw new Error("issue: provider identity missing");
    if (providerWallet === null || providerWallet === ZERO_ADDRESS) throw new Error("issue: provider agent wallet unset");
    if (currentWallet === null || !sameAddr(currentWallet, providerWallet)) {
      throw new Error("issue: provider wallet at anchor is not the current wallet");
    }

    const payerOwner = await input.payerRegistry.ownerOf(parseAgentId(input.payerAgentId), "latest");
    if (payerOwner === null) throw new Error("issue: payer identity missing");

    const salts = input.salts ?? { locatorSalt: newSalt(), amountSalt: newSalt(), timeSalt: newSalt() };
    if (!input.salts) {
      for (const name of ["locatorSalt", "amountSalt", "timeSalt"] as const) {
        while (isWeakSalt(salts[name])) salts[name] = newSalt();
      }
    }
    rememberedSalts = [salts.locatorSalt, salts.amountSalt, salts.timeSalt];
    assertSalts(salts, input.issued);

    const openings: PaymentOpenings = {
      locatorSalt: salts.locatorSalt,
      amountSalt: salts.amountSalt,
      timeSalt: salts.timeSalt,
      txHash: input.txHash.toLowerCase() as Hex,
      stealthAddress: normalizeAddress(facts.stealthAddress),
      announcementPubKey: facts.announcementPubKey.toLowerCase() as Hex,
      viewTag: facts.viewTag,
      asset: normalizeAddress(facts.asset),
      amount: facts.amount.toString(),
      requestId: facts.requestId.toLowerCase() as Hex,
      challengeId: input.challengeId.toLowerCase() as Hex,
      preimage: input.preimage.toLowerCase() as Hex,
      resource: input.resource,
      paidAt: facts.paidAt,
    };

    const payload: PaymentReceiptPayload = {
      version: RECEIPT_VERSION,
      chainId: input.chainId,
      settlement: normalizeAddress(input.settlement),
      payerAgentRegistry: input.payerAgentRegistry,
      payerAgentId: input.payerAgentId,
      providerAgentRegistry: input.providerAgentRegistry,
      providerAgentId: input.providerAgentId,
      payerOwnerAtIssuance: payerOwner,
      providerOwnerAtAnchor: providerOwner,
      providerWalletAtAnchor: providerWallet,
      anchorBlock: anchor,
      receiptId: input.receiptId ?? newReceiptId(),
      locatorCommitment: locatorCommitment({ chainId: input.chainId, settlement: normalizeAddress(input.settlement) }, openings),
      amountCommitment: amountCommitment(openings),
      timeCommitment: timeCommitment(openings),
    };

    const digest = receiptDigest(payload);
    let signature = input.providerSignature;
    if (!signature) {
      if (!input.providerWalletKey) throw new Error("issue: provider signature missing");
      signature = signTypedData(receiptDomain(payload.chainId, payload.settlement), "PaymentReceipt", RECEIPT_FIELDS, payloadMessage(payload), input.providerWalletKey);
    }
    const valid = await verifyWalletSignature({
      registry: input.providerRegistry,
      wallet: providerWallet,
      domain: receiptDomain(payload.chainId, payload.settlement),
      primaryType: "PaymentReceipt",
      fields: RECEIPT_FIELDS,
      message: payloadMessage(payload),
      signature,
      digest,
      block: "latest",
    });
    if (!valid) throw new Error("issue: provider signature is not valid for the current agent wallet");

    return { receipt: { payload, signature, signer: providerWallet }, openings };
  } catch (err) {
    input.issued.release(key);
    for (const salt of rememberedSalts) input.issued.forgetSalt(salt);
    throw err;
  }
}

export function buildChallenge(input: Omit<PresentationChallenge, "nonce" | "requireAmount" | "requireTime" | "timeFrom" | "timeTo"> & Partial<PresentationChallenge>): PresentationChallenge {
  return {
    audience: input.audience,
    nonce: input.nonce ?? newChallengeNonce(),
    expiresAt: input.expiresAt,
    chainId: input.chainId,
    payerAgentRegistry: input.payerAgentRegistry,
    payerAgentId: input.payerAgentId,
    mode: input.mode ?? "attested",
    requireAmount: input.requireAmount ?? false,
    requireTime: input.requireTime ?? false,
    timeFrom: input.timeFrom ?? 0,
    timeTo: input.timeTo ?? 0,
  };
}

function revealFor(held: HeldReceipt, choice: DisclosureChoice): RevealedFields {
  const revealed: RevealedFields = {};
  if (choice.revealAmount || choice.mode === "onchain") {
    revealed.amount = held.openings.amount;
    revealed.asset = held.openings.asset;
    revealed.amountSalt = held.openings.amountSalt;
  }
  if (choice.revealTime || choice.mode === "onchain") {
    revealed.paidAt = held.openings.paidAt;
    revealed.timeSalt = held.openings.timeSalt;
  }
  if (choice.mode === "onchain") {
    revealed.locator = {
      locatorSalt: held.openings.locatorSalt,
      txHash: held.openings.txHash,
      stealthAddress: held.openings.stealthAddress,
      announcementPubKey: held.openings.announcementPubKey,
      viewTag: held.openings.viewTag,
      requestId: held.openings.requestId,
      challengeId: held.openings.challengeId,
      preimage: held.openings.preimage,
      resource: held.openings.resource,
    };
  }
  return revealed;
}

function presentationMessage(receipt: SignedReceipt, challenge: PresentationChallenge, choice: DisclosureChoice, revealed: RevealedFields): Record<string, unknown> {
  return {
    receiptDigest: receiptDigest(receipt.payload),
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
}

export function presentReceipt(opts: {
  held: HeldReceipt;
  challenge: PresentationChallenge;
  choice: DisclosureChoice;
  registry: Hex;
  agentWalletKey?: Uint8Array;
  agentSignature?: Hex;
  agentWallet?: Hex;
}): SignedPresentation {
  const payload = opts.held.receipt.payload;
  if (payload.payerAgentId !== opts.challenge.payerAgentId) throw new Error("present: challenge agent does not match receipt");
  if (payload.payerAgentRegistry !== opts.challenge.payerAgentRegistry) throw new Error("present: challenge registry does not match receipt");
  if (payload.chainId !== opts.challenge.chainId) throw new Error("present: challenge chain does not match receipt");
  if (opts.choice.mode !== opts.challenge.mode) throw new Error("present: disclosure mode does not match challenge");
  if (opts.challenge.requireAmount && !opts.choice.revealAmount && opts.choice.mode !== "onchain") {
    throw new Error("present: challenge requires amount");
  }
  if (opts.challenge.requireTime && !opts.choice.revealTime && opts.choice.mode !== "onchain") {
    throw new Error("present: challenge requires time");
  }
  const revealed = revealFor(opts.held, opts.choice);
  const message = presentationMessage(opts.held.receipt, opts.challenge, opts.choice, revealed);
  let signature = opts.agentSignature;
  if (!signature) {
    if (!opts.agentWalletKey) throw new Error("present: agent signature missing");
    signature = signTypedData(presentationDomain(opts.challenge.chainId, opts.registry), "ReceiptPresentation", PRESENTATION_FIELDS, message, opts.agentWalletKey);
  }
  return {
    receipt: opts.held.receipt,
    challenge: opts.challenge,
    choice: opts.choice,
    revealed,
    signature,
    signer: opts.agentWallet ?? (opts.agentWalletKey ? addressOfKey(opts.agentWalletKey) : ZERO_ADDRESS),
  };
}

export type RetiredWalletPolicy = {
  acceptRetired: true;
  maxAnchorAgeBlocks: number;
};

export type VerifyContext = {
  expectedChainId: number;
  expectedAudience: string;
  settlement: Hex;
  payerRegistry: RegistryReader;
  providerRegistry: RegistryReader;
  payments: PaymentReader;
  challenges: ChallengeStore;
  expectedProviderAgentId?: string;
  minAmount?: string;
  expectedAsset?: Hex;
  retiredWallets?: RetiredWalletPolicy;
  now?: () => number;
};

function emptyOpenings(): PaymentOpenings {
  return {
    locatorSalt: ("0x" + "00".repeat(32)) as Hex,
    amountSalt: ("0x" + "00".repeat(32)) as Hex,
    timeSalt: ("0x" + "00".repeat(32)) as Hex,
    txHash: ("0x" + "00".repeat(32)) as Hex,
    stealthAddress: ZERO_ADDRESS,
    announcementPubKey: "0x",
    viewTag: 0,
    asset: ZERO_ADDRESS,
    amount: "0",
    requestId: ("0x" + "00".repeat(32)) as Hex,
    challengeId: ("0x" + "00".repeat(32)) as Hex,
    preimage: ("0x" + "00".repeat(32)) as Hex,
    resource: "",
    paidAt: 0,
  };
}

function commitmentsMatch(payload: PaymentReceiptPayload, revealed: RevealedFields, choice: DisclosureChoice): VerifyFailure | null {
  if (choice.revealAmount || choice.mode === "onchain") {
    if (!revealed.amount || !revealed.asset || !revealed.amountSalt) return "disclosure_mismatch";
    const got = amountCommitment({ ...emptyOpenings(), amountSalt: revealed.amountSalt, asset: revealed.asset, amount: revealed.amount });
    if (!sameHex(got, payload.amountCommitment)) return "commitment_mismatch";
  } else if (revealed.amount || revealed.asset || revealed.amountSalt) {
    return "disclosure_mismatch";
  }

  if (choice.revealTime || choice.mode === "onchain") {
    if (revealed.paidAt === undefined || !revealed.timeSalt) return "disclosure_mismatch";
    const got = timeCommitment({ ...emptyOpenings(), timeSalt: revealed.timeSalt, paidAt: revealed.paidAt });
    if (!sameHex(got, payload.timeCommitment)) return "commitment_mismatch";
  } else if (revealed.paidAt !== undefined || revealed.timeSalt) {
    return "disclosure_mismatch";
  }

  if (choice.mode === "onchain") {
    if (!revealed.locator) return "disclosure_mismatch";
    const openings: PaymentOpenings = {
      ...emptyOpenings(),
      locatorSalt: revealed.locator.locatorSalt,
      amountSalt: revealed.amountSalt!,
      timeSalt: revealed.timeSalt!,
      txHash: revealed.locator.txHash,
      stealthAddress: revealed.locator.stealthAddress,
      announcementPubKey: revealed.locator.announcementPubKey,
      viewTag: revealed.locator.viewTag,
      asset: revealed.asset!,
      amount: revealed.amount!,
      requestId: revealed.locator.requestId,
      challengeId: revealed.locator.challengeId,
      preimage: revealed.locator.preimage,
      resource: revealed.locator.resource,
      paidAt: revealed.paidAt!,
    };
    if (!sameHex(locatorCommitment(payload, openings), payload.locatorCommitment)) return "commitment_mismatch";
  } else if (revealed.locator) {
    return "disclosure_mismatch";
  }
  return null;
}

function readPresentation(input: unknown): SignedPresentation | null {
  if (!input || typeof input !== "object") return null;
  const value = input as SignedPresentation;
  const payload = value.receipt?.payload;
  const challenge = value.challenge;
  const choice = value.choice;
  if (!payload || !challenge || !choice || !value.revealed) return null;
  if (payload.version !== RECEIPT_VERSION) return null;
  if (!isAddress(payload.settlement) || !isBytes32(payload.receiptId)) return null;
  if (!isBytes32(payload.locatorCommitment) || !isBytes32(payload.amountCommitment) || !isBytes32(payload.timeCommitment)) return null;
  if (!Number.isInteger(payload.anchorBlock) || payload.anchorBlock < 0) return null;
  if (!isAddress(payload.payerOwnerAtIssuance) || !isAddress(payload.providerWalletAtAnchor)) return null;
  if (typeof value.receipt.signature !== "string" || !/^0x[0-9a-fA-F]+$/.test(value.receipt.signature) || value.receipt.signature.length < 4) return null;
  if (typeof value.signature !== "string" || !/^0x[0-9a-fA-F]+$/.test(value.signature) || value.signature.length < 4) return null;
  if (challenge.mode !== "attested" && challenge.mode !== "onchain") return null;
  if (choice.mode !== "attested" && choice.mode !== "onchain") return null;
  if (!isBytes32(challenge.nonce)) return null;
  if (typeof challenge.audience !== "string" || typeof challenge.expiresAt !== "number") return null;
  return value;
}

export async function verifyPresentation(presentation: unknown, ctx: VerifyContext): Promise<VerifyResult> {
  try {
    return await verifyPresentationInner(presentation, ctx);
  } catch {
    return fail("malformed");
  }
}

async function verifyPresentationInner(input: unknown, ctx: VerifyContext): Promise<VerifyResult> {
  const now = ctx.now ?? (() => Math.floor(Date.now() / 1000));
  const presentation = readPresentation(input);
  if (!presentation) return fail("malformed");
  const receipt = presentation.receipt;
  const payload = receipt.payload;
  const challenge = presentation.challenge;
  const choice = presentation.choice;

  if (payload.chainId !== ctx.expectedChainId || challenge.chainId !== ctx.expectedChainId) return fail("wrong_chain");
  if (!sameAddr(payload.settlement, ctx.settlement)) return fail("receipt_mismatch");
  if (challenge.audience !== ctx.expectedAudience) return fail("wrong_audience");
  if (now() > challenge.expiresAt) return fail("expired_challenge");
  if (ctx.expectedProviderAgentId && payload.providerAgentId !== ctx.expectedProviderAgentId) return fail("provider_mismatch");

  const stored = ctx.challenges.inspect(challenge);
  if (stored === "unknown") return fail("unknown_challenge");
  if (stored === "mismatch") return fail("challenge_mismatch");
  if (stored === "replay") return fail("replay");

  if (challenge.payerAgentId !== payload.payerAgentId || challenge.payerAgentRegistry !== payload.payerAgentRegistry) {
    return fail("challenge_mismatch");
  }
  if (choice.mode !== challenge.mode) return fail("disclosure_mismatch");
  if (challenge.requireAmount && !choice.revealAmount && choice.mode !== "onchain") return fail("disclosure_mismatch");
  if (challenge.requireTime && !choice.revealTime && choice.mode !== "onchain") return fail("disclosure_mismatch");

  const payerRef = parseAgentRegistry(payload.payerAgentRegistry);
  const providerRef = parseAgentRegistry(payload.providerAgentRegistry);
  if (payerRef.chainId !== ctx.payerRegistry.chainId || !sameAddr(payerRef.registry, ctx.payerRegistry.registry)) return fail("wrong_chain");
  if (providerRef.chainId !== ctx.providerRegistry.chainId || !sameAddr(providerRef.registry, ctx.providerRegistry.registry)) return fail("wrong_chain");

  const latest = await ctx.payments.latestBlock();
  if (payload.anchorBlock > latest) return fail("future_anchor");

  const providerId = parseAgentId(payload.providerAgentId);
  const currentProviderWallet = await ctx.providerRegistry.agentWallet(providerId, "latest");
  const currentProviderOwner = await ctx.providerRegistry.ownerOf(providerId, "latest");
  if (currentProviderOwner === null || currentProviderWallet === null) return fail("forged_provider");
  if (currentProviderWallet === ZERO_ADDRESS) return fail("provider_wallet_unset");

  let signerStatus: "current" | "retired" = "current";
  let signingWallet = currentProviderWallet;
  let signingBlock: number | "latest" = "latest";

  if (sameAddr(currentProviderWallet, payload.providerWalletAtAnchor) && sameAddr(receipt.signer, currentProviderWallet)) {
    const ownerAtAnchor = await ctx.providerRegistry.ownerOf(providerId, payload.anchorBlock);
    const walletAtAnchor = await ctx.providerRegistry.agentWallet(providerId, payload.anchorBlock);
    if (ownerAtAnchor === null || walletAtAnchor === null) return fail("forged_provider");
    if (!sameAddr(ownerAtAnchor, payload.providerOwnerAtAnchor) || !sameAddr(walletAtAnchor, payload.providerWalletAtAnchor)) {
      return fail("anchor_mismatch");
    }
    if (!(await anchorIsCoarse(ctx.providerRegistry, providerId, payload.anchorBlock, walletAtAnchor))) {
      return fail("anchor_mismatch");
    }
  } else {
    if (!ctx.retiredWallets?.acceptRetired) return fail("retired_signer");
    if (latest - payload.anchorBlock > ctx.retiredWallets.maxAnchorAgeBlocks) return fail("retired_signer");
    const ownerAtAnchor = await ctx.providerRegistry.ownerOf(providerId, payload.anchorBlock);
    const walletAtAnchor = await ctx.providerRegistry.agentWallet(providerId, payload.anchorBlock);
    if (ownerAtAnchor === null || walletAtAnchor === null || walletAtAnchor === ZERO_ADDRESS) return fail("forged_provider");
    if (!sameAddr(ownerAtAnchor, currentProviderOwner)) return fail("owner_changed");
    if (!sameAddr(ownerAtAnchor, payload.providerOwnerAtAnchor) || !sameAddr(walletAtAnchor, payload.providerWalletAtAnchor)) {
      return fail("anchor_mismatch");
    }
    if (!(await anchorIsCoarse(ctx.providerRegistry, providerId, payload.anchorBlock, walletAtAnchor))) {
      return fail("anchor_mismatch");
    }
    signerStatus = "retired";
    signingWallet = walletAtAnchor;
    signingBlock = payload.anchorBlock;
  }

  const receiptOk = await verifyWalletSignature({
    registry: ctx.providerRegistry,
    wallet: signingWallet,
    domain: receiptDomain(payload.chainId, payload.settlement),
    primaryType: "PaymentReceipt",
    fields: RECEIPT_FIELDS,
    message: payloadMessage(payload),
    signature: receipt.signature,
    digest: receiptDigest(payload),
    block: signingBlock,
  });
  if (!receiptOk) return fail("forged_provider");

  const payerId = parseAgentId(payload.payerAgentId);
  const payerOwner = await ctx.payerRegistry.ownerOf(payerId, "latest");
  const payerWallet = await ctx.payerRegistry.agentWallet(payerId, "latest");
  if (payerOwner === null) return fail("wrong_agent");
  if (!sameAddr(payerOwner, payload.payerOwnerAtIssuance)) return fail("owner_changed");
  if (payerWallet === null || payerWallet === ZERO_ADDRESS) return fail("transferred_identity");

  const message = presentationMessage(receipt, challenge, choice, presentation.revealed);
  const digest = typedDataDigest(presentationDomain(challenge.chainId, ctx.payerRegistry.registry), "ReceiptPresentation", PRESENTATION_FIELDS, message);
  const agentOk = await verifyWalletSignature({
    registry: ctx.payerRegistry,
    wallet: payerWallet,
    domain: presentationDomain(challenge.chainId, ctx.payerRegistry.registry),
    primaryType: "ReceiptPresentation",
    fields: PRESENTATION_FIELDS,
    message,
    signature: presentation.signature,
    digest,
    block: "latest",
  });
  if (!agentOk) return fail("bad_agent_signature");

  const commitmentFailure = commitmentsMatch(payload, presentation.revealed, choice);
  if (commitmentFailure) return fail(commitmentFailure);

  if (ctx.minAmount || ctx.expectedAsset) {
    if (!presentation.revealed.amount || !presentation.revealed.asset) return fail("requirement_unmet");
    if (ctx.minAmount && BigInt(presentation.revealed.amount) < BigInt(ctx.minAmount)) return fail("amount_mismatch");
    if (ctx.expectedAsset && !sameAddr(presentation.revealed.asset, ctx.expectedAsset)) return fail("asset_mismatch");
  }

  if (challenge.requireTime || choice.revealTime || choice.mode === "onchain") {
    const paidAt = presentation.revealed.paidAt;
    if (paidAt === undefined) return fail("disclosure_mismatch");
    if (challenge.timeFrom !== 0 && paidAt < challenge.timeFrom) return fail("time_mismatch");
    if (challenge.timeTo !== 0 && paidAt > challenge.timeTo) return fail("time_mismatch");
  }

  let txHash: Hex | null = null;
  let settlementSender: Hex | null = null;
  let payerLinkChecked = false;
  if (choice.mode === "onchain") {
    const locator = presentation.revealed.locator!;
    const facts = await ctx.payments.payment(locator.txHash, payload.settlement);
    if (!facts.found) return fail("payment_not_found");
    if (!facts.success) return fail("payment_failed");
    if (facts.chainId !== payload.chainId) return fail("wrong_chain");
    if (
      !sameAddr(facts.stealthAddress, locator.stealthAddress) ||
      !sameHex(facts.announcementPubKey, locator.announcementPubKey) ||
      facts.viewTag !== locator.viewTag ||
      !sameHex(facts.requestId, locator.requestId)
    ) {
      return fail("announcement_mismatch");
    }
    if (!sameAddr(facts.asset, presentation.revealed.asset!) || facts.amount.toString() !== presentation.revealed.amount) {
      return fail("amount_mismatch");
    }
    if (facts.paidAt !== presentation.revealed.paidAt) return fail("time_mismatch");
    const bound = paymentRequestId({
      challengeId: locator.challengeId,
      payerAgentRegistry: payload.payerAgentRegistry,
      payerAgentId: payload.payerAgentId,
      preimage: locator.preimage,
    });
    if (!sameHex(bound, facts.requestId)) return fail("payer_link_mismatch");
    if (signerStatus === "current") {
      const setBlock = await ctx.providerRegistry.walletSetBlock(providerId);
      if (setBlock === null || payload.anchorBlock !== anchorBlock(facts.blockNumber, setBlock)) return fail("anchor_mismatch");
    } else {
      if (payload.anchorBlock < facts.blockNumber - (facts.blockNumber % EPOCH_BLOCKS)) return fail("anchor_mismatch");
      if (payload.anchorBlock > facts.blockNumber) {
        const walletAtPayment = await ctx.providerRegistry.agentWallet(providerId, facts.blockNumber);
        if (walletAtPayment !== null && sameAddr(walletAtPayment, payload.providerWalletAtAnchor)) {
          return fail("anchor_mismatch");
        }
      }
    }
    txHash = locator.txHash;
    settlementSender = facts.settlementSender;
    payerLinkChecked = true;
  }

  const consumed = ctx.challenges.consumeExact(challenge);
  if (consumed === "replay") return fail("replay");
  if (consumed !== "ok") return fail("challenge_mismatch");

  return {
    ok: true,
    payerAgentId: payload.payerAgentId,
    providerAgentId: payload.providerAgentId,
    mode: choice.mode,
    amount: presentation.revealed.amount ?? null,
    paidAt: presentation.revealed.paidAt ?? null,
    txHash,
    settlementSender,
    payerLinkChecked,
    signerStatus,
    anchorBlock: payload.anchorBlock,
    disclosure: disclosureReport(choice),
  };
}

export { NATIVE_ASSET, canonicalJson };
