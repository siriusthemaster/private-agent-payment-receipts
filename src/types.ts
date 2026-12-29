import type { Hex } from "./bytes.ts";

export const RECEIPT_VERSION = 3;
export const NATIVE_ASSET = "0x0000000000000000000000000000000000000000" as Hex;
export const MAINNET_IDENTITY_REGISTRY = "0x8004a169fb4a3325136eb29fa0ceb6d2e539a432" as Hex;
export const MAINNET_REPUTATION_REGISTRY = "0x8004baa17c55a88189ae136b182e5fda19de9b63" as Hex;
export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as Hex;
export const ERC1271_MAGIC = "0x1626ba7e";

export type BlockTag = number | "latest";

export type AgentRef = {
  registry: string;
  agentId: string;
};

/** Public receipt. Payment locators stay inside salted commitments. */
export type PaymentReceiptPayload = {
  version: number;
  chainId: number;
  settlement: Hex;
  payerAgentRegistry: string;
  payerAgentId: string;
  providerAgentRegistry: string;
  providerAgentId: string;
  payerOwnerAtIssuance: Hex;
  providerOwnerAtAnchor: Hex;
  providerWalletAtAnchor: Hex;
  anchorBlock: number;
  receiptId: Hex;
  locatorCommitment: Hex;
  amountCommitment: Hex;
  timeCommitment: Hex;
};

export type PaymentOpenings = {
  locatorSalt: Hex;
  amountSalt: Hex;
  timeSalt: Hex;
  txHash: Hex;
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
  asset: Hex;
  amount: string;
  requestId: Hex;
  challengeId: Hex;
  preimage: Hex;
  resource: string;
  paidAt: number;
};

export type SignedReceipt = {
  payload: PaymentReceiptPayload;
  signature: Hex;
  signer: Hex;
};

export type HeldReceipt = {
  receipt: SignedReceipt;
  openings: PaymentOpenings;
};

export type DisclosureMode = "attested" | "onchain";

export type DisclosureChoice = {
  mode: DisclosureMode;
  revealAmount: boolean;
  revealTime: boolean;
};

export type PresentationChallenge = {
  audience: string;
  nonce: Hex;
  expiresAt: number;
  chainId: number;
  payerAgentRegistry: string;
  payerAgentId: string;
  mode: DisclosureMode;
  requireAmount: boolean;
  requireTime: boolean;
  timeFrom: number;
  timeTo: number;
};

export type RevealedFields = {
  amount?: string;
  asset?: Hex;
  amountSalt?: Hex;
  paidAt?: number;
  timeSalt?: Hex;
  locator?: {
    locatorSalt: Hex;
    txHash: Hex;
    stealthAddress: Hex;
    announcementPubKey: Hex;
    viewTag: number;
    requestId: Hex;
    challengeId: Hex;
    preimage: Hex;
    resource: string;
  };
};

export type SignedPresentation = {
  receipt: SignedReceipt;
  challenge: PresentationChallenge;
  choice: DisclosureChoice;
  revealed: RevealedFields;
  signature: Hex;
  signer: Hex;
};

export type PaymentAuthorization = {
  requestId: Hex;
  chainId: number;
  payerAgentRegistry: string;
  payerAgentId: string;
  txHash: Hex;
  stealthAddress: Hex;
  amount: string;
  signature: Hex;
};

export type VerifyFailure =
  | "malformed"
  | "wrong_chain"
  | "expired_challenge"
  | "replay"
  | "wrong_audience"
  | "wrong_agent"
  | "agent_wallet_unset"
  | "transferred_identity"
  | "bad_agent_signature"
  | "forged_provider"
  | "provider_wallet_unset"
  | "issuance_state_mismatch"
  | "receipt_mismatch"
  | "commitment_mismatch"
  | "disclosure_mismatch"
  | "payment_not_found"
  | "payment_failed"
  | "announcement_mismatch"
  | "amount_mismatch"
  | "time_mismatch"
  | "challenge_mismatch"
  | "already_issued"
  | "unknown_challenge"
  | "owner_changed"
  | "retired_signer"
  | "future_anchor"
  | "anchor_mismatch"
  | "provider_mismatch"
  | "asset_mismatch"
  | "payer_link_mismatch"
  | "requirement_unmet";

export type DisclosureReport = {
  zeroKnowledge: false;
  mode: DisclosureMode;
  trust: string;
  reveals: string[];
  hides: string[];
};

export type VerifySuccess = {
  ok: true;
  payerAgentId: string;
  providerAgentId: string;
  mode: DisclosureMode;
  amount: string | null;
  paidAt: number | null;
  txHash: Hex | null;
  settlementSender: Hex | null;
  payerLinkChecked: boolean;
  signerStatus: "current" | "retired";
  anchorBlock: number;
  disclosure: DisclosureReport;
};

export type VerifyResult = VerifySuccess | { ok: false; reason: VerifyFailure };

export type RegistryReader = {
  chainId: number;
  registry: Hex;
  ownerOf(agentId: bigint, block?: BlockTag): Promise<Hex | null>;
  agentWallet(agentId: bigint, block?: BlockTag): Promise<Hex | null>;
  code(address: Hex, block?: BlockTag): Promise<Hex>;
  isValidSignature(wallet: Hex, digest: Hex, signature: Hex, block?: BlockTag): Promise<boolean>;
  walletSetBlock(agentId: bigint): Promise<number | null>;
};

export type PaymentFacts = {
  found: boolean;
  success: boolean;
  chainId: number;
  settlement: Hex;
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
  asset: Hex;
  amount: bigint;
  requestId: Hex;
  paidAt: number;
  blockNumber: number;
  settlementSender: Hex | null;
};

export type PaymentReader = {
  chainId: number;
  latestBlock(): Promise<number>;
  payment(txHash: Hex, settlement: Hex): Promise<PaymentFacts>;
};

export type NonceStore = {
  /** Atomically consume a nonce. Returns false if it was already used. */
  consume(nonce: string): boolean;
};
