/**
 * x402 v2 HTTP integration for the exact-stealth scheme.
 *
 * Unpaid request: 402 with PAYMENT-REQUIRED carrying a PaymentRequired object.
 * Paid retry: PAYMENT-SIGNATURE carries a PaymentPayload.
 * Success: 200 with PAYMENT-RESPONSE carrying a SettlementResponse.
 * Headers use standard base64 JSON, as required by the HTTP transport.
 *
 * This scheme settles on chain before the paid retry. The provider then issues
 * at most one receipt for that payment, bound to a payer authorization that
 * names the transaction, stealth address, and amount.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomBytes } from "node:crypto";
import { base64Decode, base64Encode, normalizeAddress, type Hex } from "./bytes.ts";
import { checkAnnouncement, decodeMetaAddress, deriveStealthAddress, encodeMetaAddress, metaOf, randomScalar, type ProviderKeys } from "./stealth.ts";
import { agentRegistryId } from "./identity.ts";
import { issueReceipt, newPreimage, signPaymentAuthorization } from "./receipt.ts";
import { isWeakSalt, paymentRequestId } from "./bind.ts";
import { MemoryIssuedStore, type IssuedStore } from "./store.ts";
import type { HeldReceipt, PaymentAuthorization, PaymentReader, RegistryReader } from "./types.ts";
import { NATIVE_ASSET } from "./types.ts";

export const PAYMENT_REQUIRED = "payment-required";
export const PAYMENT_SIGNATURE = "payment-signature";
export const PAYMENT_RESPONSE = "payment-response";
export const STEALTH_SCHEME = "exact-stealth";
export const RECEIPT_EXTENSION = "agent-payment-receipt";

export type ResourceInfo = {
  url: string;
  description?: string;
  mimeType?: string;
};

export type PaymentRequirements = {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
};

export type PaymentRequired = {
  x402Version: 2;
  error?: string;
  resource: ResourceInfo;
  accepts: PaymentRequirements[];
  extensions?: Record<string, unknown>;
};

export type StealthPaymentData = {
  challengeId: Hex;
  preimage: Hex;
  requestId: Hex;
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
  txHash: Hex;
  payerAgentRegistry: string;
  payerAgentId: string;
  authorization: PaymentAuthorization;
};

export type PaymentPayload = {
  x402Version: 2;
  resource?: ResourceInfo;
  accepted: PaymentRequirements;
  payload: StealthPaymentData;
  extensions?: Record<string, unknown>;
};

export type SettlementResponse = {
  success: boolean;
  errorReason?: string;
  transaction: string;
  network: string;
  amount?: string;
  extensions?: Record<string, unknown>;
};

export function encodeHeader(value: unknown): string {
  return base64Encode(JSON.stringify(value));
}

export function decodeHeader<T>(header: string): T {
  return JSON.parse(base64Decode(header.trim())) as T;
}

export function networkId(chainId: number): string {
  return "eip155:" + chainId;
}

export function buildPaymentRequired(input: {
  resource: string;
  amount: string;
  chainId: number;
  settlement: Hex;
  stealthMetaAddress: string;
  challengeId: Hex;
  expiry: number;
  providerAgentRegistry: string;
  providerAgentId: string;
}): PaymentRequired {
  decodeMetaAddress(input.stealthMetaAddress);
  return {
    x402Version: 2,
    error: "PAYMENT-SIGNATURE header is required",
    resource: {
      url: input.resource,
      description: "Paid resource settled to a one-time stealth address",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: STEALTH_SCHEME,
        network: networkId(input.chainId),
        amount: input.amount,
        asset: NATIVE_ASSET,
        payTo: normalizeAddress(input.settlement),
        maxTimeoutSeconds: 300,
        extra: {
          stealthMetaAddress: input.stealthMetaAddress,
          settlement: normalizeAddress(input.settlement),
          challengeId: input.challengeId,
          expiry: input.expiry,
          erc8004: {
            registry: input.providerAgentRegistry,
            agentId: input.providerAgentId,
          },
        },
      },
    ],
    extensions: {
      [RECEIPT_EXTENSION]: {
        info: { version: 3, modes: ["attested", "onchain"] },
        schema: {
          type: "object",
          properties: { version: { type: "number" }, modes: { type: "array" } },
        },
      },
    },
  };
}

export type SettleFn = (p: {
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
  amount: bigint;
  requestId: Hex;
}) => Promise<Hex>;

export async function payPaymentRequired(opts: {
  required: PaymentRequired;
  settle: SettleFn;
  payerAgentRegistry: string;
  payerAgentId: string;
  registry: Hex;
  agentWalletKey: Uint8Array;
  preimage?: Hex;
  now?: () => number;
}): Promise<PaymentPayload> {
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const accepted = opts.required.accepts[0];
  if (!accepted || accepted.scheme !== STEALTH_SCHEME) throw new Error("unsupported payment requirement");
  const extra = accepted.extra ?? {};
  const challengeId = extra.challengeId as Hex;
  const expiry = Number(extra.expiry);
  const metaAddress = String(extra.stealthMetaAddress ?? "");
  if (!challengeId || !metaAddress) throw new Error("payment requirement missing stealth fields");
  if (now() > expiry) throw new Error("challenge expired");
  const chainId = Number(accepted.network.split(":")[1]);
  const meta = decodeMetaAddress(metaAddress);
  const derived = deriveStealthAddress(meta, randomScalar());
  const preimage = opts.preimage ?? newPreimage();
  if (isWeakSalt(preimage)) throw new Error("payment preimage is weak");
  const requestId = paymentRequestId({
    challengeId,
    payerAgentRegistry: opts.payerAgentRegistry,
    payerAgentId: opts.payerAgentId,
    preimage,
  });
  const txHash = await opts.settle({
    stealthAddress: derived.stealthAddress,
    announcementPubKey: derived.announcementPubKey,
    viewTag: derived.viewTag,
    amount: BigInt(accepted.amount),
    requestId,
  });
  const authorization = signPaymentAuthorization({
    requestId,
    chainId,
    payerAgentRegistry: opts.payerAgentRegistry,
    payerAgentId: opts.payerAgentId,
    txHash,
    stealthAddress: derived.stealthAddress,
    amount: accepted.amount,
    registry: opts.registry,
    agentWalletKey: opts.agentWalletKey,
  });
  return {
    x402Version: 2,
    resource: opts.required.resource,
    accepted,
    payload: {
      challengeId,
      preimage,
      requestId,
      stealthAddress: derived.stealthAddress,
      announcementPubKey: derived.announcementPubKey,
      viewTag: derived.viewTag,
      txHash,
      payerAgentRegistry: opts.payerAgentRegistry,
      payerAgentId: opts.payerAgentId,
      authorization,
    },
  };
}

type IssuedChallenge = {
  challengeId: Hex;
  expiry: number;
  required: PaymentRequired;
};

export class ReceiptProvider {
  readonly keys: ProviderKeys;
  readonly metaAddress: string;
  readonly resource: string;
  readonly chainId: number;
  private readonly issued = new Map<string, IssuedChallenge>();
  private readonly issuedReceipts: IssuedStore;
  private readonly opts: {
    keys: ProviderKeys;
    chainId: number;
    settlement: Hex;
    amount: string;
    resource: string;
    providerAgentId: string;
    providerWalletKey: Uint8Array;
    providerRegistry: RegistryReader;
    payerRegistry: RegistryReader;
    payments: PaymentReader;
    issued?: IssuedStore;
    now?: () => number;
  };

  constructor(opts: ReceiptProvider["opts"]) {
    this.opts = opts;
    this.keys = opts.keys;
    this.metaAddress = encodeMetaAddress(metaOf(opts.keys));
    this.resource = opts.resource;
    this.chainId = opts.chainId;
    this.issuedReceipts = opts.issued ?? new MemoryIssuedStore();
  }

  paymentRequired(): PaymentRequired {
    const now = this.opts.now ?? (() => Math.floor(Date.now() / 1000));
    const challengeId = ("0x" + randomBytes(32).toString("hex")) as Hex;
    const expiry = now() + 300;
    const required = buildPaymentRequired({
      resource: this.opts.resource,
      amount: this.opts.amount,
      chainId: this.opts.chainId,
      settlement: this.opts.settlement,
      stealthMetaAddress: this.metaAddress,
      challengeId,
      expiry,
      providerAgentRegistry: agentRegistryId(this.opts.providerRegistry.chainId, this.opts.providerRegistry.registry),
      providerAgentId: this.opts.providerAgentId,
    });
    this.issued.set(challengeId.toLowerCase(), { challengeId, expiry, required });
    return required;
  }

  async settlePayload(payload: PaymentPayload): Promise<{ settlement: SettlementResponse; held: HeldReceipt }> {
    if (payload.x402Version !== 2) throw Object.assign(new Error("unsupported x402 version"), { status: 400 });
    const sub = payload.payload;
    if (!sub?.challengeId || !sub.preimage || !sub.requestId || !sub.txHash || !sub.authorization) {
      throw Object.assign(new Error("malformed payment payload"), { status: 400 });
    }
    const challenge = this.issued.get(sub.challengeId.toLowerCase());
    if (!challenge) throw Object.assign(new Error("unknown request"), { status: 402 });
    const accepted = challenge.required.accepts[0]!;
    if (payload.accepted.scheme !== STEALTH_SCHEME || payload.accepted.network !== accepted.network) {
      throw Object.assign(new Error("payment requirements mismatch"), { status: 400 });
    }
    if (payload.accepted.amount !== accepted.amount || payload.accepted.payTo.toLowerCase() !== accepted.payTo.toLowerCase()) {
      throw Object.assign(new Error("payment requirements mismatch"), { status: 400 });
    }
    if (String(payload.accepted.asset).toLowerCase() !== String(accepted.asset).toLowerCase()) {
      throw Object.assign(new Error("payment requirements mismatch"), { status: 400 });
    }

    try {
      const now = this.opts.now ?? (() => Math.floor(Date.now() / 1000));
      if (now() > challenge.expiry) throw Object.assign(new Error("challenge expired"), { status: 402 });
      const bound = paymentRequestId({
        challengeId: sub.challengeId,
        payerAgentRegistry: sub.payerAgentRegistry,
        payerAgentId: sub.payerAgentId,
        preimage: sub.preimage,
      });
      if (bound.toLowerCase() !== sub.requestId.toLowerCase()) {
        throw Object.assign(new Error("payment is not bound to this payer agent"), { status: 402 });
      }
      const match = checkAnnouncement(this.keys, sub.announcementPubKey, sub.stealthAddress);
      if (!match || match.viewTag !== sub.viewTag) throw Object.assign(new Error("stealth address is not this provider"), { status: 402 });
      const facts = await this.opts.payments.payment(sub.txHash, this.opts.settlement);
      if (!facts.found || !facts.success) throw Object.assign(new Error("payment not found"), { status: 402 });
      if (facts.amount !== BigInt(accepted.amount)) throw Object.assign(new Error("payment amount mismatch"), { status: 402 });
      if (facts.asset.toLowerCase() !== accepted.asset.toLowerCase()) throw Object.assign(new Error("payment asset mismatch"), { status: 402 });
      if (facts.requestId.toLowerCase() !== sub.requestId.toLowerCase()) throw Object.assign(new Error("request mismatch"), { status: 402 });
      if (facts.stealthAddress.toLowerCase() !== sub.stealthAddress.toLowerCase()) throw Object.assign(new Error("stealth mismatch"), { status: 402 });
      if (facts.announcementPubKey.toLowerCase() !== sub.announcementPubKey.toLowerCase() || facts.viewTag !== sub.viewTag) {
        throw Object.assign(new Error("announcement mismatch"), { status: 402 });
      }

      const held = await issueReceipt({
        chainId: this.opts.chainId,
        settlement: this.opts.settlement,
        payerAgentRegistry: sub.payerAgentRegistry,
        payerAgentId: sub.payerAgentId,
        providerAgentRegistry: agentRegistryId(this.opts.providerRegistry.chainId, this.opts.providerRegistry.registry),
        providerAgentId: this.opts.providerAgentId,
        resource: this.opts.resource,
        txHash: sub.txHash,
        challengeId: sub.challengeId,
        preimage: sub.preimage,
        expectedAsset: accepted.asset as `0x${string}`,
        expectedStealthAddress: sub.stealthAddress,
        expectedAnnouncementPubKey: sub.announcementPubKey,
        expectedViewTag: sub.viewTag,
        providerRegistry: this.opts.providerRegistry,
        payerRegistry: this.opts.payerRegistry,
        payments: this.opts.payments,
        authorization: sub.authorization,
        issued: this.issuedReceipts,
        providerWalletKey: this.opts.providerWalletKey,
      });

      const settlement: SettlementResponse = {
        success: true,
        transaction: sub.txHash.toLowerCase(),
        network: networkId(this.opts.chainId),
        amount: facts.amount.toString(),
        extensions: {
          [RECEIPT_EXTENSION]: {
            info: { receipt: held.receipt, openings: held.openings },
            schema: { type: "object" },
          },
        },
      };
      return { settlement, held };
    } catch (err) {
      throw err;
    }
  }
}

function readBody(_req: IncomingMessage): Promise<void> {
  return Promise.resolve();
}

export function startProviderServer(provider: ReceiptProvider, port: number): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      await readBody(req);
      const path = new URL(provider.resource, "http://127.0.0.1").pathname;
      if (req.method !== "GET" || req.url !== path) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "not found" }));
        return;
      }
      const header = req.headers[PAYMENT_SIGNATURE];
      if (typeof header !== "string") {
        const required = provider.paymentRequired();
        res.writeHead(402, {
          "content-type": "application/json",
          [PAYMENT_REQUIRED]: encodeHeader(required),
        });
        res.end(JSON.stringify({ error: "payment required" }));
        return;
      }
      let payload: PaymentPayload;
      try {
        payload = decodeHeader<PaymentPayload>(header);
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "malformed payment payload" }));
        return;
      }
      const { settlement } = await provider.settlePayload(payload);
      res.writeHead(200, {
        "content-type": "application/json",
        [PAYMENT_RESPONSE]: encodeHeader(settlement),
      });
      res.end(JSON.stringify({ ok: true }));
    } catch (err) {
      const status = typeof err === "object" && err && "status" in err ? Number((err as { status: number }).status) : 402;
      const message = err instanceof Error ? err.message : "rejected";
      const failed: SettlementResponse = {
        success: false,
        errorReason: message,
        transaction: "",
        network: networkId(provider.chainId),
      };
      res.writeHead(status === 400 ? 400 : 402, {
        "content-type": "application/json",
        [PAYMENT_RESPONSE]: encodeHeader(failed),
      });
      res.end(JSON.stringify({ error: message }));
    }
  });
  return new Promise((resolve, reject) => {
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("no port"));
        return;
      }
      resolve({
        port: addr.port,
        close: () => new Promise((r, j) => server.close((e) => (e ? j(e) : r()))),
      });
    });
  });
}
