import { test } from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import { MemoryPayments, MemoryRegistry } from "../src/chain.ts";
import { addressOfKey } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import { providerKeysFromSeed } from "../src/stealth.ts";
import { base64Decode, hexToBytes, type Hex } from "../src/bytes.ts";
import {
  decodeHeader,
  encodeHeader,
  payPaymentRequired,
  ReceiptProvider,
  startProviderServer,
  PAYMENT_REQUIRED,
  PAYMENT_RESPONSE,
  PAYMENT_SIGNATURE,
  RECEIPT_EXTENSION,
  STEALTH_SCHEME,
  type PaymentRequired,
  type SettlementResponse,
} from "../src/x402.ts";
import { key, REGISTRY, SETTLEMENT } from "./helpers.ts";
import { NATIVE_ASSET } from "../src/types.ts";

function get(port: number, path: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

function setup() {
  const payerKey = key("payer-wallet");
  const providerKey = key("provider-wallet");
  const payerRegistry = new MemoryRegistry(1, REGISTRY);
  const providerRegistry = new MemoryRegistry(1, REGISTRY);
  payerRegistry.register(7n, addressOfKey(payerKey));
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
  return { payerKey, payments, provider };
}

test("x402 v2 unpaid request returns PaymentRequired and a paid retry returns a settlement response", async () => {
  const { payerKey, payments, provider } = setup();
  const server = await startProviderServer(provider, 0);
  try {
    const unpaid = await get(server.port, "/resource");
    assert.equal(unpaid.status, 402);
    const raw = String(unpaid.headers[PAYMENT_REQUIRED]);
    assert.match(raw, /^[A-Za-z0-9+/]+={0,2}$/);
    const required = JSON.parse(base64Decode(raw)) as PaymentRequired;
    assert.equal(required.x402Version, 2);
    assert.equal(required.accepts[0]?.scheme, STEALTH_SCHEME);
    assert.equal(required.accepts[0]?.network, "eip155:1");
    assert.equal(required.accepts[0]?.payTo, SETTLEMENT);
    assert.equal(required.error, "PAYMENT-SIGNATURE header is required");

    const payload = await payPaymentRequired({
      required,
      payerAgentRegistry: agentRegistryId(1, REGISTRY),
      payerAgentId: "7",
      registry: REGISTRY,
      agentWalletKey: payerKey,
      now: () => 1_700_000_000,
      settle: async (p) => {
        const txHash = ("0x" + "cd".repeat(32)) as Hex;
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
          settlementSender: "0x2222222222222222222222222222222222222222",
        });
        return txHash;
      },
    });
    const paid = await get(server.port, "/resource", { [PAYMENT_SIGNATURE]: encodeHeader(payload) });
    assert.equal(paid.status, 200);
    const settled = decodeHeader<SettlementResponse>(String(paid.headers[PAYMENT_RESPONSE]));
    assert.equal(settled.success, true);
    assert.equal(settled.network, "eip155:1");
    assert.equal(settled.transaction, payload.payload.txHash);
    assert.equal("payer" in settled, false);
    const receiptInfo = (settled.extensions?.[RECEIPT_EXTENSION] as { info: { receipt: { payload: { payerAgentId: string; locatorCommitment: string } } } }).info;
    assert.equal(receiptInfo.receipt.payload.payerAgentId, "7");
    assert.equal(JSON.stringify(receiptInfo.receipt).includes(payload.payload.txHash), false);

    const replay = await get(server.port, "/resource", { [PAYMENT_SIGNATURE]: encodeHeader(payload) });
    assert.equal(replay.status, 402);
  } finally {
    await server.close();
  }
});

test("malformed payment header returns 400", async () => {
  const { provider } = setup();
  const server = await startProviderServer(provider, 0);
  try {
    const bad = await get(server.port, "/resource", { [PAYMENT_SIGNATURE]: "%%%" });
    assert.equal(bad.status, 400);
  } finally {
    await server.close();
  }
});

test("settlement rejects a payment whose asset or announcement does not match", async () => {
  const { payerKey, payments, provider } = setup();
  const required = provider.paymentRequired();
  const payload = await payPaymentRequired({
    required,
    payerAgentRegistry: agentRegistryId(1, REGISTRY),
    payerAgentId: "7",
    registry: REGISTRY,
    agentWalletKey: payerKey,
    now: () => 1_700_000_000,
    settle: async (p) => {
      const txHash = ("0x" + "cf".repeat(32)) as Hex;
      payments.put(txHash, {
        found: true,
        success: true,
        chainId: 1,
        settlement: SETTLEMENT,
        stealthAddress: p.stealthAddress,
        announcementPubKey: p.announcementPubKey,
        viewTag: p.viewTag,
        asset: "0x4444444444444444444444444444444444444444",
        amount: p.amount,
        requestId: p.requestId,
        paidAt: 1_700_000_000,
        blockNumber: 10,
        settlementSender: null,
      });
      return txHash;
    },
  });
  await assert.rejects(() => provider.settlePayload(payload), /asset mismatch/);

  const required2 = provider.paymentRequired();
  const payload2 = await payPaymentRequired({
    required: required2,
    payerAgentRegistry: agentRegistryId(1, REGISTRY),
    payerAgentId: "7",
    registry: REGISTRY,
    agentWalletKey: payerKey,
    now: () => 1_700_000_000,
    settle: async (p) => {
      const txHash = ("0x" + "d2".repeat(32)) as Hex;
      payments.put(txHash, {
        found: true,
        success: true,
        chainId: 1,
        settlement: SETTLEMENT,
        stealthAddress: p.stealthAddress,
        announcementPubKey: ("0x02" + "99".repeat(32)) as Hex,
        viewTag: p.viewTag,
        asset: NATIVE_ASSET,
        amount: p.amount,
        requestId: p.requestId,
        paidAt: 1_700_000_000,
        blockNumber: 10,
        settlementSender: null,
      });
      return txHash;
    },
  });
  await assert.rejects(() => provider.settlePayload(payload2), /announcement mismatch/);
});

test("concurrent settlement of one payment issues only one receipt", async () => {
  const { payerKey, payments, provider } = setup();
  const required = provider.paymentRequired();
  const payload = await payPaymentRequired({
    required,
    payerAgentRegistry: agentRegistryId(1, REGISTRY),
    payerAgentId: "7",
    registry: REGISTRY,
    agentWalletKey: payerKey,
    now: () => 1_700_000_000,
    settle: async (p) => {
      const txHash = ("0x" + "ce".repeat(32)) as Hex;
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
        settlementSender: null,
      });
      return txHash;
    },
  });
  const results = await Promise.allSettled([provider.settlePayload(payload), provider.settlePayload(payload)]);
  const fulfilled = results.filter((r) => r.status === "fulfilled").length;
  const rejected = results.filter((r) => r.status === "rejected").length;
  assert.equal(fulfilled, 1);
  assert.equal(rejected, 1);
});
