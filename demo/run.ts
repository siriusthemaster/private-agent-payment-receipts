/**
 * One-command local demo.
 *
 * Starts an Anvil mainnet fork, reads the live ERC-8004 identity registry,
 * registers demo agents on the fork only, settles private x402 v2 payments,
 * issues receipts, and lets the visitor choose a disclosure.
 *
 * Nothing is broadcast to a public network.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { request as httpRequest } from "node:http";
import { hexToBytes, type Hex } from "../src/bytes.ts";
import { decodeMintedAgentId, encodePayNative, encodeRegister, encodeSetAgentWallet, encodeTransferFrom } from "../src/abi.ts";
import { signAgentWalletSet } from "../src/agent-wallet.ts";
import { RpcPaymentReader, RpcRegistryReader } from "../src/chain.ts";
import { addressOfKey } from "../src/eip712.ts";
import { agentRegistryId } from "../src/identity.ts";
import { canonicalDigest } from "../src/canonical.ts";
import { signTypedData } from "../src/eip712.ts";
import { EPOCH_BLOCKS } from "../src/bind.ts";
import { buildChallenge, presentReceipt, presentationDomain, PRESENTATION_FIELDS, receiptDigest, verifyPresentation } from "../src/receipt.ts";
import { MemoryChallengeStore } from "../src/store.ts";
import type { SignedPresentation, VerifyResult } from "../src/types.ts";
import { rpc, waitReceipt } from "../src/rpc.ts";
import { providerKeysFromSeed, scalarFromLabel } from "../src/stealth.ts";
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
  type PaymentRequired,
  type SettlementResponse,
} from "../src/x402.ts";
import { MAINNET_IDENTITY_REGISTRY, type DisclosureChoice, type HeldReceipt } from "../src/types.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FORK_URL = process.env.FORK_URL ?? "https://ethereum.publicnode.com";
const ANVIL_PORT = 8547;
const PROVIDER_PORT = 8787;
const UI_PORT = 8788;
const RPC = "http://127.0.0.1:" + ANVIL_PORT;
const REGISTRY = MAINNET_IDENTITY_REGISTRY;
const AMOUNT_WEI = 1_000_000_000_000_000n;
const AUDIENCE = "marketplace.example";

const seed = hexToBytes("0x" + "42".repeat(32));
const payerOwnerKey = scalarFromLabel(seed, "demo-payer-owner");
const providerOwnerKey = scalarFromLabel(seed, "demo-provider-owner");
const nextOwnerKey = scalarFromLabel(seed, "demo-next-owner");
const rotatedPayerKey = scalarFromLabel(seed, "demo-payer-rotated");
const rotatedProviderKey = scalarFromLabel(seed, "demo-provider-rotated");
const spareOwnerKey = scalarFromLabel(seed, "demo-spare-owner");
const walletOwnerKey = scalarFromLabel(seed, "demo-1271-owner");

type DemoState = {
  preview: string;
  forkBlock: string;
  registry: string;
  registryCodeBytes: number;
  payerAgentId: string;
  providerAgentId: string;
  resourceLabel: string;
  amountLabel: string;
  receiptsIssued: number;
  providerRotated: boolean;
  payerRotated: boolean;
  defaultRejectsRetiredSigner: boolean;
  contractWalletVerified: boolean;
  negatives: Record<string, string>;
  ui: string;
};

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

async function startAnvil(): Promise<ChildProcess> {
  const child = spawn(
    "anvil",
    ["--port", String(ANVIL_PORT), "--fork-url", FORK_URL, "--chain-id", "1", "--hardfork", "prague", "--silent"],
    { stdio: "ignore", env: { ...process.env, PATH: process.env.PATH + ":" + (process.env.HOME ?? "") + "/.foundry/bin" } },
  );
  for (let i = 0; i < 120; i++) {
    try {
      await rpc(RPC, "eth_chainId");
      return child;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  child.kill();
  throw new Error("anvil fork did not start. Check FORK_URL and that the ERC-8004 registry is reachable.");
}

async function fund(addr: Hex): Promise<void> {
  await rpc(RPC, "anvil_setBalance", [addr, "0x56BC75E2D63100000"]);
}

async function send(from: Hex, tx: Record<string, unknown>): Promise<{ logs: { address: Hex; topics: Hex[]; data: Hex; logIndex: Hex; transactionHash: Hex }[]; status: string }> {
  const hash = await rpc<Hex>(RPC, "eth_sendTransaction", [{ from, ...tx }]);
  const receipt = await waitReceipt(RPC, hash);
  if (receipt.status !== "0x1") throw new Error("tx failed " + hash);
  return receipt;
}

async function registerAgent(owner: Hex, uri: string): Promise<string> {
  await rpc(RPC, "anvil_impersonateAccount", [owner]);
  const receipt = await send(owner, { to: REGISTRY, data: encodeRegister(uri) });
  const id = decodeMintedAgentId(receipt.logs, REGISTRY);
  if (id === null) throw new Error("register did not mint an agent");
  return id.toString();
}

function artifactBytecode(name: string): Hex {
  const j = JSON.parse(readFileSync(join(ROOT, "out", name, name.replace(".sol", "") + ".json"), "utf8")) as {
    bytecode: { object: Hex };
  };
  return j.bytecode.object;
}

async function deploy(from: Hex, bytecode: Hex): Promise<Hex> {
  await rpc(RPC, "anvil_impersonateAccount", [from]);
  const hash = await rpc<Hex>(RPC, "eth_sendTransaction", [{ from, data: bytecode }]);
  const receipt = await waitReceipt(RPC, hash);
  if (receipt.status !== "0x1") throw new Error("deploy failed");
  const full = await rpc<{ contractAddress: Hex }>(RPC, "eth_getTransactionReceipt", [hash]);
  return full.contractAddress.toLowerCase() as Hex;
}

function walletBytecode(owner: Hex): Hex {
  const base = artifactBytecode("Agent1271Wallet.sol");
  return (base + owner.slice(2).padStart(64, "0")) as Hex;
}

async function payFromOneTimeSender(settlement: Hex, p: { stealthAddress: Hex; announcementPubKey: Hex; viewTag: number; amount: bigint; requestId: Hex }): Promise<Hex> {
  const senderKey = scalarFromLabel(hexToBytes(p.requestId), "demo-one-time-sender");
  const sender = addressOfKey(senderKey);
  await fund(sender);
  await rpc(RPC, "anvil_impersonateAccount", [sender]);
  const metadata = ("0x" + p.viewTag.toString(16).padStart(2, "0")) as Hex;
  const hash = await rpc<Hex>(RPC, "eth_sendTransaction", [
    {
      from: sender,
      to: settlement,
      value: "0x" + p.amount.toString(16),
      data: encodePayNative(p.stealthAddress, p.announcementPubKey, metadata, p.requestId),
    },
  ]);
  const receipt = await waitReceipt(RPC, hash);
  if (receipt.status !== "0x1") throw new Error("payment failed");
  return hash.toLowerCase() as Hex;
}

async function rotateWallet(owner: Hex, agentId: string, newWallet: Hex, newWalletKey: Uint8Array): Promise<void> {
  await fund(newWallet);
  const block = await rpc<{ timestamp: string }>(RPC, "eth_getBlockByNumber", ["latest", false]);
  const deadline = BigInt(block.timestamp) + 240n;
  const signature = signAgentWalletSet({
    chainId: 1,
    registry: REGISTRY,
    agentId: BigInt(agentId),
    newWallet,
    owner,
    deadline,
    newWalletKey,
  });
  await rpc(RPC, "anvil_impersonateAccount", [owner]);
  await send(owner, { to: REGISTRY, data: encodeSetAgentWallet(BigInt(agentId), newWallet, deadline, signature) });
}

function page(state: DemoState): string {
  const checks = Object.entries(state.negatives)
    .map(([k, v]) => `<li><span>${labelCheck(k)}</span><strong>${labelReason(v)}</strong></li>`)
    .join("");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Private payment receipts</title>
  <style>
    :root { color-scheme: dark; --bg:#0b0d10; --card:#14181e; --line:#2a313c; --text:#eef2f6; --muted:#9aa6b2; --accent:#d7ff6a; }
    * { box-sizing: border-box; }
    body { margin:0; font: 16px/1.45 ui-sans-serif, system-ui, sans-serif; background:var(--bg); color:var(--text); }
    main { max-width: 820px; margin: 0 auto; padding: 28px 18px 64px; }
    .kicker { color: var(--accent); letter-spacing: .08em; text-transform: uppercase; font-size: 12px; }
    h1 { font-size: clamp(28px, 5vw, 42px); line-height: 1.05; margin: 8px 0 12px; }
    p, label, li { color: var(--muted); }
    .status { border: 1px solid var(--line); background: var(--card); padding: 12px 14px; border-radius: 12px; margin: 18px 0; }
    .steps { display:grid; gap: 10px; margin: 18px 0; }
    .step, section, .receipt { background: var(--card); border: 1px solid var(--line); border-radius: 16px; padding: 16px; }
    .step strong, h2, .receipt h3 { color: var(--text); }
    h2 { margin: 0 0 8px; font-size: 18px; }
    .choice { display:flex; gap: 10px; align-items:flex-start; margin: 10px 0; }
    button { width:100%; margin-top: 14px; border:0; border-radius: 12px; padding: 14px 16px; font: inherit; font-weight: 650; background: var(--accent); color:#111; }
    button:disabled { opacity: .45; }
    .why { min-height: 1.2em; font-size: 14px; }
    .result { margin-top: 16px; }
    .grid { display:grid; gap: 12px; margin-top: 12px; }
    @media (min-width: 720px) { .grid { grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); } }
    ul { padding-left: 18px; }
    li { padding: 6px 0; border-top: 1px solid var(--line); }
    .checks li { display:flex; justify-content:space-between; gap: 12px; }
    .receipt li span { display:block; overflow-wrap:anywhere; }
    .receipt .grid strong { display:block; margin-bottom: 4px; color: var(--text); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color: var(--text); }
  </style>
</head>
<body>
  <main>
    <div class="kicker">Pre-mainnet preview</div>
    <h1>Pay once. Prove only what you choose.</h1>
    <p>Local mainnet fork of block ${state.forkBlock}. Nothing here is deployed to a public network. This is selective disclosure, not zero knowledge.</p>
    <div class="status" id="status">Status: payments settled and receipts issued for agent ${state.payerAgentId}.</div>
    <div class="steps">
      <div class="step"><strong>1. Payment</strong><br>${state.resourceLabel} paid ${state.amountLabel} to a one-time stealth address. The payment is bound to the paying agent before settlement.</div>
      <div class="step"><strong>2. Receipt</strong><br>Provider agent ${state.providerAgentId} signed a receipt with salted commitments. The public receipt shows a coarse anchor, not the payment block or the issue time.</div>
      <div class="step"><strong>3. Disclosure</strong><br>Choose what a marketplace verifier may see.</div>
    </div>
    <section>
      <h2>What should this proof show?</h2>
      <label class="choice"><input type="radio" name="mode" value="attested"> <span><strong>Provider attestation</strong><br>Prove the named provider signed a receipt. Hide the transaction and stealth address. The verifier trusts the provider and does not check the payer binding.</span></label>
      <label class="choice"><input type="checkbox" id="amount"> Include amount</label>
      <label class="choice"><input type="checkbox" id="time"> Include payment time</label>
      <label class="choice"><input type="radio" name="mode" value="onchain"> <span><strong>On-chain check</strong><br>Open the payment so the verifier can check the chain and the payer binding. This reveals the transaction, stealth address, and the settlement sender to anyone who looks up that transaction. The provider link still rests on the provider signature.</span></label>
      <p>Timing that stays visible: the public anchor is the later of the start of a ${EPOCH_BLOCKS}-block epoch and the block where the provider wallet was set. If that wallet was set later in the epoch, the anchor is the wallet-set block, which is already public. A chain observer can still see when the payment landed. The presentation does not show the exact issue time.</p>
      <p class="why" id="why">Choose a disclosure mode to continue.</p>
      <button id="prove" disabled>Show this proof</button>
      <div class="result" id="result"></div>
    </section>
    <section style="margin-top:12px">
      <h2>Checks already run</h2>
      <p>After provider wallet rotation, the default verifier rejected the earlier receipt: ${state.defaultRejectsRetiredSigner ? "yes" : "no"}. Payer wallet rotation completed: ${state.payerRotated ? "yes" : "no"}. Contract wallet on this fork: ${state.contractWalletVerified ? "verified" : "not verified"}.</p>
      <ul class="checks">${checks}</ul>
    </section>
  </main>
  <script>
    const prove = document.getElementById("prove");
    const why = document.getElementById("why");
    const amount = document.getElementById("amount");
    const time = document.getElementById("time");
    function selectedMode() {
      const picked = document.querySelector("input[name=mode]:checked");
      return picked ? picked.value : "";
    }
    function sync() {
      const mode = selectedMode();
      const onchain = mode === "onchain";
      amount.disabled = onchain;
      time.disabled = onchain;
      if (onchain) { amount.checked = true; time.checked = true; }
      if (!mode) {
        prove.disabled = true;
        why.textContent = "Choose a disclosure mode to continue.";
      } else {
        prove.disabled = false;
        why.textContent = mode === "attested"
          ? "The verifier will trust the provider signature and will not see the transaction."
          : "The verifier will check the opened payment and the payer binding on chain.";
      }
    }
    document.querySelectorAll("input").forEach((el) => el.addEventListener("change", sync));
    prove.addEventListener("click", async () => {
      prove.disabled = true;
      why.textContent = "Checking the presentation.";
      const res = await fetch("/api/prove", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ mode: selectedMode(), revealAmount: amount.checked, revealTime: time.checked }),
      });
      const body = await res.json();
      document.getElementById("status").textContent = body.ok
        ? "Status: presentation verified for the chosen disclosure."
        : "Status: presentation rejected.";
      document.getElementById("result").innerHTML = body.html;
      sync();
    });
    sync();
  </script>
</body>
</html>`;
}

function resignOpening(presentation: SignedPresentation, txHash: Hex, key: Uint8Array): SignedPresentation {
  const revealed = {
    ...presentation.revealed,
    locator: { ...presentation.revealed.locator!, txHash },
  };
  const challenge = presentation.challenge;
  const message = {
    receiptDigest: receiptDigest(presentation.receipt.payload),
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
    revealedDigest: canonicalDigest(revealed),
  };
  return {
    ...presentation,
    revealed,
    signature: signTypedData(presentationDomain(challenge.chainId, REGISTRY), "ReceiptPresentation", PRESENTATION_FIELDS, message, key),
  };
}

function labelReason(reason: string): string {
  const labels: Record<string, string> = {
    replay: "Rejected: challenge already used",
    commitment_mismatch: "Rejected: opening does not match the receipt",
    bad_agent_signature: "Rejected: not signed by the current agent wallet",
    wrong_chain: "Rejected: wrong chain",
    wrong_audience: "Rejected: wrong audience",
    forged_provider: "Rejected: provider signature is invalid",
    expired_challenge: "Rejected: challenge expired",
    transferred_identity: "Rejected: identity transferred and wallet unset",
    owner_changed: "Rejected: payer owner changed after issuance",
    retired_signer: "Rejected: provider wallet is no longer current",
    unknown_challenge: "Rejected: challenge was not issued by this verifier",
    accepted: "Accepted",
  };
  return labels[reason] ?? reason;
}

function labelCheck(key: string): string {
  const labels: Record<string, string> = {
    replay: "Replay",
    wrongAgent: "Wrong agent",
    wrongChain: "Wrong chain",
    wrongAudience: "Wrong audience",
    forgedProvider: "Forged provider",
    expiredChallenge: "Expired challenge",
    transferredIdentity: "Transferred identity",
    receiptSwapped: "Swapped payment opening",
    selfMadeChallenge: "Self-made challenge",
    retiredSigner: "Retired provider wallet",
  };
  return labels[key] ?? key;
}

function list(items: string[]): string {
  return "<ul>" + items.map((item) => `<li><span>${item}</span></li>`).join("") + "</ul>";
}

function resultHtml(result: VerifyResult, choice: DisclosureChoice): string {
  if (!result.ok) return `<p>Rejected: ${result.reason}</p>`;
  const sees = [
    "Payer agent " + result.payerAgentId + " and provider agent " + result.providerAgentId,
    "A coarse anchor block, " + result.anchorBlock + ", not the payment block or the issue time",
    "Provider signer is " + result.signerStatus,
    choice.mode === "attested" ? "The provider attested this receipt" : "The opened payment was checked on chain",
    result.amount ? "Amount 0.001 ETH" : "Amount was not opened",
    result.paidAt ? "Payment time was opened" : "Payment time was not opened",
    result.txHash ? "Transaction " + result.txHash : "Transaction stays hidden",
    result.payerLinkChecked ? "Payer binding was checked" : "Payer binding was not checked",
    result.settlementSender ? "Settlement sender " + result.settlementSender : "Settlement sender was not returned",
  ];
  return `<div class="receipt">
    <h3>Verified receipt</h3>
    <p>${result.disclosure.trust}</p>
    <div class="grid">
      <div><strong>What the verifier sees</strong>${list(sees)}</div>
      <div><strong>What stays hidden</strong>${list(result.disclosure.hides)}</div>
    </div>
    <p>Timing: the anchor does not name the payment block. A chain observer can still see the payment transaction. Exact issue time is not a public field.</p>
  </div>`;
}

async function payOnce(opts: {
  providerPort: number;
  settlement: Hex;
  payerAgentId: string;
  payerKey: Uint8Array;
}): Promise<HeldReceipt> {
  const unpaid = await get(opts.providerPort, "/resource");
  if (unpaid.status !== 402) throw new Error("expected 402");
  const required = decodeHeader<PaymentRequired>(String(unpaid.headers[PAYMENT_REQUIRED]));
  if (required.x402Version !== 2 || required.accepts[0]?.scheme !== "exact-stealth") throw new Error("expected x402 v2 stealth requirement");
  const payload = await payPaymentRequired({
    required,
    settle: (p) => payFromOneTimeSender(opts.settlement, p),
    payerAgentRegistry: agentRegistryId(1, REGISTRY),
    payerAgentId: opts.payerAgentId,
    registry: REGISTRY,
    agentWalletKey: opts.payerKey,
  });
  const paid = await get(opts.providerPort, "/resource", { [PAYMENT_SIGNATURE]: encodeHeader(payload) });
  if (paid.status !== 200) throw new Error("expected 200, got " + paid.status + " " + paid.body);
  const settled = decodeHeader<SettlementResponse>(String(paid.headers[PAYMENT_RESPONSE]));
  if (!settled.success || "payer" in settled) throw new Error("settlement response invalid");
  const info = (settled.extensions?.[RECEIPT_EXTENSION] as { info: HeldReceipt }).info;
  return { receipt: info.receipt, openings: info.openings };
}

async function verifyStored(
  presentation: SignedPresentation,
  ctx: {
    settlement: Hex;
    registry: RpcRegistryReader;
    payments: RpcPaymentReader;
    expectedChainId?: number;
    expectedAudience?: string;
  },
): Promise<VerifyResult> {
  const challenges = new MemoryChallengeStore();
  challenges.issue(presentation.challenge);
  return verifyPresentation(presentation, {
    expectedChainId: ctx.expectedChainId ?? 1,
    expectedAudience: ctx.expectedAudience ?? AUDIENCE,
    settlement: ctx.settlement,
    payerRegistry: ctx.registry,
    providerRegistry: ctx.registry,
    payments: ctx.payments,
    challenges,
  });
}

async function main(): Promise<void> {
  const anvil = await startAnvil();
  let providerClose: (() => Promise<void>) | undefined;
  let ui: ReturnType<typeof createServer> | undefined;
  try {
    const code = await rpc<string>(RPC, "eth_getCode", [REGISTRY, "latest"]);
    if (!code || code === "0x") throw new Error("ERC-8004 identity registry has no code on this fork");
    const forkBlock = await rpc<string>(RPC, "eth_blockNumber");
    const fromBlock = Number(BigInt(forkBlock));
    const payerOwner = addressOfKey(payerOwnerKey);
    const providerOwner = addressOfKey(providerOwnerKey);
    const nextOwner = addressOfKey(nextOwnerKey);
    const spareOwner = addressOfKey(spareOwnerKey);
    const walletOwner = addressOfKey(walletOwnerKey);
    await fund(payerOwner);
    await fund(providerOwner);
    await fund(nextOwner);
    await fund(spareOwner);
    await fund(walletOwner);

    const payerAgentId = await registerAgent(payerOwner, "data:application/json,{\"name\":\"Market research agent\"}");
    const providerAgentId = await registerAgent(providerOwner, "data:application/json,{\"name\":\"Market data provider\"}");
    const spareAgentId = await registerAgent(spareOwner, "data:application/json,{\"name\":\"Transfer check agent\"}");
    const walletAgentId = await registerAgent(walletOwner, "data:application/json,{\"name\":\"Contract wallet provider\"}");
    const settlement = await deploy(providerOwner, artifactBytecode("AgentStealthSettlement.sol"));
    const contractWallet = await deploy(walletOwner, walletBytecode(walletOwner));

    const registry = new RpcRegistryReader(RPC, 1, REGISTRY, fromBlock);
    const payments = new RpcPaymentReader(RPC, 1);
    const providerKeys = providerKeysFromSeed(hexToBytes("0x" + "43".repeat(32)));
    let provider = new ReceiptProvider({
      keys: providerKeys,
      chainId: 1,
      settlement,
      amount: AMOUNT_WEI.toString(),
      resource: "http://127.0.0.1/resource",
      providerAgentId,
      providerWalletKey: providerOwnerKey,
      providerRegistry: registry,
      payerRegistry: registry,
      payments,
    });
    let server = await startProviderServer(provider, PROVIDER_PORT);
    providerClose = server.close;

    const first = await payOnce({ providerPort: server.port, settlement, payerAgentId, payerKey: payerOwnerKey });
    const second = await payOnce({ providerPort: server.port, settlement, payerAgentId, payerKey: payerOwnerKey });
    const spare = await payOnce({ providerPort: server.port, settlement, payerAgentId: spareAgentId, payerKey: spareOwnerKey });

    await rpc(RPC, "anvil_impersonateAccount", [spareOwner]);
    await send(spareOwner, { to: REGISTRY, data: encodeTransferFrom(spareOwner, nextOwner, BigInt(spareAgentId)) });
    const transferred = await verifyStored(
      presentReceipt({
        held: spare,
        challenge: buildChallenge({
          audience: AUDIENCE,
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          chainId: 1,
          payerAgentRegistry: agentRegistryId(1, REGISTRY),
          payerAgentId: spareAgentId,
          mode: "attested",
        }),
        choice: { mode: "attested", revealAmount: false, revealTime: false },
        agentWalletKey: spareOwnerKey,
        registry: REGISTRY,
      }),
      { settlement, registry, payments },
    );
    const transferredReason = transferred.ok ? "accepted" : transferred.reason;

    await rotateWallet(providerOwner, providerAgentId, addressOfKey(rotatedProviderKey), rotatedProviderKey);
    await rotateWallet(payerOwner, payerAgentId, addressOfKey(rotatedPayerKey), rotatedPayerKey);

    const historical = await verifyStored(
      presentReceipt({
        held: first,
        challenge: buildChallenge({
          audience: AUDIENCE,
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          chainId: 1,
          payerAgentRegistry: agentRegistryId(1, REGISTRY),
          payerAgentId,
          mode: "attested",
        }),
        choice: { mode: "attested", revealAmount: false, revealTime: false },
        agentWalletKey: rotatedPayerKey,
        agentWallet: addressOfKey(rotatedPayerKey),
        registry: REGISTRY,
      }),
      { settlement, registry, payments },
    );
    const defaultRejectsRetiredSigner = !historical.ok && historical.reason === "retired_signer";
    if (!defaultRejectsRetiredSigner) {
      throw new Error("expected retired signer rejection, got " + (historical.ok ? "accepted" : historical.reason));
    }

    await server.close();
    provider = new ReceiptProvider({
      keys: providerKeys,
      chainId: 1,
      settlement,
      amount: AMOUNT_WEI.toString(),
      resource: "http://127.0.0.1/resource",
      providerAgentId,
      providerWalletKey: rotatedProviderKey,
      providerRegistry: registry,
      payerRegistry: registry,
      payments,
    });
    server = await startProviderServer(provider, PROVIDER_PORT);
    providerClose = server.close;
    const liveReceipt = await payOnce({
      providerPort: server.port,
      settlement,
      payerAgentId,
      payerKey: rotatedPayerKey,
    });

    await rotateWallet(walletOwner, walletAgentId, contractWallet, walletOwnerKey);
    const walletProvider = new ReceiptProvider({
      keys: providerKeysFromSeed(hexToBytes("0x" + "44".repeat(32))),
      chainId: 1,
      settlement,
      amount: AMOUNT_WEI.toString(),
      resource: "http://127.0.0.1/resource",
      providerAgentId: walletAgentId,
      providerWalletKey: walletOwnerKey,
      providerRegistry: registry,
      payerRegistry: registry,
      payments,
    });
    const walletServer = await startProviderServer(walletProvider, 0);
    let contractWalletVerified = false;
    try {
      const walletHeld = await payOnce({
        providerPort: walletServer.port,
        settlement,
        payerAgentId,
        payerKey: rotatedPayerKey,
      });
      if (walletHeld.receipt.signer !== contractWallet) throw new Error("contract wallet did not sign the receipt");
      const walletPresentation = presentReceipt({
        held: walletHeld,
        challenge: buildChallenge({
          audience: AUDIENCE,
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          chainId: 1,
          payerAgentRegistry: agentRegistryId(1, REGISTRY),
          payerAgentId,
          mode: "attested",
        }),
        choice: { mode: "attested", revealAmount: false, revealTime: false },
        agentWalletKey: rotatedPayerKey,
        agentWallet: addressOfKey(rotatedPayerKey),
        registry: REGISTRY,
      });
      const walletResult = await verifyStored(walletPresentation, { settlement, registry, payments });
      if (!walletResult.ok) throw new Error("contract wallet receipt failed: " + walletResult.reason);
      contractWalletVerified = true;
    } finally {
      await walletServer.close();
    }

    const negatives: Record<string, string> = { retiredSigner: "retired_signer" };
    const baseChallenge = () =>
      buildChallenge({
        audience: AUDIENCE,
        expiresAt: Math.floor(Date.now() / 1000) + 300,
        chainId: 1,
        payerAgentRegistry: agentRegistryId(1, REGISTRY),
        payerAgentId,
        mode: "onchain",
      });
    const onchainChoice: DisclosureChoice = { mode: "onchain", revealAmount: true, revealTime: true };
    const live = presentReceipt({
      held: liveReceipt,
      challenge: baseChallenge(),
      choice: onchainChoice,
      agentWalletKey: rotatedPayerKey,
      agentWallet: addressOfKey(rotatedPayerKey),
      registry: REGISTRY,
    });
    const used = new MemoryChallengeStore();
    used.issue(live.challenge);
    const ok = await verifyPresentation(live, {
      expectedChainId: 1,
      expectedAudience: AUDIENCE,
      settlement,
      payerRegistry: registry,
      providerRegistry: registry,
      payments,
      challenges: used,
    });
    if (!ok.ok) throw new Error("happy path failed: " + ok.reason);
    const replay = await verifyPresentation(live, {
      expectedChainId: 1,
      expectedAudience: AUDIENCE,
      settlement,
      payerRegistry: registry,
      providerRegistry: registry,
      payments,
      challenges: used,
    });
    negatives.replay = replay.ok ? "accepted" : replay.reason;

    const swapped = resignOpening(
      presentReceipt({
        held: liveReceipt,
        challenge: baseChallenge(),
        choice: onchainChoice,
        agentWalletKey: rotatedPayerKey,
        registry: REGISTRY,
      }),
      second.openings.txHash,
      rotatedPayerKey,
    );
    const swappedResult = await verifyStored(swapped, { settlement, registry, payments });
    negatives.receiptSwapped = swappedResult.ok ? "accepted" : swappedResult.reason;

    const wrongAgent = presentReceipt({
      held: liveReceipt,
      challenge: baseChallenge(),
      choice: onchainChoice,
      agentWalletKey: nextOwnerKey,
      registry: REGISTRY,
    });
    const wrong = await verifyStored(wrongAgent, { settlement, registry, payments });
    negatives.wrongAgent = wrong.ok ? "accepted" : wrong.reason;

    const wrongChain = await verifyStored(live, { settlement, registry, payments, expectedChainId: 8453 });
    negatives.wrongChain = wrongChain.ok ? "accepted" : wrongChain.reason;

    const wrongAudience = await verifyStored(live, { settlement, registry, payments, expectedAudience: "other.example" });
    negatives.wrongAudience = wrongAudience.ok ? "accepted" : wrongAudience.reason;

    const forged = { ...live, receipt: { ...liveReceipt.receipt, signature: live.signature } };
    const forgedResult = await verifyStored(forged, { settlement, registry, payments });
    negatives.forgedProvider = forgedResult.ok ? "accepted" : forgedResult.reason;

    const expiredPresentation = presentReceipt({
      held: liveReceipt,
      challenge: { ...baseChallenge(), expiresAt: Math.floor(Date.now() / 1000) - 5 },
      choice: onchainChoice,
      agentWalletKey: rotatedPayerKey,
      registry: REGISTRY,
    });
    const expired = await verifyStored(expiredPresentation, { settlement, registry, payments });
    negatives.expiredChallenge = expired.ok ? "accepted" : expired.reason;

    const invented = presentReceipt({
      held: liveReceipt,
      challenge: baseChallenge(),
      choice: onchainChoice,
      agentWalletKey: rotatedPayerKey,
      registry: REGISTRY,
    });
    const inventedResult = await verifyPresentation(invented, {
      expectedChainId: 1,
      expectedAudience: AUDIENCE,
      settlement,
      payerRegistry: registry,
      providerRegistry: registry,
      payments,
      challenges: new MemoryChallengeStore(),
    });
    negatives.selfMadeChallenge = inventedResult.ok ? "accepted" : inventedResult.reason;
    negatives.transferredIdentity = transferredReason;

    const state: DemoState = {
      preview: "Pre-mainnet preview on a local mainnet fork. Not for live funds.",
      forkBlock: String(BigInt(forkBlock)),
      registry: REGISTRY,
      registryCodeBytes: (code.length - 2) / 2,
      payerAgentId,
      providerAgentId,
      resourceLabel: "Market data request",
      amountLabel: "0.001 ETH",
      receiptsIssued: 5,
      providerRotated: true,
      payerRotated: true,
      defaultRejectsRetiredSigner,
      contractWalletVerified,
      negatives,
      ui: "http://127.0.0.1:" + UI_PORT + "/",
    };

    mkdirSync(join(ROOT, "demo/out"), { recursive: true });
    writeFileSync(join(ROOT, "demo/out/report.json"), JSON.stringify(state, null, 2) + "\n");

    ui = createServer(async (req, res) => {
      if (req.method === "POST" && req.url === "/api/prove") {
        const chunks: Buffer[] = [];
        for await (const chunk of req) chunks.push(chunk as Buffer);
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as DisclosureChoice;
        const choice: DisclosureChoice = {
          mode: body.mode === "onchain" ? "onchain" : "attested",
          revealAmount: body.mode === "onchain" ? true : Boolean(body.revealAmount),
          revealTime: body.mode === "onchain" ? true : Boolean(body.revealTime),
        };
        const presentation = presentReceipt({
          held: liveReceipt,
          challenge: buildChallenge({
            audience: AUDIENCE,
            expiresAt: Math.floor(Date.now() / 1000) + 300,
            chainId: 1,
            payerAgentRegistry: agentRegistryId(1, REGISTRY),
            payerAgentId,
            mode: choice.mode,
            requireAmount: choice.revealAmount,
            requireTime: choice.revealTime,
          }),
          choice,
          agentWalletKey: rotatedPayerKey,
          agentWallet: addressOfKey(rotatedPayerKey),
          registry: REGISTRY,
        });
        const result = await verifyStored(presentation, { settlement, registry, payments });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: result.ok, html: resultHtml(result, choice) }));
        return;
      }
      if (req.url === "/report.json") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(readFileSync(join(ROOT, "demo/out/report.json")));
        return;
      }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(page(state));
    });
    await new Promise<void>((resolve) => ui!.listen(UI_PORT, "127.0.0.1", () => resolve()));

    console.log(JSON.stringify(state, null, 2));
    console.log("Demo UI: http://127.0.0.1:" + UI_PORT + "/");
    console.log("Leave this process running to inspect the local preview.");
    await new Promise(() => undefined);
  } catch (err) {
    anvil.kill();
    if (providerClose) await providerClose();
    if (ui) ui.close();
    throw err;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
