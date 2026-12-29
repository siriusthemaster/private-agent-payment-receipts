import { normalizeAddress, type Hex } from "./bytes.ts";
import {
  decodeAddressWord,
  decodeAnnouncement,
  decodeStealthPayment,
  encodeGetAgentWallet,
  encodeIsValidSignature,
  encodeOwnerOf,
  TOPIC_AGENT_WALLET_KEY,
  TOPIC_ANNOUNCEMENT,
  TOPIC_METADATA_SET,
  TOPIC_STEALTH_PAYMENT,
  TOPIC_TRANSFER,
} from "./abi.ts";
import { rpc } from "./rpc.ts";
import { erc1271Accepted } from "./wallet.ts";
import type { BlockTag, PaymentFacts, PaymentReader, RegistryReader } from "./types.ts";
import { ZERO_ADDRESS } from "./types.ts";

function tag(block: BlockTag | undefined): string {
  if (block === undefined || block === "latest") return "latest";
  return "0x" + block.toString(16);
}

export class RpcRegistryReader implements RegistryReader {
  readonly chainId: number;
  readonly registry: Hex;
  private readonly url: string;
  private readonly fromBlock: string;

  constructor(url: string, chainId: number, registry: Hex, fromBlock = 0) {
    this.url = url;
    this.chainId = chainId;
    this.registry = normalizeAddress(registry);
    this.fromBlock = "0x" + fromBlock.toString(16);
  }

  private async call(to: Hex, data: Hex, block?: BlockTag): Promise<string | null> {
    try {
      return await rpc<string>(this.url, "eth_call", [{ to, data }, tag(block)]);
    } catch {
      return null;
    }
  }

  async ownerOf(agentId: bigint, block?: BlockTag): Promise<Hex | null> {
    const raw = await this.call(this.registry, encodeOwnerOf(agentId), block);
    if (raw === null || raw === "0x") return null;
    return decodeAddressWord(raw);
  }

  async agentWallet(agentId: bigint, block?: BlockTag): Promise<Hex | null> {
    const raw = await this.call(this.registry, encodeGetAgentWallet(agentId), block);
    if (raw === null || raw === "0x") return null;
    return decodeAddressWord(raw);
  }

  async code(address: Hex, block?: BlockTag): Promise<Hex> {
    const raw = await rpc<string>(this.url, "eth_getCode", [normalizeAddress(address), tag(block)]);
    return (raw ?? "0x") as Hex;
  }

  async isValidSignature(wallet: Hex, digest: Hex, signature: Hex, block?: BlockTag): Promise<boolean> {
    const raw = await this.call(normalizeAddress(wallet), encodeIsValidSignature(digest, signature), block);
    return erc1271Accepted(raw);
  }

  async walletSetBlock(agentId: bigint): Promise<number | null> {
    const agentTopic = "0x" + agentId.toString(16).padStart(64, "0");
    const logs = await rpc<{ blockNumber: string }[]>(this.url, "eth_getLogs", [
      {
        address: this.registry,
        fromBlock: this.fromBlock,
        toBlock: "latest",
        topics: [TOPIC_METADATA_SET, agentTopic, TOPIC_AGENT_WALLET_KEY],
      },
    ]);
    if (logs.length) return Number(BigInt(logs[logs.length - 1]!.blockNumber));
    // Registration sets the agent wallet to the owner without a later wallet-set event.
    const minted = await rpc<{ blockNumber: string }[]>(this.url, "eth_getLogs", [
      {
        address: this.registry,
        fromBlock: this.fromBlock,
        toBlock: "latest",
        topics: [TOPIC_TRANSFER, "0x" + "0".repeat(64), null, agentTopic],
      },
    ]);
    if (!minted.length) return null;
    return Number(BigInt(minted[0]!.blockNumber));
  }
}

export class RpcPaymentReader implements PaymentReader {
  readonly chainId: number;
  private readonly url: string;

  constructor(url: string, chainId: number) {
    this.url = url;
    this.chainId = chainId;
  }

  async latestBlock(): Promise<number> {
    return Number(BigInt(await rpc<string>(this.url, "eth_blockNumber")));
  }

  async payment(txHash: Hex, settlement: Hex): Promise<PaymentFacts> {
    const empty: PaymentFacts = {
      found: false,
      success: false,
      chainId: this.chainId,
      settlement: normalizeAddress(settlement),
      stealthAddress: ZERO_ADDRESS,
      announcementPubKey: "0x",
      viewTag: 0,
      asset: ZERO_ADDRESS,
      amount: 0n,
      requestId: ("0x" + "00".repeat(32)) as Hex,
      paidAt: 0,
      blockNumber: 0,
      settlementSender: null,
    };
    const receipt = await rpc<{
      status: string;
      blockNumber: string;
      logs: { address: string; topics: string[]; data: string; logIndex: string; transactionHash: string }[];
    } | null>(this.url, "eth_getTransactionReceipt", [txHash]);
    if (!receipt) return empty;
    const tx = await rpc<{ to: string | null; from: string } | null>(this.url, "eth_getTransactionByHash", [txHash]);
    if (!tx || !tx.to || tx.to.toLowerCase() !== settlement.toLowerCase()) {
      return { ...empty, found: true, success: false };
    }
    const block = await rpc<{ timestamp: string } | null>(this.url, "eth_getBlockByNumber", [receipt.blockNumber, false]);
    const logs = receipt.logs.filter((l) => l.address.toLowerCase() === settlement.toLowerCase());
    const annLog = logs.find((l) => l.topics[0]?.toLowerCase() === TOPIC_ANNOUNCEMENT);
    const payLog = logs.find((l) => l.topics[0]?.toLowerCase() === TOPIC_STEALTH_PAYMENT);
    if (!annLog || !payLog) return { ...empty, found: true, success: receipt.status === "0x1" };
    const ann = decodeAnnouncement(annLog);
    const pay = decodeStealthPayment(payLog);
    const viewTag = ann.metadata.length >= 4 ? Number.parseInt(ann.metadata.slice(2, 4), 16) : 0;
    return {
      found: true,
      success: receipt.status === "0x1",
      chainId: this.chainId,
      settlement: normalizeAddress(settlement),
      stealthAddress: ann.stealthAddress,
      announcementPubKey: ann.announcementPubKey,
      viewTag,
      asset: pay.asset,
      amount: pay.amount,
      requestId: pay.requestId,
      paidAt: block ? Number(BigInt(block.timestamp)) : 0,
      blockNumber: Number(BigInt(receipt.blockNumber)),
      settlementSender: normalizeAddress(pay.payer),
    };
  }
}

type Snapshot = { block: number; owner: Hex; wallet: Hex };

export class MemoryRegistry implements RegistryReader {
  readonly chainId: number;
  readonly registry: Hex;
  block = 1;
  private readonly history = new Map<string, Snapshot[]>();
  private readonly walletBlocks = new Map<string, number>();
  private readonly codes = new Map<string, Hex>();
  private readonly contractSigners = new Map<string, Hex>();

  constructor(chainId: number, registry: Hex) {
    this.chainId = chainId;
    this.registry = normalizeAddress(registry);
  }

  advance(to?: number): void {
    this.block = to ?? this.block + 1;
  }

  private push(agentId: bigint, owner: Hex, wallet: Hex): void {
    const key = agentId.toString();
    const list = this.history.get(key) ?? [];
    list.push({ block: this.block, owner: normalizeAddress(owner), wallet: normalizeAddress(wallet) });
    this.history.set(key, list);
    this.walletBlocks.set(key, this.block);
  }

  register(agentId: bigint, owner: Hex): void {
    this.push(agentId, owner, owner);
  }

  setWallet(agentId: bigint, wallet: Hex): void {
    const cur = this.snapshot(agentId, this.block);
    if (!cur) throw new Error("unknown agent");
    this.push(agentId, cur.owner, wallet);
  }

  transfer(agentId: bigint, newOwner: Hex): void {
    this.push(agentId, newOwner, ZERO_ADDRESS);
  }

  setCode(address: Hex, code: Hex, signer?: Hex): void {
    this.codes.set(normalizeAddress(address), code);
    if (signer) this.contractSigners.set(normalizeAddress(address), normalizeAddress(signer));
  }

  private snapshot(agentId: bigint, block: number): Snapshot | null {
    const list = this.history.get(agentId.toString());
    if (!list) return null;
    let found: Snapshot | null = null;
    for (const row of list) {
      if (row.block <= block) found = row;
    }
    return found;
  }

  async ownerOf(agentId: bigint, block: BlockTag = "latest"): Promise<Hex | null> {
    const at = block === "latest" ? this.block : block;
    return this.snapshot(agentId, at)?.owner ?? null;
  }

  async agentWallet(agentId: bigint, block: BlockTag = "latest"): Promise<Hex | null> {
    const at = block === "latest" ? this.block : block;
    const snap = this.snapshot(agentId, at);
    if (!snap) return null;
    return snap.wallet;
  }

  async code(address: Hex, _block?: BlockTag): Promise<Hex> {
    return this.codes.get(normalizeAddress(address)) ?? "0x";
  }

  async walletSetBlock(agentId: bigint): Promise<number | null> {
    return this.walletBlocks.get(agentId.toString()) ?? null;
  }

  async isValidSignature(wallet: Hex, digest: Hex, signature: Hex, _block?: BlockTag): Promise<boolean> {
    const signer = this.contractSigners.get(normalizeAddress(wallet));
    if (!signer) return false;
    const { recoverDigest } = await import("./eip712.ts");
    const recovered = recoverDigest(digest, signature);
    return recovered !== null && recovered === signer;
  }
}

export class MemoryPayments implements PaymentReader {
  readonly chainId: number;
  block = 10;
  private readonly rows = new Map<string, PaymentFacts>();

  constructor(chainId: number) {
    this.chainId = chainId;
  }

  async latestBlock(): Promise<number> {
    return this.block;
  }

  put(txHash: Hex, facts: PaymentFacts): void {
    this.rows.set(txHash.toLowerCase(), facts);
  }

  async payment(txHash: Hex): Promise<PaymentFacts> {
    return (
      this.rows.get(txHash.toLowerCase()) ?? {
        found: false,
        success: false,
        chainId: this.chainId,
        settlement: ZERO_ADDRESS,
        stealthAddress: ZERO_ADDRESS,
        announcementPubKey: "0x",
        viewTag: 0,
        asset: ZERO_ADDRESS,
        amount: 0n,
        requestId: ("0x" + "00".repeat(32)) as Hex,
        paidAt: 0,
        blockNumber: 0,
        settlementSender: null,
      }
    );
  }
}

export class MemoryNonces {
  private readonly used = new Set<string>();
  consume(nonce: string): boolean {
    const key = nonce.toLowerCase();
    if (this.used.has(key)) return false;
    this.used.add(key);
    return true;
  }
}
