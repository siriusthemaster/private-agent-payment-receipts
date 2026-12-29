/** JSON-RPC client. Demo and tests talk only to a loopback node. */
import type { Hex } from "./bytes.ts";

let id = 0;

export async function rpc<T = unknown>(url: string, method: string, params: unknown[] = []): Promise<T> {
  const u = new URL(url);
  if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") {
    throw new Error("rpc: only loopback nodes are allowed");
  }
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
  });
  const j = (await res.json()) as { result?: T; error?: { message: string; data?: string } };
  if (j.error) throw new Error(method + ": " + j.error.message + (j.error.data ? " " + j.error.data : ""));
  return j.result as T;
}

export async function waitReceipt(
  url: string,
  hash: Hex,
): Promise<{ status: string; blockNumber: string; logs: { address: Hex; topics: Hex[]; data: Hex; logIndex: Hex; transactionHash: Hex }[]; gasUsed: string }> {
  for (let i = 0; i < 400; i++) {
    const r = await rpc<{
      status: string;
      blockNumber: string;
      logs: { address: Hex; topics: Hex[]; data: Hex; logIndex: Hex; transactionHash: Hex }[];
      gasUsed: string;
    } | null>(url, "eth_getTransactionReceipt", [hash]);
    if (r) return r;
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error("receipt timeout");
}
