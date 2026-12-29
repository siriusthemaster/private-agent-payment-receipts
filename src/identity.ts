import { normalizeAddress, type Hex } from "./bytes.ts";

export function agentRegistryId(chainId: number, registry: string): string {
  return "eip155:" + chainId + ":" + normalizeAddress(registry);
}

export function parseAgentRegistry(id: string): { chainId: number; registry: Hex } {
  const m = /^eip155:([1-9][0-9]*):(0x[0-9a-fA-F]{40})$/.exec(id);
  if (!m) throw new Error("bad agent registry id");
  return { chainId: Number(m[1]), registry: normalizeAddress(m[2]!) };
}

export function parseAgentId(id: string): bigint {
  if (!/^[0-9]+$/.test(id)) throw new Error("bad agent id");
  return BigInt(id);
}
