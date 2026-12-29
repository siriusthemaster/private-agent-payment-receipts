import { signTypedData, type TypedField } from "./eip712.ts";
import type { Hex } from "./bytes.ts";

const FIELDS: TypedField[] = [
  { name: "agentId", type: "uint256" },
  { name: "newWallet", type: "address" },
  { name: "owner", type: "address" },
  { name: "deadline", type: "uint256" },
];

export function signAgentWalletSet(opts: {
  chainId: number;
  registry: Hex;
  agentId: bigint;
  newWallet: Hex;
  owner: Hex;
  deadline: bigint;
  newWalletKey: Uint8Array;
}): Hex {
  return signTypedData(
    { name: "ERC8004IdentityRegistry", version: "1", chainId: opts.chainId, verifyingContract: opts.registry },
    "AgentWalletSet",
    FIELDS,
    {
      agentId: opts.agentId,
      newWallet: opts.newWallet,
      owner: opts.owner,
      deadline: opts.deadline,
    },
    opts.newWalletKey,
  );
}
