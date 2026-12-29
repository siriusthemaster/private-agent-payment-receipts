import type { DisclosureChoice, DisclosureReport } from "./types.ts";
import { EPOCH_BLOCKS } from "./bind.ts";

export function disclosureReport(choice: DisclosureChoice): DisclosureReport {
  const timing =
    "The public anchor is the later of the start of a " +
    EPOCH_BLOCKS +
    "-block epoch and the block where the provider wallet was set. It does not name the payment block.";
  if (choice.mode === "onchain") {
    return {
      zeroKnowledge: false,
      mode: "onchain",
      trust:
        "The verifier checks the opened payment on chain and checks that the payment request id commits to the payer agent. The provider link still rests on the provider signature, because the verifier does not hold the provider viewing key.",
      reveals: [
        "payer and provider ERC-8004 ids",
        "transaction hash, stealth address, announcement public key, and view tag",
        "asset, amount, request id, resource, and payment time",
        "the settlement sender is visible to anyone who reads that transaction",
        timing,
      ],
      hides: ["the agent's other receipts"],
    };
  }
  const reveals = [
    "payer and provider ERC-8004 ids",
    "payer owner bound at issuance",
    "that the named provider attested a payment",
    "coarse anchor block",
    timing,
    "A chain observer can still see the payment transaction and its block. The presentation does not repeat that time unless payment time is opened.",
  ];
  if (choice.revealAmount) reveals.push("asset and amount, opened from a salted commitment");
  if (choice.revealTime) reveals.push("payment time, opened from a salted commitment");
  return {
    zeroKnowledge: false,
    mode: "attested",
    trust: "The verifier trusts the provider signature. It does not check that the payment exists on chain, and it does not check the payer binding.",
    reveals,
    hides: [
      "transaction hash",
      "stealth address and announcement",
      "request id and resource",
      ...(choice.revealAmount ? [] : ["asset and amount"]),
      ...(choice.revealTime ? [] : ["payment time"]),
      "exact issue time",
      "the payment block",
      "the agent's other receipts",
    ],
  };
}
