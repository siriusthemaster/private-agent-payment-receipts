This project reuses MIT-licensed code from https://github.com/siriusthemaster/private-x402-agent-pay:

- `src/bytes.ts`
- `src/stealth.ts`
- `contracts/AgentStealthSettlement.sol`

The stealth payment flow, challenge shape, and settlement contract come from that repository. Receipt issuance, ERC-8004 binding, and presentation are new in this repository.

`src/rpc.ts` follows the loopback-only JSON-RPC pattern used by https://github.com/siriusthemaster/kohaku-private-agent-stack.

No code was copied from https://github.com/siriusthemaster/stealth-entitlement-proofs. That project proves a payout to an agent without revealing the stealth address. This project lets a paying agent prove one outbound payment. Attested mode can hide the announcement and transaction. On-chain mode opens them.
