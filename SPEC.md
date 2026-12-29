# Private payment receipts for ERC-8004 agents

Status: pre-mainnet preview. Local fork only. Not for live funds. Nothing in this document is a mainnet deployment.

## Goal

After a private x402 payment to a one-time stealth address, the provider issues a signed receipt bound to that payment and to the paying agent's ERC-8004 identity. The agent can later prove one payment without handing over its other receipts.

Scope is receipts only. Reputation and feedback are out of scope.

## Actors

- Paying agent: holds an ERC-8004 identity and an agent wallet. The wallet may be an EOA or an ERC-1271 contract.
- Provider: serves a paid resource, holds an ERC-8004 identity, and receives funds on a fresh stealth address.
- Verifier: a marketplace or dispute process that issues a challenge and checks one presentation.

## Payment and x402 v2

The HTTP flow follows x402 v2:

1. Unpaid request returns 402 and a base64 `PAYMENT-REQUIRED` header with a `PaymentRequired` object.
2. The client retries with a base64 `PAYMENT-SIGNATURE` header carrying a `PaymentPayload`.
3. Success returns 200 and a base64 `PAYMENT-RESPONSE` header carrying a `SettlementResponse`.

This preview uses scheme `exact-stealth`, network `eip155:1`, native asset, and `payTo` equal to the settlement contract. Scheme-specific fields live in `extra`: stealth meta-address, settlement, challenge id, expiry, and the provider ERC-8004 id.

The client chooses a secret preimage before settlement. The on-chain request id is:

`keccak256(challengeId, payerAgentRegistry, payerAgentId, preimage)`

The client derives a fresh ERC-5564 address, settles through `AgentStealthSettlement.payNative`, then signs a payment authorization with the current payer agent wallet. The authorization binds request id, chain, payer agent, transaction hash, stealth address, and amount.

The provider accepts a claim only when the submitted preimage and payer agent recompute the on-chain request id, the settled asset matches the offer, and the on-chain announcement matches the announcement checked with the provider viewing key. Issuance requires those announcement fields and rejects a mismatch. A chain observer who does not have the preimage cannot claim the payment for another agent.

`SettlementResponse` includes the transaction and omits `payer`. The receipt and openings travel in extension `agent-payment-receipt` so the paying agent can disclose later. The signed receipt itself does not contain the transaction hash or stealth address.

Malformed payment headers return 400. Failed payment checks return 402.

## Receipt

The provider signs an EIP-712 `PaymentReceipt` version 3. Domain name: `Private Payment Receipt`.

The public receipt binds:

- chain id and settlement contract
- payer and provider ERC-8004 ids
- payer owner at issuance
- provider owner and agent wallet at the anchor block
- coarse anchor block and receipt id
- salted locator commitment
- salted amount commitment
- salted time commitment

The public receipt does not include the exact issue time or the payment block.

The anchor block is the later of:

- the start of the 7200-block epoch that contains the payment block
- the block where the provider's current wallet was set

If the provider wallet was set after the epoch started, the public anchor is that wallet-set block. The receipt does not also publish the payment block. The verifier rejects an anchor that is neither an epoch start nor a block where that provider wallet was set. On-chain mode recomputes the expected anchor from the opened payment block and the current wallet-set block. Attested mode cannot pin the epoch, because the payment block stays hidden. A chain observer can still see the payment transaction.

The locator commitment covers transaction hash, stealth address, announcement public key, view tag, request id, challenge id, preimage, and resource. Salts stay with the paying agent until disclosure. Issuance rejects a salt that is not 32 bytes, is all zero, is all `0xff`, has fewer than four distinct bytes, or was already used by that issuer. The library issues at most one receipt per payment.

The provider issues a receipt only after the payer authorization verifies against the current payer agent wallet and matches the settled payment.

## Who signs, and how rotation is checked

- By default the provider receipt signature must be valid for the provider's current agent wallet. EOAs use ECDSA recovery. Contracts use ERC-1271 `isValidSignature`. A 23-byte EIP-7702 designator is treated as an EOA.
- The verifier also checks that owner and wallet at the anchor block match the values in the receipt.
- A future anchor is rejected.
- Acceptance of a retired provider wallet is an explicit verifier policy with a maximum anchor age in blocks. The result reports `signerStatus` as `current` or `retired`.
- A retired-wallet check also requires that the provider owner at the anchor is still the current owner.
- True issuance time cannot be proven from the receipt. The anchor is a coarse public bound, not an external timestamp. A retired key can still sign inside a window that a verifier chose to accept.
- Live presentation: the signature must be valid for the current payer agent wallet. After same-owner rotation, the new wallet presents. After transfer, the receipt is rejected because the payer owner bound at issuance no longer matches. The new owner cannot present the previous owner's receipts.

## Presentation

A stolen receipt is not enough. The verifier issues a challenge with audience, nonce, expiry, chain id, payer agent id, disclosure mode, and optional amount or time requirements, and stores that challenge. The agent signs those fields, the chosen disclosure, and a digest of the revealed openings.

The verifier accepts only an exact match to a stored challenge. A presenter cannot invent a challenge or drop `requireAmount`, `requireTime`, or the mode. The verifier consumes the stored challenge only after the other checks succeed. A second presentation of the same challenge is rejected, including concurrent attempts.

The verifier may also require an expected provider agent id, a minimum amount, and an asset. A minimum amount or asset check needs those fields opened. Malformed presentations return a failure.

## Disclosure modes

This is not zero knowledge.

### Attested

The agent proves that the named provider signed the commitments. The agent may open amount and/or time. The transaction hash, stealth address, announcement, request id, and resource stay hidden.

Trust: the verifier relies on the provider signature. A lying provider can attest a payment that a chain check would reject. The verifier does not read the payment transaction and does not check the payer binding. The result returns `payerLinkChecked: false` and `settlementSender: null`.

Timing that remains visible: the coarse anchor block, and any payment time the agent chose to open. The exact issue time is not a public field. A chain observer can still see the payment transaction independently of the presentation.

### On-chain

The agent opens every commitment. The verifier recomputes the commitments and checks the payment on a node it trusts. The verifier recomputes the payment request id from the opened challenge id, preimage, and payer agent, and rejects a mismatch.

Trust: the payment and the payer binding are independently checkable. The provider link still rests on the provider signature, because the verifier does not hold the provider viewing key and cannot prove that the stealth address belongs to that provider. The result returns the settlement sender and `payerLinkChecked: true`.

Privacy: anyone who sees the presentation learns the transaction and stealth address. A chain lookup of that transaction reveals the settlement sender.

Other receipts stay private only if the agent does not present them. Distinctive amounts and timing can still link one disclosed payment.

## Prior art

- ERC-8004 treats payments as orthogonal. Its optional feedback file shows `proofOfPayment` with `fromAddress`, `toAddress`, `chainId`, and `txHash`. That example names payer and payee addresses. This preview binds a receipt to agent ids and can hide the transaction in attested mode.
- x402 `SettlementResponse` is unsigned and may include `payer`. This preview omits `payer` and adds a signed receipt extension.
- The x402 offer-receipt extension signs `network`, `resourceUrl`, `payer`, `issuedAt`, and an optional transaction. The receipt is privacy-minimal by default and may include the transaction when verifiability matters. Signer authorization is `payTo`, DID, DNS, or an external registry. The extension notes that mutable authorization sources need issuance-time evidence after key rotation. It does not bind ERC-8004 identity, stealth announcements, salted commitments, or a verifier challenge.
- ERC-8478 binds an x402 `payTo` to a seller ERC-8004 identity before payment. This preview pays a settlement contract and a one-time stealth address, so `payTo` is not the provider agent wallet. ERC-8478 verified-wallet does not apply. Provider identity is named in `extra.erc8004` and the receipt is signed by the provider agent wallet.
- Ethereum ERCs pull request 1717 proposed an on-chain mapping from a receipt hash to an agent DID. It was closed and was not merged.
- The casper-merkle preprint describes Casper receipts on a different chain and reports simulation results.
- `StelarDigital/x402-receipts` signs delivery receipts and can name a seller ERC-8004 id. It is not a stealth payment receipt and it includes reputation features that this preview leaves out.
- `private-x402-agent-pay` proves payment to the provider. It does not issue a third-party receipt bound to ERC-8004.
- `kohaku-private-agent-stack` covers stealth payment, discovery, and sweep. It does not issue these receipts.
- `stealth-entitlement-proofs` proves a payout to an agent without revealing the stealth address. This preview is the opposite direction: the agent is the payer.

## Registries

Ethereum mainnet identity registry: `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`.
Ethereum mainnet reputation registry: `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63`.
The demo reads the identity registry on a local fork. It does not write reputation.
