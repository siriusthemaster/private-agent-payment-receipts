# Private agent payment receipts

Pre-mainnet preview. Local Anvil or a local mainnet fork only. Not for live funds. Nothing here is deployed to a public network. An independent security review is required before any mainnet use.

An agent pays a provider over x402 v2 to a one-time stealth address. The provider returns a signed receipt bound to that payment and to the agent's ERC-8004 identity. The agent can later prove that one payment. Other receipts stay with the agent.

This is selective disclosure, not zero knowledge. See [SPEC.md](SPEC.md).

## Quickstart

```bash
npm install
npm run build:contracts
npm run vectors
npm run typecheck && npm test
npm run demo
```

`npm run demo` starts a local mainnet fork, reads the live ERC-8004 identity registry at `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`, registers demo agents on the fork, settles stealth payments, and serves the preview at `http://127.0.0.1:8788/`.

Set `FORK_URL` if the default public RPC is unavailable.

Contract-wallet checks that need Foundry also use `forge-std`:

```bash
forge install foundry-rs/forge-std --no-commit
forge test
```

## Library

- `issueReceipt`: provider signs commitments after checking the payment, the payer binding, the offered asset, and a payer authorization.
- `presentReceipt`: agent signs a verifier challenge and the chosen disclosure.
- `verifyPresentation`: verifier accepts only a challenge it issued, checks the provider wallet policy, the payer owner bound at issuance, commitments, and replay.

Attested mode proves the provider signed the receipt and can open amount or time without the transaction or stealth address. On-chain mode opens the payment for an independent chain check and checks that the payment request id commits to the payer agent.

The public receipt carries a coarse anchor block. It does not carry the exact issue time or the payment block. The anchor is the later of the start of a 7200-block epoch and the block where the provider's current wallet was set. If that wallet was set after the epoch started, the anchor is the wallet-set block. That block is already public on the identity registry. The verifier rejects an anchor that is neither an epoch start nor a wallet-set block for that provider wallet. On-chain mode also recomputes the anchor from the opened payment block. Attested mode cannot pin which epoch the payment fell in, because the payment block stays hidden. A chain observer can still see the payment transaction and its block. Attested mode does not put that time in the presentation unless payment time is opened.

By default the verifier accepts only the provider's current wallet. A retired wallet is accepted only when the verifier sets an explicit policy with a maximum anchor age. The result reports whether the signer is current or retired. True issuance time cannot be proven from the receipt alone. An external anchor would be required.

## Reused work

Stealth derivation, byte helpers, and `AgentStealthSettlement` come from [private-x402-agent-pay](https://github.com/siriusthemaster/private-x402-agent-pay) under the MIT license. See [vendor/private-x402-agent-pay/NOTICE.md](vendor/private-x402-agent-pay/NOTICE.md).

## What proofs and tests do not cover

- This is not zero knowledge. Attested mode hides the transaction and stealth address from the presentation. On-chain mode reveals them, and a chain lookup reveals the settlement sender.
- Attested mode trusts the provider. A provider can sign a receipt for a payment the verifier never checks. Attested mode also does not check the payer binding.
- On-chain mode checks that the payment request id commits to the payer agent, the server challenge, and a secret preimage. The link from that payment to the provider still rests on the provider signature, because the verifier does not hold the provider viewing key. The settlement sender is returned, and it is not required to equal the payer agent wallet, because settlement may be sent from a one-time address.
- The payment preimage and payer authorization must stay with the paying agent until the provider accepts the claim. A party that copies the full HTTP payload can replay that claim. A party that sees only the chain cannot.
- Other receipts stay private only if the agent does not present them. Amount and timing can still link a disclosed payment.
- The coarse anchor hides the payment block inside an epoch, unless the provider wallet was set later in that epoch. The verifier rejects a fine self-asserted anchor. On-chain mode recomputes the anchor from the payment. Attested mode still trusts the provider to name the correct coarse epoch, because the payment block is hidden. The anchor does not hide the payment from a chain observer.
- A receipt cannot prove the true issuance time. A retired provider key can still sign a receipt whose anchor falls inside a verifier's retired-wallet window, if that verifier chose to accept retired wallets.
- Historical wallet and ERC-1271 checks need a node that can read registry state and execute `isValidSignature`. The local demo uses EOA agent wallets for the interactive proof. A separate fork check exercises a contract wallet.
- The demo reads a public RPC to fork mainnet, then writes only to the local fork. It does not test reorgs, light clients, or a lying RPC.
- Network metadata and HTTP authentication of the provider challenge remain outside the receipt.
- The reused settlement contract is compiled here and has not had an independent security review in this repository. The test contract wallet is a local fixture, not a production account.
- Reputation, feedback, and ERC-8004 validation are out of scope.
- `exact-stealth` is a preview scheme. It is not a registered x402 scheme.

## License

MIT. Vendored files keep the upstream MIT notice.
