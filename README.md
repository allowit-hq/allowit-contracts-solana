# Allowit on Solana

This repository is the Solana rail of [Allowit](https://allowit.xyz): the programs and the rail library that put an
agent's stablecoin payments on Solana under its owner's policy.

It holds the rail for Native wallets on Solana Devnet (plan task T9 of TASK-1066, with the npm half of T7):

- [`crates/allowit-solana`](crates/allowit-solana): the rail crate. Networks, tokens, keys, the Native wallet's
  transactions, the server's runtime and hooks, the agent's and the owner's clients, and the request proof. It
  depends on allowit-core only.
- [`npm/solana`](npm/solana): `@allowit/solana`, the browser side of the rail: its elements, Wallet Standard signing
  and the hooks of the owner workflows. Its [README](npm/solana/README.md) describes it.

A Native wallet is the owner's own SPL token account of one mint for one agent. Its delegate is an SPL Token
multisig of the agent and the server, two of two. No Allowit program runs. Simple, Standard and Custom wallets
run the vault program [`programs/vault`](programs/vault) (ABI 3), described with its build and its Devnet
deployment in [`docs/vault-abi3.md`](docs/vault-abi3.md); [`sbf-tests`](sbf-tests) tests it with Mollusk.

The server's runtime runs an owner-signed step in passes through the caller's journal (Core's `run_owner_step`):
a pass records the step as possibly sent before the bytes leave, sends it and reads its receipt. At its send cutoff a
step that never left is refused for good, and one that possibly left is closed and never sent again; before its
cutoff every pass sends the same signed bytes again. A closed step ends by its receipt. With no status of its
signature at a finalized height past its blockhash it can no longer run: it lapsed when the owner's finalized
history proves that it never ran, and it ended without a result when that history proves nothing. A read that
fails is an uncertain error, and a call that got no answer keeps its code. Before its first lookup and before a
first send a pass asks the endpoint for its genesis hash: an endpoint of another network gets no signed bytes and
proves nothing. The runtime asks the same before it states the lapse of an owner step or of a payment, and before
it states that a wallet is closed. The owner's client asks it before each owner step that it sends or resolves
(`owner::send`). A wallet of this rail has no lifetime on its network that runs out, so a pass
gives no notice.

The earlier implementation is in the Git history, last at commit
[`fd44e94`](https://github.com/allowit-hq/allowit-contracts-solana/tree/fd44e94379560ef242e2d214c0d9832d41ec02cd):
the vault program (ABI 2) and its policy helper, the PaySH and mandate programs, the host crates, the native SDK
and the verification set. That code is not maintained.

## Paid calls

A seller answers a request for a paid resource with HTTP 402. The rail reads two offers for Solana Devnet (`x402`).

- The proof of a settled transfer: the `X-PAYMENT-REQUIRED` header, x402 version 1 with `extra.proof:
  settled-transaction`. The payer settles. The wallet's server sends the transfer, and the proof (`X-PAYMENT`) names
  the signature of the settled transaction and the seller's challenge id. A wallet of every kind pays it.
- x402 version 2 `exact`: the `PAYMENT-REQUIRED` header. The seller's facilitator settles. The agent and the server
  of a Native wallet sign a payment authorization with the facilitator as fee payer, the proof (`PAYMENT-SIGNATURE`)
  carries it, and the server sends nothing. A contract wallet is refused before anything is signed, with a message
  that names Native.

A reply that states the first offer is read as it, also beside an `exact` offer: the rail reads a challenge before
it knows the wallet, and that is the offer that every wallet pays. So a Native wallet pays an `exact` offer only
where the seller states no proof offer.

The request of a paid call names the seller's wallet address, as the challenge names it. The policy evaluates that
address. A contract wallet's transfer pays that address's associated token account already. A Native wallet's
request marks the purchase (`purchase`), and its payment then credits the associated token account of the address
and not the address itself. The rail refuses, before anyone signs, a seller without that account or with an account
that another owner holds. The seller can still hand the account to another owner before the payment runs, so the
payment also checks it on the ledger: after its transfer, the Associated Token Account program's `CreateIdempotent`
of that account, which creates nothing and fails unless the seller still owns it. A payment to a seller that changed
the owner fails and moves nothing. The facilitator's check of an `exact` payment takes this instruction between the
transfer and the memo. Every purchase takes it, so a seller whose facilitator's key is its own address is not paid:
the check names that address, and an `exact` payment names its fee payer in no instruction.

A seller's offer may end (`expiresAt`). For such an offer, the agent signs a contract wallet payment only if the
offer is still open and the signed payment expires by the offer's deadline. The vault enforces the signed expiry
against the ledger's clock. The agent refuses dated offers for Native wallets because a blockhash expires at a
block height, which the network may reach after the offer ends.

An `exact` request also names the facilitator's key, the purchase memo and the seller's settlement time. The
server signs on the newest finalized blockhash. The agent requires at least 75 seconds, the estimated life of a
fresh blockhash at 500 ms per block, even when the server reports fewer blocks left. The outcome is `submitted`
with the authorization. The server then reads the wallet's history for the transaction that carried
the authorization: its receipt settles the operation, and the facilitator paid its fee. Past the blockhash's last
valid height, by the bank that its history read is of, with no such transaction, the authorization failed and moved
nothing. A receipt of an authorization holds the facilitator's signature of its message and, in the other places,
the agent's and the server's signatures. A client with its own RPC takes no height and no time from the server. It
hands a fresh authorization over after one read of its blockhash, and a repeat of the request does the same; a
status read also searches the wallet's history, from the time at which the agent signed by its own clock,
less ten minutes. Older journal entries without a signing time search back as far as the scan allows.
The client reads the settlement by the signature
that the server or its journal names, or else in that history. It states a lapse only when a finalized bank no
longer takes the blockhash, that bank is past the one that gave it (later than a bank at which the agent found the
blockhash valid, or with a block time ten minutes or more after the agent signed), and the history of that bank
holds no such transaction. For older entries without a signing time or a validity observation, the first status
read records a local time by which the agent had already signed. Its journal also keeps the transaction it found,
a failed one too, the bank at which the blockhash was valid and the time of the signature. A read that fails
or leaves settlement unresolved still hands the authorization over. For paginated history, the next page starts
after the last row whose slot is newer than the oldest slot of the page.

An operation gets only the context of its challenge, which names neither the facilitator nor the end of the offer.
The hook keeps the last 64 challenges that its process read, and a later run of a request goes on with the
facilitator and the end of the offer that the journal retains for the same purchase. A request that no journal
retains needs the challenge in the hook's memory, and is refused without it. Of every context that the process
read, the hook also keeps, for the life of the process, whether its offers differed and their earliest end, since
the caller may hold any of them. Two offers with one context that the seller settles, with another facilitator or
other terms, are refused, also once one of them ended or gave way: the context does not say which one the payment
is for. Of the offers with one context that the payer settles, the earliest end decides, also once it passed.

## The facilitator

The crate's settlement service (`settlement_service`) is the rail's adapter of the Allowit facilitator for x402
`exact` payments on Solana Devnet (plan task T12): it checks a seller's request, signs the client's transaction as
fee payer and reads its settlement. It serves no routes and keeps no key, no fee budget and no lasting record:
those are the host's (`allowit_core::vendor::settlement_service`). No host serves it yet.

## Part of Allowit

A rail owns its native programs, signing and chain semantics. It depends on Core and on no other Allowit
repository. The SDK registers each rail. The server, the CLI and the app reach a rail only through the SDK.

- [allowit.xyz](https://allowit.xyz): what Allowit is and how owners use it.
- [allowit-core](https://github.com/allowit-hq/allowit-core): common types, policy rules, primitives and TypeScript interfaces.
- [allowit-sdk](https://github.com/allowit-hq/allowit-sdk): CLI developer workflows, client validation and shared SDK engine logic.
- [allowit-contracts-stellar](https://github.com/allowit-hq/allowit-contracts-stellar): native Stellar contracts, signing and chain semantics.
- [allowit-engine](https://github.com/allowit-hq/allowit-engine): shared server REST API, private enforcement, storage, ADK agent and app, and shared policy web components.

[Wallet signing and contract custody](docs/architecture.md) states the custody rules that a program of this rail keeps.

## Contributing

[`rust-toolchain.toml`](rust-toolchain.toml) pins Rust 1.98.0. Check a change with `cargo fmt --all -- --check`,
`cargo clippy -p allowit-solana --all-targets -- -D warnings` and `cargo test -p allowit-solana`, and in
`npm/solana` with `pnpm run build:browser` and `pnpm run test:browser`. The `Project review` check of a pull request reports
the maintainers' review of its head. [`AGENTS.md`](AGENTS.md) describes what belongs in this repository and what
does not.

## License

MIT. See [LICENSE](LICENSE).
