# Allowit on Solana

This repository is the Solana rail of [Allowit](https://allowit.xyz): the programs and the rail library that put an
agent's stablecoin payments on Solana under its owner's policy.

It serves Native, Simple, Standard and Custom wallets on Solana Devnet.

- [`crates/allowit-solana`](crates/allowit-solana) provides networks, tokens, keys, wallet transactions,
  server hooks, agent and owner clients, and request proofs. It
  depends on allowit-core only.
- [`npm/solana`](npm/solana): `@allowit/solana`, the browser side of the rail: its elements, Wallet Standard signing
  and the hooks of the owner workflows. Its [README](npm/solana/README.md) describes it.

A Native wallet is the owner's own SPL token account of one mint for one agent. Its delegate is an SPL Token
multisig of the agent and the server, two of two. No Allowit program runs. Simple, Standard and Custom wallets
run the vault program [`programs/vault`](programs/vault) (ABI 3), described with its build and its Devnet
deployment in [`docs/vault-abi3.md`](docs/vault-abi3.md); [`sbf-tests`](sbf-tests) tests it with Mollusk.

## On Devnet

- Use `wallet setup` for Native setup, `policy deploy` for vault deployment, and `wallet import` to
  import a profile. `policy fund`, `policy activate`, `policy export`, and `policy export-pair` work
  according to the wallet kind.
- A wallet's public profile is the owner's own (`policy export`: the installation and the owner's signed consent)
  or the server's descriptor `allowit-wallet-v1` (`wallet import --policy`, and the server's own import for each
  payment). The rail reads the descriptor strictly: its fields must name the installation of its `config`. A Native
  wallet's descriptor must carry the owner's approval of its source (`sourceApproval`), signed by the owner alone over
  the consent of that installation, revision, IR hash and portable rules and params. A vault's carries none: its
  import reads the vault on the ledger, which must hold the installation's roles, kind and params (a Custom vault's
  params are the values in its check state, so its descriptor is refused before the owner wrote them).
- The outcome of `policy deploy`, `policy activate` and `policy update` names its policy document under
  `selection.policy`, with its `code`, beside the installation under `configuration`, as the SDK reads an owner step's
  outcome. A vault's update keeps the selection of the outcome that it updates.
- Use `policy params set` or `policy revise` for a draft, and `policy update` to change installed params.
  `policy verify` and `policy owner-status` inspect owner operations. `policy pause`, `policy resume`,
  `policy withdraw`, and `policy close` manage a wallet.
- `wallet show` reads the wallet's finalized token balance and the server's counted spending limits for
  Native wallets where available. A Native balance shows the amount within its active delegate's allowance,
  less the base unit that a payment leaves, and the total held. A paused vault, an expired Standard vault, or
  a frozen token account reports zero available units and the total held. A Standard vault's available
  balance is capped by its remaining on-chain limits, and by the remaining calls times the payment limit.
  A deposit is charged only its conversion loss, so where the vault can deposit, the spending limits do not
  cap that balance.
  The display omits spending limits from the imported profile because the owner can change them after export.
  `policy show` inspects the policy, and `policy generate` prepares a draft.
- `exec` transfers from every wallet kind. Simple and Standard can also deposit into and redeem from an
  approved tokenized vault. Use `exec --build-only` to print the request and `status` to read a submitted
  request. The receipt states the network fee in SOL and a wallet charge of zero. Native spending
  counters come from the server's policy ledger, where server-paid fees are excluded.
  A receipt omits counters if the server reports a wallet fee in the policy asset.
- Fund Devnet keys through the faucet web form or a funded Devnet account. The Devnet harness uses its
  funding pool. A recipient opens the required token account before payment and pays its deposit.
  The rail refuses a missing account before signing and creates none. A transfer, from a Native wallet or a
  vault, and a paid call name the recipient's wallet address; the payment credits that address's associated
  token account of the wallet's mint. A token account named in place of the wallet address is refused.

Policies call `solana::balance` with a portable list containing the holder address and either the asset
symbol or its mint address. The result is a list containing the holder, mint, balance and total in base units,
decimals, the finalized block time in Unix seconds and the source identifying the finalized slot.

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
that another owner holds. Native purchases use a Lighthouse assertion to check the token account's owner on
the ledger. The reference x402 facilitator accepts this assertion with `maxRequiredSignatures: 3`. The fee payer
is isolated from the instruction accounts. The seller may pay the fee because the assertion places its wallet
address in instruction data and reads its token account.

A seller's offer may end (`expiresAt`). The agent checks that the offer is open and that the transaction enforces
its deadline. A Native purchase adds a Lighthouse assertion on the Clock sysvar. A contract wallet enforces
the deadline with its vault. A transaction at or past the deadline fails even when the blockhash is valid.

An `exact` request also names the facilitator's key, the purchase memo and the seller's settlement time. The
rail selects the first live Devnet `exact` requirement with a representable deadline that allows at least 75 seconds, the
estimated life of a fresh blockhash at 500 ms per block. The server signs on the newest confirmed blockhash.
The agent requires the same minimum even when the server reports fewer blocks left. The outcome is `submitted`
with the authorization. The server then reads the wallet's history for the transaction that carried
the authorization: its receipt settles the operation, and the facilitator paid its fee. Past the blockhash's last
valid height, by the bank that its history read is of, with no such transaction, the authorization failed and moved
nothing. The runtime's status of an authorization says `failed` for that lapse only. A carrier that the ledger
failed ends the authorization by its receipt, which names the facilitator's signature and its fee: until the
receipt read gives it, the status stays `submitted`, and it never becomes a lapse.
A receipt of an authorization holds the facilitator's signature of its message and, in the other places,
the agent's and the server's signatures. A client reads a named carrier by signature. If the backend is unavailable
or its reply omits the signed payment, a verified carrier from the journal restores the authorization for the same
proof. While the blockhash is valid, or when no bank says whether it is, a status read searches the wallet's
finalized address index for a carrier, page by page, and stops at the page that holds it. A row without a slot
or a valid signature is passed over: the other rows of its page are still read, and the search proves no absence.
Once a finalized bank
no longer takes the blockhash, status and receipt reads read the finalized blocks of its validity window first:
they hold every transaction that could carry the authorization, so the wallet's older activity delays neither the
carrier nor the lapse, and the address index is searched only when those blocks do not answer. To prove lapse,
the rail follows finalized parent slots and hashes through the signed blockhash's validity window, even if the
address index is unavailable. The first eligible block follows the
block that issued the hash. For an older authorization, the reported height is a search hint for the archived
window. If the hint misses it, the rail follows finalized headers to find the signed hash and then reads the
transaction blocks of its window. Missing coverage or an unreadable transaction in that window leaves lapse
unresolved. A block row that lists no account key, no signature, or more signatures than account keys is missing
coverage. A transaction of the window whose account keys are exactly those of the authorization's message, and whose
first listed signature is the fee payer's signature of that message, is read first, so newer activity in a busy
window, even with the same account keys, does not delay its carrier. A transaction is unreadable when its lookup fails, when the fee payer did not sign its message, and
when a reply that starts as a version 1 transaction is not one that its fee payer signed with the listed
signature. A receipt can establish settlement when the
blockhash validity RPC is unavailable. A fresh authorization goes to the seller after a blockhash read, without
searching history.

A prepared payment, owner step or code transaction states the time at which it ends. The rail reads the blockhash
last, at commitment `confirmed`, counts the blocks from the newest bank to its last valid height, takes off 8 blocks
for the send and multiplies by the time of a slot. It measures that time with `getRecentPerformanceSamples`, takes the
fastest of the last five minutes and keeps the samples for a minute. An endpoint without usable samples counts as 200
ms a slot. On 2026-12-29 a slot took about 240 ms on Devnet, so a transaction lived about 36 seconds and the stated
time was about 34. The stated time is never more than 60 seconds after the start of the preparation. Before a first
send the rail also reads the newest block height, and refuses a transaction that is about to expire. That refusal and
the stated time prove no lapse: only the finalized bank does.

The server counts a payment in the UTC day in which it is signed, so the rail signs none in the last two minutes
of a UTC day. The seller's facilitator can settle an authorization for as long as its blockhash lives, which a
ledger that runs late makes longer. So an authorization is prepared and signed in the last twelve minutes of a UTC
day only when its deadline assertion ends it by the end of that day: its transaction then fails on the next day
and moves nothing. A ledger that needs more than ten minutes for the 150 blocks of a blockhash is outside this
bound.

The client independently checks that a finalized bank no longer accepts the hash and is later than a bank that
accepted it. Without a validity observation, it uses a bank whose block time is at least ten minutes after the
agent signed or, for older journals, after the first status read. It saves the first read's time before contacting
either endpoint. The client records the carrier, including a failed transaction and the carrier that a verified receipt of the
backend names, and retains a successful validity
observation for future reads even when history is unavailable.

Both offer forms use a digest of the accepted terms, including the deadline, as the local challenge ID. The
hook caches the last 64 contexts with their offers. A new request needs the offer it names in the cache.
A retained request keeps its original terms and deadline in the journal, and a caller that names another
deadline for it is refused before anything is signed. Server accounting uses the seller's
original ID when present. The settled-transfer proof also uses that ID, and an `exact` proof carries the
original requirement.

The paid-call ledger tests can also use the deployed Lighthouse bytes with `ALLOWIT_TEST_LIGHTHOUSE_SO`.
Set `ALLOWIT_TEST_X402_REFERENCE_DIR` to a directory with `@x402/svm` 2.31.0 installed to run the reference
verifier on the ledger test's authorization.

## The facilitator

The crate's settlement service (`settlement_service`) is the rail's adapter of the Allowit facilitator for x402
`exact` payments on Solana Devnet (plan task T12). It checks a seller's request, signs the client's transaction as
fee payer and reads its settlement. The engine serves `facilitator/supported`, `facilitator/verify` and
`facilitator/settle`. The kind of `supported` names the service's key as `extra.feePayer`, which a seller copies
into its payment requirements. The engine manages the key, fee budget and records through `allowit_core::vendor::settlement_service`.

## Part of Allowit

A rail owns its native programs, signing and chain semantics. It depends on Core and on no other Allowit
repository. The SDK registers each rail. The server, the CLI and the app reach a rail only through the SDK.

- [allowit.xyz](https://allowit.xyz): what Allowit is and how owners use it.
- [allowit-core](https://github.com/allowit-hq/allowit-core): common types, policy rules, primitives and TypeScript interfaces.
- [allowit-sdk](https://github.com/allowit-hq/allowit-sdk): CLI developer workflows, client validation and shared SDK engine logic.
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
