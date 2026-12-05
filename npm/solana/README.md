# Solana browser adapter

`@allowit/solana` is the browser side of the Solana rail: the networks and tokens that it lists, address and explorer
helpers, wallet signing through the Wallet Standard, the Native wallet's setup and the owner's policy approval.
Consumers supply their authenticated REST transport. The adapter owns no application session and no layout.

It is consumed from this repository by Git path (`#<commit>&path:/npm/solana`), so `dist/` is committed. It has two
runtime dependencies beside `@allowit/core`: `@noble/curves` and `@noble/hashes`. It builds and reads the few
transactions of the rail itself and uses no Solana SDK.

## Rail plugin

`@allowit/solana/plugin` is the Solana plugin for the AllowIt SDK registry. Only the SDK registration imports it.
Hosts reach it through `<allowit-rail kind network>` and the registry functions, never by name. The default export has
the rail `id`, its CAIP-2 `networks`, `validateAddress`, `explorerUrl`, `assets`, the test declaration and the element
tags. `define()` registers the elements once; importing the module touches no DOM.

| kind | element | `data` | events |
|---|---|---|---|
| `address` | `allowit-solana-address` | `{network, address, label?}` | none |
| `explorer-link` | `allowit-solana-explorer-link` | `{network, kind, id, text?}` | none |
| `amount` | `allowit-solana-amount` | `{network, asset, units}` | none |
| `wallet-sign-in` | `allowit-solana-wallet-sign-in` | `{network, message}` | `allowit-signed-in {address, signature}`, `allowit-error` |
| `owner-sign` | `allowit-solana-owner-sign` | `{network, step, summary, owner?, expected?}` | `allowit-signed {signedPayload, hash}`, `allowit-cancel`, `allowit-error` |
| `owner-answer` | `allowit-solana-owner-answer` | `{network, owner, message}` | `allowit-signed {signature, answer, snapshot}`, `allowit-cancel`, `allowit-error` |
| `receipt` | `allowit-solana-receipt` | `{network, receipt}` | none |
| `binding-review` | `allowit-solana-binding-review` | `{network, installation}` | `allowit-verified {ok, detail}` |

The rail serves Solana Devnet (`solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1`) and lists SOL and Circle's Devnet USDC. It
offers one wallet kind, `native`. An unlisted mint has no unit: `assetDisplay` gives null for it and the amount element
shows its base units.

### Owner steps

A transaction step has the base64 text of its **message** as `payload` and the SHA-256 of that message, as lowercase
hexadecimal, as `hash`. The hash exists before anyone signs. The network names a transaction by its signature instead,
so the rail remembers the signature of each hash when it reads signed bytes (`signatures.ts`, in the page and in
`localStorage`). A hash whose signed bytes this browser never saw has no record: `ownerChain.transaction` then gives
null, never `'missing'`, and the SDK keeps the step saved.

`owner-sign` signs only a message that one key signs, whose hash is the reviewed `step.hash`, before `step.expiresAt`.
The wallet gets the transaction without a signature and must return exactly that message with the owner's valid
signature. A wallet that changes the transaction, for example by adding its own instruction, is refused with
`wallet_signed_other_transaction` and nothing is reported as signed. The signed payload is the base64 text of the whole
signed transaction, which is what the server's `native/owner/submit` reads.

`wallet-sign-in` signs only the server's whole sign-in message: the current site's host, an account address, the
sign-in statement, the site's origin, version 1, a nonce of 64 lowercase hexadecimal digits and the two times, with no
other text. The message must be inside its time: issued no later than five minutes after the browser's clock, not
expired, and valid for five minutes at most. The check (`signInAccount` in `sign-in.ts`) runs before the wallet opens:
for any other text the wallet gets no request. It runs again when the wallet has connected, and the wallet's account
must be the account that the message names. The signature is the wallet's Ed25519 signature over the message bytes, as
base64 text.

### Native wallet

The wallet of an agent is the owner's own SPL Token account of one mint, at an address that `createAccountWithSeed`
derives from the owner, the mint and the agent. Its delegate is an SPL Token multisig of the agent and the server, two
of two, at an address derived from the owner, the agent and the server. No AllowIt program runs.

`ownerChain.keypairSetup`:

- `prepare` reads the finalized bank at both addresses, the two deposits and a finalized blockhash, and builds one
  transaction: each account that is not there yet, then `ApproveChecked` of the allowance to the delegate, then a memo.
  Only the owner signs, so `complete` adds no signature: it checks that the wallet returned the same message with the
  owner's signature.
- The memo is `allowit:setup:<agent>:<server>:<valid until>`. `read` takes the agent and the server from it and
  accepts the bytes only when the setup builder makes exactly them from what was read, so the wallet and the delegate
  that the owner signs are the addresses of those roles. `validUntil` is the Unix time until which the workflow sends
  the same bytes again, about the life of a blockhash. It is not what decides whether the bytes can still run: the
  blockhash does, and `expiredRecord` reads it.
- `amount` is the **allowance**: what the agent and the server may spend together. The setup moves no tokens. The
  wallet pays from what its token account holds, so the owner sends tokens to the wallet address. The element says so.
- `checkAsset` reads the mint of signed setup bytes, or of the refill step that the server prepares, and refuses
  another mint than the reviewed policy's with `asset_mismatch`. A policy without a listed token is refused too: a
  Solana wallet holds a token, never SOL.
- `send` sends the bytes and returns the slot once the finalized bank holds the transaction without an error.
- `configuration` is the installation document that the server registers, the same document as the rail crate's
  `owner_client::installation`.

`ownerChain.expiredRecord` answers for signed bytes past their time bound. They ran when the finalized bank holds
their transaction without an error. They can never take effect when the finalized bank holds it as failed, or when
their blockhash is no longer valid at the finalized bank and a node at that bank or past it holds no transaction of
their signature. Anything else rejects, and the SDK keeps the step.

`ownerChain.approval` is the owner's approval of a policy: a message signature and no transaction. `read` reads the
exact text that the server writes, a title line and one line of JSON. `holds` checks every field against the policy
that the owner reviewed and the wallet. `signedBy` verifies the signature over the message itself, which the rail
keeps by the step's hash while the page lives.

### Vault wallet

`vault.ts` reads the owner's steps of a Simple or Standard vault (the vault program ABI 3, `docs/vault-abi3.md`): create
with its first deposit, fund, pause, resume, withdraw, close and update params. The server prepares each step; the
owner signs and pays it alone. `owner-sign` shows such a step only when all of this holds:

- `vaultStepOf` makes exactly the step's bytes again for the wallet of `data.expected`, the installation of the
  request: the vault's state address, its token account and the owner's own are then the only accounts beside the
  programs, and the message holds the step and its memo and nothing else;
- the step is the action of the request (`step.action`), so a pause is never signed as a resume;
- a creation or an update writes the agent and the server of `data.expected` and the source hash of the reviewed
  policy, `data.expected.sourceHash`: without that hash neither is shown;
- a creation or an update stores exactly the reviewed rules with the reviewed values: `data.expected.rules` names the
  standard rules by Core's canonical names, in the policy's order, and `data.expected.params` gives the value of each
  by its name (base units, counts and times as decimal text, lists as arrays, `*` for any operation). A value that
  names no stored rule, a missing value and another value each hold nothing. The source hash names the reviewed
  source, not what the vault stores of it, so the hash alone is not enough;
- a creation is of the reviewed kind, `data.expected.kind` (`simple` or `standard`), and deposits the reviewed amount,
  `data.expected.amount` in base units (`0` for none);
- a deposit moves `data.expected.amount`, and carries the vault's own check of its state (see below);
- its policy is one that the vault takes: no check program and no Custom kind (the rail serves none), no rules on a
  Simple wallet, and each rule a standard param, named once, with a value of its type;
- a withdrawal goes to `data.expected.recipient` and moves `data.expected.amount` when the host states them;
- the step is in the token `data.expected.mint` when the host states one.

A funding step is two instructions: the vault program's return of nothing to the owner's token account, then the
SPL Token transfer into the vault's token account. The first one loads the vault's state at the address of this owner
and instance and fails when no such state exists, so the network refuses the whole deposit for a vault that closed
after the owner reviewed it. A token transfer alone is not read as a funding step.

Right before the wallet signs a step on an existing vault, the element reads the vault's state from the finalized bank
(`vaultStepRefusal`). It refuses with `wallet_mismatch` unless the vault program holds an ABI 3 state there of the
step's owner and token, of the Simple or Standard kind, whose agent and server are the ones shown (an update writes
them and is not held to the stored ones). A step that names a version must be for the vault's next version, a pause
finds the vault active and a resume finds it paused, a Simple vault takes no rules, and the vault is of the kind
`data.expected.kind` when the host states one. A node that cannot be read is an error, and nothing is signed.
A funding step needs this most: it names only the vault's token account, which anyone can open while no vault exists.

The owner reads what the step does: the wallet, each rule that the vault will enforce on chain with its value, and
each amount with the account that it leaves or reaches. `walletKind` reads a vault's document as `simple` or
`standard`. `walletKinds` still lists `native` only: a host offers a vault on Solana once the hosts serve one.

## Agreement with the rail crate

`tests/vectors.json` is written by the crate's test `tests/npm_vectors.rs`, which fails when the crate no longer makes
the file. The package's tests compare with it byte for byte: the seeds and addresses of a wallet, the setup message for
every state of the two accounts, the refill step, the installation document and the approval text with its signature,
and the addresses of a vault with each of its owner steps.

## Build and test

```sh
pnpm install
pnpm run build:browser   # tsc: src -> dist
pnpm run test:browser    # node --test tests/*.test.mjs, against dist
```

## Not covered

- The reviewed kind, rules, values and amount of a vault's step are what the host states in `data.expected`. The
  element holds the step to them and shows what the step stores; it does not read the reviewed policy itself.

- No transaction of this package has been sent to a network, and no browser wallet has signed one: the tests use a fake
  RPC node and a fake Wallet Standard wallet.
- Wallets that add instructions to a transaction before signing (some do for single-signer transactions) cannot sign
  an owner step here. The step is refused; nothing is sent.
- The fee ceiling of a payment in the installation document is the constant `MAX_FEE_LAMPORTS` (20,000), which must
  equal the server's wallet template of the network.
