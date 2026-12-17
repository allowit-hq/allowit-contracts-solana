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

#### The installation of a step

A Native wallet's address binds its owner, its token and its agent and leaves the server out, so an owner step or a
policy approval is held to an installation: the wallet with its agent and its server. `owner-sign` takes it from one of
two places.

- The host states it in `data.expected` (`{wallet, agent, server}`). A step or an approval that names another wallet,
  agent or server is not shown. An `expected` that names only part of an installation is refused. The host names the
  roles; the network still names the holder. Right before the wallet signs, the element reads the wallet from the
  finalized bank (`walletOnChain`): the token account must belong to the account that signs and hold the named token,
  and a delegate that it names must be the stated agent's and server's. A wallet without a delegate (stopped, or
  never approved) passes on the host's word, which is all that names its server. A transaction acts on an account that
  exists; only an approval message may come before the account does.
- The host states none. The element shows the agent and the server that the step names and, right before the wallet
  signs, reads the wallet from the finalized bank (`installationOnChain`): the wallet's token account names its
  delegate, and that delegate must be the rail's two-of-two multisig of exactly that agent and that server. A step
  that names another server is then refused with `wallet_mismatch`, and nothing reaches the wallet. So is a step on a
  wallet that names no delegate, never approved or stopped: the network then says nothing of its server, and the host
  must state the installation. A node that cannot be read is an error. The account that signs must be the owner of
  that token account, and an approval must name its token.

A setup shows its server too. It is held to a stated installation, and on a wallet that the network already holds with
a delegate it must name that delegate's agent and server: a setup never moves a wallet's allowance to another server.
A wallet that exists and names no agent and server on the network (it is stopped, or its delegate is not the rail's
multisig) gives no word on its server: its setup is signed only when the host states the installation. The account at
the wallet's address must be the token account of the account that signs and of the setup's token.

A policy approval is held to the review on both paths: `data.expected.sourceHash` and `data.expected.paramsHash`, the
hashes of the reviewed source and values, are required, and the approval must name exactly them. `policyId` is
compared when the host states it.

What this does not complete: the SDK's `approval.holds` and refill hooks must pass the installation to the rail, and
the app must pass it and the hashes as `expected` (TASK-1368). Until the hosts do, the app's approval and refill on
this rail are refused, and no owner journey has run in a browser wallet on Devnet.

The network is read before the signature, and the ledger takes the transaction after it. An approval states the
delegate that it approves and no condition on the one before, so a stop or a change of the delegate that lands in
between is not seen: the element narrows that window and does not close it.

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
- a deposit moves `data.expected.amount` and carries assertions for the vault's installed settings;
- its policy is one that the vault takes: no check program and no Custom kind (a Custom wallet's creation and
  update are read by `custom.ts`, see below), no rules on a Simple wallet, and each rule a standard param, named
  once, with a value of its type;
- a withdrawal moves `data.expected.amount` when supplied and goes to `data.expected.recipient` when supplied.
  Without an amount, it returns the wallet balance to the owner's associated token account and includes a
  Lighthouse balance assertion. The transaction fails if the balance changes before it runs. The same
  assertion is used for a Native wallet's full return. A vault withdrawal to the owner's associated token account
  must include its creation when the account is missing. Native withdrawals to other token accounts assert the
  destination's authority in the execution bank;
- the step is in the token `data.expected.mint` when the host states one.

A funding step first loads the vault's state with a zero-amount return. Lighthouse assertions check the vault's
creation, revision, roles and policy before the SPL Token transfer. For Custom wallets, a further assertion checks
the installed values. These assertions exclude the payment counters and Custom kept state, which can change during
normal use. The whole deposit fails if the vault closes or its reviewed settings change before execution.

Right before the wallet signs a step on an existing vault, the element reads the vault's state from the finalized bank
(`vaultStepRefusal`). It refuses with `wallet_mismatch` unless the vault program holds an ABI 3 state there of the
step's owner and token, of a supported kind, with the agent and server shown. A step that names a version must be for
the vault's next version, a pause
finds the vault active and a resume finds it paused, a Simple vault takes no rules, and the vault is of the kind
`data.expected.kind` when the host states one. A node that cannot be read is an error, and nothing is signed.
A funding step needs this most: it names only the vault's token account, which anyone can open while no vault exists.
Funding or resuming a Standard wallet compares its installed source hash, rules and values with the review.
Funding or resuming a Custom wallet compares its installed executable and values with the review. Both actions
check that every signed assertion covers the installed creation and settings, including any Custom values (in the
layout that the wallet's check program wrote).
For a Custom wallet that pins shared rules, funding and a resume also check that the immutable rules executable on
the network supports the installed vault program: either step makes the wallet able to pay again.
For a Standard params update, `data.expected.currentRules` and `data.expected.currentParams` give the installed
on-chain rules and values before the change, in the same format as `rules` and `params`. The element checks these
against the finalized vault state before signing. The update keeps the rule list in its stored order. Core takes only
an update that changes an installed param. An off-chain parameter change can advance the vault version with the same
on-chain rules and values: such an update is signed only when `data.expected.currentInstalledParams` and
`data.expected.installedParams`, every installed param before and after (on-chain and off-chain, by name, in one
form), have the same names and differ in the value of a param that the vault does not store. Each param that the
vault stores keeps one value in both maps, the stored one for a number (`{Int: "1000000"}`): a map that differs only
there states a change that the update does not make. A Simple params update stores no values, so it is signed only
when those two maps state such a change. Core also keeps each param's type: where both maps are stated, no update is
signed whose map after gives a param another type than before (`{Int: "10"}` to `{Bool: true}`), except a text and
a list for `operations`, which Core declares with both types. A stated map holds each value in a form that Core
takes (`Int` as canonical decimal text in the `i128` range: no `-0`, `+1` or `01`), and values are compared as Core
decodes them. On a Standard wallet a stated map before holds the values that the vault stores now, and a stated map
after holds the step's stored values (lists as `{List: [{Addr: "..."}]}`, `operations` as `{Str: "*"}` or a list of
`{Str: name}`): the crate builds the update from the installation's new values, so a step that stores other values
than the installation after it is not signed.

The owner reads what the step does: the wallet, each rule that the vault will enforce on chain with its value, and
each amount with the account that it leaves or reaches. `walletKind` reads a vault's document as `simple`,
`standard` or `custom`. `walletKinds` lists the kinds of the rail crate: `native`, `simple`, `standard` and `custom`.

### Custom wallet

A Custom wallet pays through a check program that is built from its policy source. Its pause, resume, deposit,
withdrawal and close are the steps of every vault. Its creation, the write of its owner's values and their update
are transactions of their own, which `custom.ts` reads (`customStepOf`), with the same rule: bytes are a step only
when the module makes exactly them from what it read, for the wallet of `data.expected`.

The creation is two or more steps with the action `create_wallet`. The first creates the vault and, where the
network does not hold the check program yet, deploys it from the buffer that the server wrote: the program account
at the address of the owner and the instance, the deployment, the removal of the upgrade authority and the return of
the buffer's lamports to the server. The next write the owner's values to the wallet's check state: one write for
values of at most 600 stored bytes, or staged parts and a commit for larger ones. An update is the step
`update_params`, which moves the vault's version and writes the values in one transaction, after steps with the
action `stage_params` where the values are staged first.

`customStepHolds` holds each step to what the host states in `data.expected`:

- `kind` is `custom`, and `codeHash` is the SHA-256 of the check program executable, as hexadecimal text;
- a creation writes the agent and the server of the installation and the source hash `sourceHash`, and deposits
  `amount`;
- a step that writes values writes exactly `params`, the policy's params as Core states them (`{Int}`, `{Bool}`,
  `{Str}`, `{Addr}`, `{List}`), in the rail's stored form (`storedValues`): the one write holds those bytes, a staged
  part is those bytes at its offset under the id of the whole values, and a commit names that id;
- an update and each `stage_params` step require `currentParams`, the values from the wallet installation before
  the change, in the same format as `params`;
- an authored check program's `stateKeys` lists the keys that its policy keeps on chain, including an empty list
  for a policy with no kept state. The browser reserves space for each key when checking the account size and rent;
- for a wallet of its own check program, `reads` lists the reads of the reviewed source as `{key, type}`
  (`custom_plan::typed_reads`, `custom_plan::shaped_reads` and `custom_plan::unnamed_reads` of the crate): `type` is
  `i128`, `u64` or `u32` where the source names the type, and the value must be a whole number of that range; `unnamed`
  where Rust infers it, and a whole number must fit all three (0 to 4,294,967,295); `bool`, `text`, `address`, `list`,
  `addresses` or `any` for a read of a `bool`, a `String`, an `Address`, a `Vec<AllowitValue>`, a `Vec<Address>` or an
  `AllowitValue`, and the value must be of that type, for `addresses` a list of addresses only. Every step that writes,
  stages or commits values is held to them, and `customStepRefusal` refuses a part of a staging before the owner pays
  for it. Without `reads`, an update and each of its staged parts keep each whole number in the narrowest of the three
  ranges that holds the installed one, and a list that holds addresses only a list of addresses only.

The creation's own write of the values, its commit and its first staged part start with an assertion of the check
state as the network holds it when the step is prepared: no account of the check program, or one that names an
earlier creation. Values written for this creation after that make the step fail.

The code of a check program and the lamports of a step are not in what the bytes prove. Right before the wallet
signs, `customStepRefusal` reads the finalized bank and refuses with `wallet_mismatch` unless: a creation that
deploys finds the buffer in the owner's hands with exactly the reviewed code, returns exactly the buffer's lamports
and pays the program account's deposit as the network asks; every other step finds the program at the wallet's own
address, without an upgrade authority and with exactly the reviewed code. After creation, each step checks the
live vault's owner, token, agent, server, check program, reviewed source hash and creation slot. The first write or
commit names the current vault version. An update advances that version by one and writes the values at the new
version. Creation writes and stages require an empty check state for that creation. No write, part, commit or
update is signed over a check state of the program in an earlier layout (layout 3, which records no write version)
or one that names another vault. An update or `stage_params` requires existing values that match `currentParams`. A staged part resumes at the end of a matching prefix, or
starts at zero when there is no matching prefix. A complete matching staging is ready to commit. A step that funds
the check state or starts staging pays the exact rent shortfall of the account it writes. The read of a buffer or a
program is the whole account, up to 390,000 bytes of code.

### Custom wallet of the shared rules program

A Custom wallet whose policy has a rules plan calls the shared rules program of its network (`RULES_PROGRAMS`,
`docs/vault-abi3.md`, "Shared rules program of custom-policy wallets"). Its creation deploys nothing, and the write of
its values writes the plan's length and the plan before them. The host states the reviewed plan as `data.expected.plan`
(hexadecimal text): a step holds only with it and the shared program, and a wallet of its own program has none. The
plan must be a whole plan (`planKeys`; each key 1 to 32 ASCII letters, digits or underscores, as the program reads
it), and the reviewed values must hold every param that it reads among their own enumerable keys, which are the ones
written: without one, every payment would stop at that step, and neither the creation nor the write is signed. The
package checks the reviewed code digest against the known rules deployments and the vault programs each digest
supports (`RULES_CODES`). Creation and updates require a deployment that accepts the versioned writes. Before signing
an update or its staging steps, the element checks that each typed integer read can use the reviewed value. Its close
is the close of every wallet of its vault program, including recovery of the listed vaults' shares. The browser
checks the immutable helper's digest before signing a conditional recovery that opens share accounts only when
needed. The shared-rules close also closes the check state right before the vault's own close, in the same
transaction; the page signs that
instruction only for the shared rules program and only for the vault's creation that the network holds, and it signs no
close of a wallet that pins the shared program without it, whose check state would keep its deposit. The shared program
closes the check state only of a paused wallet: the close of a wallet that is not paused pauses it first, one version
before the vault's own close, and the page signs that pause only in such a close and only for a wallet that is not
paused on the network.

Closing a Custom wallet of its own check program returns the check-state and staging deposits when the pinned program
supports cleanup, in the same way. For such a wallet the host supplies the installed `codeHash` in `expected` to
authorize the cleanup instruction. The page checks the immutable executable and simulates the cleanup instructions
separately to identify older programs. A supported cleanup is required even when the server supplies a Close without
it. Every close starts with an assertion of the vault's creation slot.

The page holds the owner's values to the bounds of Core and of the check program (`storedValues`): keys of 1 to 32
ASCII letters, digits or underscores, at most 32 params, texts of at most 256 bytes, at most 64 list items in one value,
Core's size of all the params (at most 16,384 bytes, of 40 a key and 80 a value or list item beside its text),
and a check state of at most 2,048 bytes for every step that writes or stages them. For a shared rules wallet with
existing values, writes also require the plan already in the check state.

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

The signing element is tested with every step of a Custom wallet: the creation that deploys the check program from
its buffer, the creation without a deployment, the staged parts and the commit of a creation, the parts of an update
under `stage_params`, and the update by a commit or by one write. Each is signed with exactly its message when the
network holds what it goes on with, and refused otherwise.

## Not covered

- The reviewed kind, rules, values and amount of a vault's step are what the host states in `data.expected`. The
  element holds the step to them and shows what the step stores; it does not read the reviewed policy itself.

- No transaction of this package has been sent to a network, and no browser wallet has signed one: the tests use a fake
  RPC node and a fake Wallet Standard wallet.
- Wallets that add instructions to a transaction before signing (some do for single-signer transactions) cannot sign
  an owner step here. The step is refused; nothing is sent.
- The fee ceiling of a payment in the installation document is the constant `MAX_FEE_LAMPORTS` (20,000), which must
  equal the server's wallet template of the network.
