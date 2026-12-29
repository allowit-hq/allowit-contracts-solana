# Solana browser adapter

`@allowit/solana` is the browser side of the Solana rail: the networks and tokens that it lists, address and explorer
helpers, wallet signing through the Wallet Standard, the Native wallet's setup, the owner's policy approval and the
check of every owner step against what the owner asked for.
Consumers supply their authenticated REST transport. The adapter owns no application session and no layout.

It is consumed from this repository by Git path (`#<commit>&path:/npm/solana`), so `dist/` is committed. It has two
runtime dependencies beside `@allowit/core`: `@noble/curves` and `@noble/hashes`. It builds and reads the few
transactions of the rail itself and uses no Solana SDK. `dist/policy-translator.wasm` is the rail crate's own reading
of a policy source, built for the browser (see "The policy translator").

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
| `owner-sign` | `allowit-solana-owner-sign` | `{network, step, summary, intent, owner?, installed?}` | `allowit-signed {signedPayload, hash}`, `allowit-renew {hash, respond}`, `allowit-cancel`, `allowit-error` |
| `owner-answer` | `allowit-solana-owner-answer` | `{network, owner, message}` | `allowit-signed {signature, answer, snapshot}`, `allowit-cancel`, `allowit-error` |
| `receipt` | `allowit-solana-receipt` | `{network, receipt}` | none |
| `binding-review` | `allowit-solana-binding-review` | `{network, installation}` | `allowit-verified {ok, detail}` |

The rail serves Solana Devnet (`solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1`) and lists SOL and Circle's Devnet USDC. It
offers four wallet kinds: `native`, `simple`, `standard` and `custom`. An unlisted mint has no unit: `assetDisplay`
gives null for it and the amount element shows its base units.

### Owner steps

A transaction step has the base64 text of its **message** as `payload` and the SHA-256 of that message, as lowercase
hexadecimal, as `hash`. The hash exists before anyone signs. The network names a transaction by its signature instead,
so the rail remembers the signature of each hash when it reads signed bytes (`signatures.ts`, in the page and in
`localStorage`). A hash whose signed bytes this browser never saw has no record: `ownerChain.transaction` then gives
null, never `'missing'`, and the SDK keeps the step saved.

The **ledger** of a transaction on this rail is the block height of the finalized block that holds it: the height that
the server's receipt names (the crate's `ReceiptInfo::observed_height`) and the count of every height that the rail
reads of the bank. The status of a signature names the slot of that block, another count wherever a leader skipped
its slot, so `ownerChain.transaction`, `expiredRecord` and the setup's `send` read the block's height with `getBlock`.
Without that height a record is no clear answer.

The element reads the public RPC node of the network. A node that limits the page (HTTP 429, or an error of code 429)
is asked again after 1, 2, 4 and 8 seconds, or after the wait that its `Retry-After` names, up to 30 seconds
(`call` in `src/rpc.ts`). `owner-sign` shows the owner each wait (`onRateLimited`). When the waits are spent, the
call fails with the code `rate_limited`, and the element says so and signs nothing. The slot time and the newest block
height, which only sharpen the stated end of a wallet setup, get one attempt of at most 3 seconds and then their
fallback (`freshBlockhash`). The slot time is kept for a minute.

`owner-sign` signs only a message that one key signs, whose hash is the reviewed `step.hash`, before `step.expiresAt`.
The wallet gets the transaction without a signature and must return exactly that message with the owner's valid
signature. Every owner step names a compute-unit price of zero as its first instruction: a wallet such as Phantom adds a
priority fee of its own only to a transaction that names no price, and a price of zero leaves the fee as it is. A step
of an earlier release has no price and is still read. A wallet that changes the transaction, for example by adding its own instruction, is refused with
`wallet_signed_other_transaction` and nothing is reported as signed. The signed payload is the base64 text of the whole
signed transaction, which is what the server's `native/owner/submit` reads.

#### A fresh step inside the click

A transaction step lives 28 to 34 seconds from its preparation. When the owner clicks `Sign in wallet` with less than
22 seconds left, or less than 15 seconds are left when the wallet would open its prompt, or the step expired before
that, the element emits `allowit-renew` with `{hash, respond}`. `hash` is the hash of the step to replace. A host that
can prepare the same step again calls `respond(step)` **while the event runs**, with the new owner step or a promise of
it. The click then goes on with the new step.

- 15 seconds are for the owner to read and confirm in the wallet and for the host to send the bytes. The 22 seconds at
  the click add about 7 seconds for the check of the step and for the wallet to connect. A step that was just prepared
  has more than that, so it is not renewed.
- The new step gets the whole check below, against the same copy of the intent, before the wallet is asked.
- When the facts that the owner read changed, such as the amount of a return, the element shows the new step and waits
  for a new click. The expiry is no such fact.
- A step that a wallet of this page was asked to sign is never replaced, whatever the owner answered there.
- One click asks for at most two new steps. After that the last one is used for what is left of it.
- `allowit-signed` names the hash of the step that was signed. A host that answers `allowit-renew` must keep every step
  that it gave, save and submit the one that `hash` names, and must not replace `.data` for a renewal: that starts a new
  review and ends the click.
- A rejected `respond` ends the click with `allowit-error`. When no host answers, a short step is used as it is, and an
  expired one is reported with the code `expired`.
- An approval message (`approve_policy`) has no blockhash and is never renewed.

#### The check against the owner's intent

Before the wallet opens, `owner-sign` compares every transaction step with `data.intent`, Core's `OwnerIntent`: the
signed-in owner, the action, the wallet kind, the reviewed policy (`source`, `params`, `asset`), the policy's
`installation`, its `agent`, the `amount` and, for a Custom wallet, the `codeHash` of the owner's build
(`ownerStepCheck` in `src/owner-intent.ts`). A step that differs is not signed: the element shows a text that says
what the step does and what the owner asked for, and emits `allowit-error` with the code `owner_step_differs`. A
wallet whose state on the network does not fit the step is refused with `wallet_mismatch`, and a network or a
translator that cannot be read with `network_unavailable`; the owner then tries again. No transaction step is signed
without an intent, and nothing of a transaction step is read from `data.expected`. The plugin states this to hosts
as `ownerSignComparesIntent`: a host offers the owner steps of a rail only when its registry entry states it.

- The wallet follows from the owner's own values, never from the step or the service. A Native wallet is the token
  account of the owner's account, the policy's token and the agent's key (`walletAddressOf`). A vault wallet is the
  state address of the owner's account and the installation (64 hexadecimal digits) under a vault program of the
  network; a creation makes a wallet of the program of new wallets. A step on another wallet is refused, also when
  `intent.wallet` names that wallet.
- The step is read from its bytes for that wallet, as before: bytes are a step only when the package's own builder
  makes exactly them (`setupOf`, `ownerStepsOf`, `vaultStepOf`, `customStepOf`). The step must be the step of the
  request: `create_wallet` is a Native setup, a vault's creation or a transaction of a Custom creation; `fund` a
  deposit or a Native refill; `update_params` a vault's update or a part of a Custom update; `pause`, `resume`,
  `close` those steps; `return` a withdrawal. The name of the step (`step.action`) must fit the request too.
- A creation writes the agent of the intent, the hash of the reviewed source and the kind of the intent, and moves
  the amount of the intent. A deposit moves the amount of the intent. A return goes to the owner's associated token
  account of the wallet's token and to no other account; its amount is the step's.
- A deposit and a resume of a vault are signed only while the wallet on the network holds the reviewed policy: its
  source hash, for a Standard wallet its stored rules and values, and for a Custom wallet its check program and the
  values in its check state. The check-state read must be at or after the finalized slot that supplied the vault
  version. A pause, a return and a close take away what a wallet can pay and are signed whatever it holds. Every
  step of a Custom wallet after its creation, the first write of its values included, is signed only
  for a vault whose state names the reviewed source: wallets of the shared rules program share its code.
- The labels of a change of values: the transaction that stages a part of a Custom wallet's values is
  `stage_params`, and the one that completes the change is `update_params`.
- What a Standard wallet enforces is derived from the reviewed source in the page: the canonical checks that the
  source keeps on chain, in source order, each with its reviewed value. A source that keeps no check on chain makes
  no Standard wallet: its creation is refused, since no wallet without rules is installed or served. A Simple wallet
  stores no rules. The rules
  plan of a Custom wallet is derived the same way, and the values that a step writes are the reviewed params in the
  rail's stored form, after the plan. A source with a plan runs in the shared rules program of the network and no
  other source does. See "The policy translator".
- The code of a Custom wallet is the owner's build: `intent.codeHash` is required for every transaction of a
  creation, for a write or a change of its values, and for a deposit and a resume, and is compared with the program
  that the wallet pins on the network, whose code cannot change (`checkCodeRefusal`). A pause, a return and a close
  take away what the wallet can pay, and need no code hash.
- A change of values of a Simple or Standard wallet keeps the source and the agent that the wallet holds on the
  network: a step that would write another source or another agent back is refused with `wallet_mismatch`.
- The values before a change of a Simple or Standard wallet's values are read where the wallet holds them. The
  values that the vault stores (a Standard wallet's canonical checks) are read from the vault's state in the
  finalized bank. Every installed param, the ones that the vault does not store included, is read from the wallet's
  stored settings that the page shows for the review, `data.installed` (`StoredSettings`): `{wallet, revision,
  params}`, the wallet, the revision of the wallet that they are of (the vault's version on the network when the
  service stored them, the revision that the service checks an update against) and every installed param by name in
  Core's form (`{Int: "8000000"}`). A host gives the record, copied when the step is shown, or a function that
  reads it and resolves with it, which runs when the owner asks to sign. A Simple wallet stores none of its values
  on the network, so its change is signed only with these settings: they must be of the step's wallet (else
  `owner_step_differs`) and of the revision that the network holds now (else `wallet_mismatch`: the page shows
  settings from before a later change). The change is then held to them as the vault check below states: the same
  names before and after, the values that the vault stores equal to the network's, and a param that the vault does
  not store with another value after; a change that differs from them is refused with `wallet_mismatch`.
  A Standard wallet's change is held to the settings in the same way when the page states them; without them only a
  change of a stored value is signed, as before. No settings for a Simple change is `owner_step_differs`; a read
  that fails, or that answers no such record, is `network_unavailable`, and nothing is signed. A Custom wallet's
  values are in its check state on the network, which is read instead (see "Custom wallet"); `data.installed`
  changes nothing there. The step of a Simple change writes no value: it moves the vault to its next version with
  the same source, roles and no rules, and the service saves the new values when it confirms the step.
- A Native refill moves the amount of the intent from the owner's associated token account into the wallet and
  raises the allowance by it, in the one transaction that the owner signs (the crate's `OwnerStep::Fund`):
  `TransferChecked`, then the assertions of the delegate that the wallet names and of the allowance that it may
  still spend, then `ApproveChecked` of the wallet's own delegate for that allowance and the amount. SPL Token's
  approval states an absolute allowance; the assertions make the step fail when the delegate spent while the owner
  signed, so nothing is approved twice and nothing moves. The element compares the amount with the intent, and the
  delegate and the allowance with the network, and refuses an owner whose associated token account holds less than
  the amount with `owner_balance_low`, before signing. The same code refuses every step whose owner holds less SOL than
  the network fee, and a setup whose owner lacks its deposits; a balance that cannot be read refuses nothing. It says what the step moves. An approval alone moves no tokens
  and is no refill. A Native pause moves the whole allowance that
  the wallet's own delegate may still spend to an address that cannot sign and that names the wallet's agent and
  server (`pausedDelegateOf`): the wallet keeps naming its server. A resume moves that allowance back to the wallet's
  own delegate. Each asserts at execution the delegate and the allowance that it moves, and the element compares
  them with the network before the wallet opens. A revocation is refused for a pause. A refill also resumes a paused
  wallet, with the kept allowance and the amount of the refill.
- A Native return goes to the owner's associated token account while the network names the owner as its holder (SPL
  Token lets a holder hand a token account to another key), and moves no more than the wallet holds. Its step opens
  that account first when it is not open. A return of no amount moves the whole balance and asserts it at execution.
  A Native close is signed for an empty wallet, or after a return of the whole balance in the same transaction: SPL
  Token closes no other.
- The setup of a Native wallet is valid until the time that the step states, and for five minutes at most. What it
  opens follows from the network, as `prepareSetup` reads it (`setupFound`): at each of the wallet's two addresses
  the account that is there, the deposit that the network asks for one that is not, or the rest of it for a System
  account that someone funded, and no more lamports (SPL Token never closes a multisig).

The server's key is the one value of an installation that the owner does not review:

- at a creation it is the step's own value, the service's;
- an installed vault keeps the server that its state names on the network: an update that writes another one is
  refused;
- a Native wallet that names a delegate on the network keeps that delegate's agent and server (`walletOnChain`). A
  Native wallet that names neither its own delegate nor the address of its pause (revoked, or never approved) takes
  no approval, no refill and no pause, and its
  policy approval is refused: SPL Token keeps the multisig of every server that the owner ever set the wallet up
  with, so an account at a server's delegate address does not tell the current server from an earlier one. The
  owner sets such a wallet up again; at that setup, as at a creation, the server is the step's, and an existing
  wallet takes only a server whose delegate account the owner's account opened before (`delegateIsSetUp`). A return
  and a close of such a wallet name no server that they use.
- SPL Token sets a Native wallet's delegate and allowance anew with each approval, whatever the wallet held: of a
  refill, a pause, a resume and a setup, the one that lands last decides. A refill that landed after a pause would let
  the wallet pay again, and one that landed after a setup with another server would give the wallet back to the
  earlier server. The element allows one setup, refill, pause or resume of a wallet at a time from the first ledger check through
  signing. Tabs on the same origin share that reservation when the browser provides Web Locks. Before the next approval,
  the element waits until the earlier signature is finalized, or until a finalized bank past one that accepted the
  blockhash reports it invalid and a signature read at or past that bank finds no transaction (`approvals.ts`).
  The element records the slot at signing. A record from an earlier package version can learn that slot on a later
  read that finds the hash still valid. While the slot is unknown, the browser needs the earlier signature to finalize
  before it can clear that record. It reports a conflict with `wallet_mismatch`. After a successful approval
  finalizes, later wallet reads must come from its transaction slot or later, including on a retry.
  Signature records use the site's browser storage, with an in-page fallback. `prepareSetup` records the setups
  that it completes.

An approval of a Native policy (`approve_policy`) signs a message. With `data.intent` it is compared with the intent
(`readApproval`): the intent is the creation of a Native wallet or a change of its values, the approval is for the
wallet of the owner, the token and the agent of the intent. `approvalHolds` compares the source, values, token,
agent, rules when reviewed, and policy instance. It uses `intent.installation` if supplied and derives the instance
from the wallet and network for a new setup only: an approval of a change of values (`update_params`) is refused
when the intent states no installation. The policy instance is the server's name of the installation, which the
policy's own record holds; the SDK's `approval.holds` hook holds it to `installation.policyInstance` when the host
states one, and else only to its form, and the element then holds it to the intent's `installation` before the
wallet signs. The message is the rail's own text: its JSON has no space, no key twice and
every string and number in its plain form, and its keys stand in the rail's order, which is the order of their code
units (`"10"` before `"2"`), not the order in which `JSON.stringify` writes them (`plainJson`). A Native approval has
no tier and includes a 32-byte module digest encoded as lowercase hex. Right before the wallet signs, the wallet must name the delegate of the approval's agent
and server on the network, or the address of their pause (`approvalCheck`): the owner of a paused wallet can approve
changed values before it pays again. The fee ceiling ranges from 5,000 to 20,000 lamports. An approval
without an intent is not signed: `data.expected` binds
neither the rules nor the tier nor the fee ceiling of the message.

An intent whose reviewed policy names no `asset` is a policy in SOL, the asset of the network itself, as Core reads
it: every step of it is refused, since a wallet of this rail holds a listed token.

What the check does not establish:

- The intent is the host's statement. The check compares the step with it and cannot tell where the host took a
  value from. A host that takes the policy, the agent's key, the installation or the code hash from a service's reply
  gives that service the same word in the comparison.
- The server's key at a creation is the step's, and the fields `irHash`, `moduleDigest`, `language` and `policyId` of a
  Native approval are held to their form only.
- A Native wallet names its server on the network only by its delegate. The rail's payments leave the last base unit
  of the allowance, so that SPL Token keeps the delegate: each one carries, after its transfer, a transfer of nothing
  from the wallet to itself by the delegate, which fails, and the payment with it, when the wallet no longer names the delegate, also
  when two payments signed at the same time spend the rest together. A pause keeps the wallet's server at the address
  of the pause and the element signs no revocation. A wallet whose delegate is gone all the same (an x402 payment, whose `exact` scheme
  takes no such transfer, a payment that a server made outside the rail, or a revocation that the owner signed
  elsewhere) takes a setup with any server that the owner set it up with before: the network keeps the multisig of
  each.
- A vault's deposit, and the write of a Custom creation's values, move the vault to the version after the reviewed
  one, so they fail when another step of the same life of the vault landed first. The vault program binds no life
  of the vault in an owner's step: a vault that the owner closes and creates again at the same address within the
  minute that a signed deposit can still run starts at that version again and takes the deposit under its new
  values (`docs/vault-abi3.md`).
- A setup, a refill or a pause of a Native wallet that the owner signed in another browser, or with another tool, is
  not known to the element: of two such approvals, the network still applies the one that lands last.
- The deposits that a step pays are bounded as `customStepRefusal` bounds them, and are not in the intent.
- `recover_shares` has no action in Core's intent: the element signs no such step. The close of a wallet recovers
  its shares.
- The SDK passes the installation (its wallet, agent and server) to `approval.holds` and to the refill's
  `checkAsset`, and hands the intent to the signer of an approval. It passes no policy instance, so `holds` takes the
  approval's own and the element holds it to the intent's `installation`.

`tests/fixtures/allowit_rules*.so` are the shared rules programs as Solana Devnet holds them: the current one and the
two earlier builds. A test holds each earlier one to the digest that the package names (`RULES_CODES`).
`tests/fixtures/owner-steps.json` holds every honest step and steps with a changed agent, amount, recipient, value
or action; the crate's test `tests/owner_steps_fixture.rs` writes it (`ALLOWIT_WRITE_VECTORS=1`). The package ships
it for a host's own browser tests of the real element: each case holds the step, the owner's intent, what the
finalized bank answers for the element's reads (`reads`: the URL, the JSON body of the request and the reply), what
it answers once the signed step settled (`settled`: the signature's status and the block at its slot), the ledger of
that settled step (`ledger`, the block height of that block, which a server's receipt names) and, for an honest step,
its bytes with the owner's signature (`signed`); `wallet.install` is the source of a function that registers a Wallet Standard wallet of the fixture's
owner with the page, so a host's test stands for the wallet with this data and names no rail. A changed case holds
`refusal`, a part of the element's text, the honest case that it changes (`of`) and how (`change`): `field`, one
signed field of that step changed; `operation`, its one operation replaced by another; or `request`, that step's own
bytes under the intent of another honest step. Every wallet kind has a resume, and a resume that is refused: a Native
wallet's resume finds the wallet paused. The policy source of every case is in the form that the policy generator writes
(`&ctx.params[allowit::PAYMENT_LIMIT]`), so a host's view of the source can change its value.

#### The policy translator

`dist/policy-translator.wasm` is built from `npm/solana/translator`, which compiles the rail crate's own file
`crates/allowit-solana/src/custom_plan.rs` a second time, for the browser, with Core's derivation of a source's
on-chain part at the revision that the crate takes. `translate(source)` (`src/policy-translator.ts`) gives the
canonical checks of a Standard wallet, the stored form of the rules plan of a Custom wallet, or why the source
has none, and the state keys that a Custom wallet of the source keeps on chain. The page loads the build from beside its own module and runs it only when its SHA-256 is the hash that the
module pins. The values are not the translator's: `vault.ts` and `custom.ts` write them in the rail's stored form,
as before.

`scripts/build-policy-translator-image.sh` builds it in a pinned image and compares it with the committed build and
its pins; with `--update` it writes them. A change of `custom_plan.rs` or of its module `custom_plan/earlier.rs`, of
the translator or of the Core revision needs a new build. The gates of a source before its plan (`custom_build::onchain_part`, `vault::kept_keys` of the
crate) are stated again in the translator, because their files in the crate hold what no browser build holds; the
fixture of owner steps holds the build to what the crate makes. The `Browser package` job of the `Vault program`
workflow runs the comparison and the package's tests.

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

- `prepare` reads the finalized bank at both addresses, the two deposits and the owner's associated token account of
  the mint. It reads a confirmed blockhash last, and builds one transaction: each account that is not there yet, then
  `TransferChecked` of the amount from the owner's associated token account into the wallet, then `ApproveChecked` of
  the same amount to the delegate, then a memo (the crate's `Wallet::funded_setup_tagged`).
  Only the owner signs, so `complete` adds no signature: it checks that the wallet returned the same message with the
  owner's signature.
- The memo is `allowit:setup:<agent>:<server>:<valid until>`. `read` takes the agent and the server from it and
  accepts the bytes only when the setup builder makes exactly them from what was read, so the wallet and the delegate
  that the owner signs are the addresses of those roles. `validUntil` is the Unix time until which the workflow sends
  the same bytes again: the blocks that the blockhash has left, less a margin for the send, times the measured time of
  a slot. That was about 34 seconds on Devnet on 2026-12-29, and it is never more than 60. It is not what decides whether the bytes can still run: the
  blockhash does, and `expiredRecord` reads it. A setup lapsed when the finalized bank then holds no
  wallet at its address. While it holds one, the wallet's own history
  (`getSignaturesForAddress`) must reach back to a transaction from before the setup without naming the setup. A
  history that ends earlier proves nothing, and the setup stays saved.
- `amount` is what the setup moves into the wallet and the **allowance**: what the agent and the server may spend
  together. So the wallet can pay once it is set up, and the SDK's workflow runs no funding step after it. An owner
  whose associated token account holds less than the amount is refused with `owner_balance_low` before anything is
  signed. So is an owner whose account holds less SOL than the fee and the deposits of the setup. `read` states the amount that the signed bytes move into the wallet. The element says what the step moves.
- SPL Token closes no multisig: when the owner closes the wallet, the delegate's deposit stays, and a later wallet of
  the same agent and server reuses the delegate. The signing element says so when a setup opens the delegate.
- `checkAsset` reads the mint of signed setup bytes, or of the refill step that the server prepares (a refill as
  above: an approval alone is none), and refuses
  another mint than the reviewed policy's with `asset_mismatch`. A policy without a listed token is refused too: a
  Solana wallet holds a token, never SOL.
- `send` sends the bytes and returns the ledger (the block height of the transaction's block) once the finalized bank
  holds the transaction without an error.
- `configuration` is the installation document that the server registers, the same document as the rail crate's
  `owner_client::installation`.

`ownerChain.expiredRecord` answers for signed bytes past their time bound. They ran when the finalized bank holds
their transaction without an error. They can never take effect when the finalized bank holds it as failed, or when
their blockhash is no longer valid at the finalized bank and a node at that bank or past it holds no transaction of
their signature. Anything else rejects, and the SDK keeps the step. A bank older than the blockhash calls it invalid
too: for a setup, the bank must be past the slot that accepted the blockhash when this browser signed it, or, without
a record of that slot, its block time must be at or past the setup's time bound.

`ownerChain.approval` is the owner's approval of a policy: a message signature and no transaction. `read` reads the
exact text that the server writes, a title line and one line of JSON. `holds` checks every field against the policy
that the owner reviewed and the wallet. `signedBy` verifies the signature over the message itself, which the rail
keeps by the step's hash while the page lives.

### Vault wallet

`vault.ts` reads the owner's steps of a Simple or Standard vault (the vault program ABI 3, `docs/vault-abi3.md`): create
with its first deposit, fund, pause, resume, withdraw, close and update params. The server prepares each step; the
owner signs and pays it alone. `owner-sign` derives what the request expects from the owner's intent (above) and hands
it to this module as `expected`, with the installation of the request (the wallet, the agent and the server). In the
list below, `data.expected` is that derived value. A step holds only when all of this holds:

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
step's owner and token, of a supported kind, whose agent and server are the ones shown. A step that names a version
must be for the vault's next version, a pause finds the vault active and a resume finds it paused, a Simple vault takes
no rules, and the vault is of the kind
`data.expected.kind` when the host states one. A node that cannot be read is an error, and nothing is signed.
A funding step needs this most: it names only the vault's token account, which anyone can open while no vault exists.
Funding or resuming a Standard wallet compares its installed source hash, rules and values with the review.
Funding or resuming a Custom wallet compares its installed executable and values with the review. Both actions
check that every signed assertion covers the installed creation and settings, including any Custom values (in the
layout that the wallet's check program wrote).
For a Custom wallet that pins shared rules, funding and a resume also check that the immutable rules executable on
the network supports the installed vault program: either step makes the wallet able to pay again.
For a Standard params update, `expected.currentRules` and `expected.currentParams` give the installed on-chain rules
and values before the change, in the same format as `rules` and `params`; `owner-sign` reads them from the vault's
state in the finalized bank. The module checks these against the finalized vault state before signing. The update keeps the rule list in its stored order. Core takes only
an update that changes an installed param. An off-chain parameter change can advance the vault version with the same
on-chain rules and values: such an update is signed only when `expected.currentInstalledParams` and
`expected.installedParams`, every installed param before and after (on-chain and off-chain, by name, in one
form), have the same names and differ in the value of a param that the vault does not store. Each param that the
vault stores keeps one value in both maps, the stored one for a number (`{Int: "1000000"}`): a map that differs only
there states a change that the update does not make. A Simple params update stores no values, so it is signed only
when those two maps state such a change. `owner-sign` takes the map after from the owner's intent
(`intent.reviewed.params`) and the map before from the wallet's stored settings, `data.installed` (see "The check
against the owner's intent"); without them it signs no update that changes only a param that the vault does not
store, and so no update of a Simple wallet. Core also keeps each param's type: where both maps are stated, no update is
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
when the module makes exactly them from what it read, for the wallet of the request.

The creation is two or more steps with the action `create_wallet`. The first creates the vault and, where the
network does not hold the check program yet, deploys it from the buffer that the server wrote: the program account
at the address of the owner and the instance, the deployment, the removal of the upgrade authority and the return of
the buffer's lamports to the server. The next write the owner's values to the wallet's check state: one write for
values of at most 600 stored bytes, or staged parts and a commit for larger ones. The write and the commit name the
vault's version: the check program writes the values once at a version, so of two writes that the owner signed for
one wallet, the one that lands second fails. An update is the step
`update_params`, which moves the vault's version and writes the values in one transaction, after steps with the
action `stage_params` where the values are staged first.

`customStepHolds` holds each step to what `owner-sign` derives from the owner's intent (`expected`):

- `kind` is `custom`, and `codeHash` is the SHA-256 of the check program executable that the owner's build gave, as
  hexadecimal text, for every step;
- a creation writes the agent and the server of the installation and the source hash `sourceHash`, and deposits
  `amount`;
- a step that writes values writes exactly `params`, the policy's params as Core states them (`{Int}`, `{Bool}`,
  `{Str}`, `{Addr}`, `{List}`), in the rail's stored form (`storedValues`): the one write holds those bytes, a staged
  part is those bytes at its offset under the id of the whole values, and a commit names that id;
- an update and each `stage_params` step require `currentParams`, the values that the wallet's check state holds
  before the change, in the same format as `params`: `owner-sign` reads them from the finalized bank. The change
  differs from them and keeps each param's type;
- `stateKeys` lists the keys that the policy keeps on chain, an empty list for a policy with no kept state: `owner-sign`
  takes them from the policy translator's reading of the reviewed source. The module reserves space for each key when
  it checks the account size and rent;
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
address, deployed (the network runs it: `executable`), without an upgrade authority and with exactly the reviewed
code. After creation, each step checks the live vault's owner, token, agent, server, check program, reviewed source
hash and creation slot. The first write or commit names the current vault version. An update advances that version
by one and writes the values at the new version. Creation writes and stages require an empty check state for that
creation. No write, part, commit or update is signed over a check state of the program in an earlier layout (layout
3, which records no write version) or one that names another vault. An update or `stage_params` requires existing
values that match `currentParams`. A staged part resumes at the end of a matching prefix, or starts at zero when
there is no matching prefix. A complete matching staging is ready to commit. A step that funds the check state or
starts staging pays the exact rent shortfall of the account it writes. The read of a buffer or a program is the
whole account, up to 390,000 bytes of code.

### Custom wallet of the shared rules program

A Custom wallet whose policy has a rules plan calls the shared rules program of its network (`RULES_PROGRAMS`,
`docs/vault-abi3.md`, "Shared rules program of custom-policy wallets"). Its creation deploys nothing, and the write of
its values writes the plan's length and the plan before them. `owner-sign` derives the plan from the reviewed source
("The policy translator") and states it as `expected.plan` (hexadecimal text): a step holds only with it and the
shared program, and a wallet of its own program has none. The
plan must be a whole plan (`planKeys`; each key 1 to 32 ASCII letters, digits or underscores, as the program reads
it), and the reviewed values must hold every param that it reads among their own enumerable keys, which are the ones
written: without one, every payment would stop at that step, and neither the creation nor the write is signed. The
package checks the reviewed code digest against the known rules deployments and the vault programs each digest
supports (`RULES_CODES`). A deposit and a resume of a wallet of an earlier rules program run as before, in the layout of
its check state, when the plan of the reviewed source is the one that it holds: this package has only the current
translator, so it refuses a wallet whose plan the earlier translator made otherwise. Creation and updates require a deployment that accepts the versioned writes. Before signing
an update or its staging steps, the element checks that each typed integer read can use the reviewed value. Its close
is the close of every wallet of its vault program, including recovery of the listed vaults' shares. The browser
checks the immutable helper's digest before signing a conditional recovery that opens share accounts only when
needed. The shared-rules close also closes the check state right before the vault's own close, in the same
transaction; the page signs that
instruction only for the shared rules program and only for the vault's creation that the network holds, and it signs no
close of a wallet that pins the shared program without it, whose check state would keep its deposit. The shared program
closes the check state only of a paused wallet: the close of a wallet that is not paused pauses it first, one version
before the vault's own close, and the page signs that pause only in such a close and only for a wallet that is not
paused on the network. No close returns the deposit of a check program of the wallet's own. The signing element says
so under "You pay" on every step that writes such a wallet's values, creates it or closes it.

Closing a Custom wallet of its own check program returns the check-state and staging deposits when the pinned program
supports cleanup, in the same way. For such a wallet the host supplies the installed `codeHash` in `expected` to
authorize the cleanup instruction. The page checks the immutable executable and simulates the cleanup instructions
separately to identify older programs. A supported cleanup is required even when the server supplies a Close without
it. A program of an earlier build that has no cleanup keeps the check state and its deposit: the element says on that
close that neither returns. Every close starts with an assertion of the vault's creation slot.

The page holds the owner's values to the bounds of Core and of the check program (`storedValues`): keys of 1 to 32
ASCII letters, digits or underscores, at most 32 params, texts of at most 256 bytes, at most 64 list items in one value,
Core's size of all the params (at most 16,384 bytes, of 40 a key and 80 a value or list item beside its text),
and a check state of at most 2,048 bytes for every step that writes or stages them. For a shared rules wallet with
existing values, writes also require the plan already in the check state.

## Agreement with the rail crate

`tests/vectors.json` is written by the crate's test `tests/npm_vectors.rs`, which fails when the crate no longer makes
the file. The package's tests compare with it byte for byte: the seeds and addresses of a wallet, the setup message for
every state of the two accounts, the refill step, the installation document and the approval text with its signature,
and the addresses of a vault with each of its owner steps. `tests/fixtures/owner-steps.json` is written by the crate's
test `tests/owner_steps_fixture.rs` in the same way: the steps of each wallet kind for a real source, with the owner's
intent of each.

## Build and test

```sh
pnpm install
pnpm run build:browser   # tsc: src -> dist
pnpm run test:browser    # node --test tests/*.test.mjs, against dist
```

The signing element is tested with every case of the fixture of owner steps: each honest step is signed with exactly
its message for its intent, with the reads that the fixture states, and each changed step is refused before the
wallet opens. `tests/custom.test.mjs` and `tests/vault.test.mjs` test every step of a vault and of a Custom wallet
against what the request expects: the creation that deploys the check program from its buffer, the creation without
a deployment, the staged parts and the commit of a creation, the parts of an update under `stage_params`, and the
update by a commit or by one write.

## Not covered

- A wallet's creation with a check program of its own (a source without a rules plan) is compared as every Custom
  step is, and no test of the signing element runs it with an intent: the fixture's Custom wallet is of the shared
  rules program.
- No transaction of this package has been sent to a network, and no browser wallet has signed one: the tests use a fake
  RPC node and a fake Wallet Standard wallet.
- Wallets that add instructions to a transaction before signing (some do for single-signer transactions) cannot sign
  an owner step here. The step is refused; nothing is sent.
- The fee ceiling of a payment in the installation document is the constant `MAX_FEE_LAMPORTS` (20,000), which must
  equal the server's wallet template of the network.
