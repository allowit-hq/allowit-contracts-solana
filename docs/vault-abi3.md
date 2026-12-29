# Vault program ABI 3

One program for the Simple, Standard and Custom wallet kinds of Allowit Core (`WalletKind`).
Classic SPL Token only; the mint has 6 decimals. Native wallets use no program.

## Accounts
- State: PDA with seeds `["allowit-vault-v3", owner, instance_id]` (`instance_id`: 32 bytes chosen by the owner).
- Token account: the associated token account of the state PDA for the mint.

## State (borsh, sized at Initialize, resized by UpdatePolicy)
abi u8 (= 3), bump u8, kind u8 (1 Simple, 2 Standard, 3 Custom), paused bool,
version u32 (deployment version; every owner step that names it moves it by exactly +1),
owner, agent, server, mint, instance_id: [u8; 32], created_slot u64,
source_hash [u8; 32], check_program [u8; 32] (all zero unless Custom), nonce u64,
figures { calls u64, spent i128, day u64 (unix time / 86 400), day_spent i128, day_total i128 },
rules: Vec<u8> (indices into Core `STANDARD_PARAMS`, in the owner's order; empty unless Standard),
params: the values of those rules, encoded as in section "Params".

## Instructions (borsh enum)
0 Initialize { instance_id, kind, agent, server, source_hash, check_program, rules, params }
  Signer: owner (pays every deposit). Creates the state and the token account.
  Refuses: agent, server and owner not pairwise distinct; a zero key; a mint not owned by SPL Token or
  without 6 decimals; check_program set unless Custom; rules unless Standard; params that Core refuses.
1 Execute { amount u64, nonce u64, version u32, created_slot u64, expires_at i64 }
  Signers: agent and server. Operation: transfer of `amount` from the token account to a destination
  token account of the same mint. The recipient for Core is the owner of the destination token account.
  Refuses: paused; version, nonce or created_slot not equal to the state; now >= expires_at;
  expires_at > now + 600; amount 0; destination equal to the vault's token account.
  Standard: Core's preflight for each stored rule in order. Custom: a CPI to check_program (below).
  Then the figures and the nonce move, and the program transfers with TransferChecked, signed by the PDA.
  A Standard vault enforces its rules here, at settlement. A transaction that a rule refuses fails and
  lapses, and no denial reaches the agent. So the server evaluates the stored rules before it co-signs,
  and denies the payment then.
2 SetPause { paused, version }        Signer: owner.
3 Stop { version }                    Signer: owner. Pauses and moves the whole balance to an owner's token account.
4 Recover { amount }                  Signer: owner. Moves amount to a token account owned by the owner.
5 UpdatePolicy { version, agent, server, source_hash, check_program, rules, params }
                                      Signer: owner. Keeps `paused`. Resizes the state; the owner pays or is refunded.
6 Close { version }                   Signer: owner. Moves the balance to an owner's token account, closes the token
                                      account and the state; every lamport returns to the owner. Refused in the
                                      slot of the state's creation (below).
7 VaultOp { op u8, amount u64, min_out u64, conversion u64, nonce u64, version u32, created_slot u64, expires_at i64 }
  Signers: agent and server. Operation: `op` 1 deposits `amount` of the wallet's asset into the tokenized vault
  and takes at least `min_out` shares; `op` 2 redeems `amount` shares and takes at least `min_out` of the asset.
  `conversion` is the most that the conversion may lose, in asset units, and the wallet counts it as spent.
  The wallet holds the shares in the associated token account of the state for the share mint.
  Refuses: paused; version, nonce or created_slot not equal to the state; now >= expires_at;
  expires_at > now + 600; amount or min_out 0; a deposit's conversion above its amount; a tokenized vault
  program other than the one that the program pins; a tokenized vault state of another program, layout,
  asset or share mint; amount above the asset or share balance; another `op`; a Custom wallet
  (UnsupportedOperation: a check program reads a transfer's facts only).
  Simple: one call, `conversion` to the spent figures, the deposit's amount or the redeem's `min_out` to the
  day's total. Standard: Core's preflight for each stored rule with the facts of Core's operation: recipient
  the tokenized vault state, amount the deposit's assets or the redeem's `min_out`, token_in and amount_in
  what leaves the wallet, token_out the share mint (deposit) or the asset (redeem), min_out, spent_units
  `conversion`, gas 0. Then the figures and the nonce move, and the program calls the tokenized vault's
  Deposit or Redeem, signed by the PDA. After the call it checks the balances: exactly `amount` out of the
  wallet, at least `min_out` in, and a loss against the tokenized vault's own PreviewRedeem (of the minted
  shares for a deposit, of the redeemed shares before the redeem) of at most `conversion`. Any of these
  refuses with PolicyDenied.
8 RecoverShares { shares u64 }        Signer: owner. Moves `shares` of the wallet's share account of a share mint
                                      to a token account of that mint that the owner owns, and closes the share
                                      account when it is empty; its lamports go to the owner. Reads the
                                      destination only when `shares` is not zero. Refuses the wallet's own mint.
                                      `shares` = u64::MAX moves the whole balance at execution.
Owner instructions never call the check program. Agent and server never act alone.

## What the program does not bind, and how the rail's transactions bind it
- Execute binds the destination token account by its address, in the signed message, and reads the account's
  owner when it runs. SPL Token lets the holder of a token account give it another owner, so the owner at
  execution can differ from the owner that a policy evaluated before signing. The rail derives the payee's
  associated token account and uses a Lighthouse assertion before Execute to check that the payee owns it.
  Execute checks the mint. A missing account fails the assertion and the payee pays the deposit when opening
  the account separately.
- A deposit is an SPL Token transfer into the vault's token account, which the program does not see. The
  rail's deposit therefore carries, before the transfer, `Recover { amount: 0 }` to the owner's token
  account: the program loads the state of this owner and instance, takes the owner's signature and moves
  nothing. The deposit fails with it when the state is closed. Lighthouse assertions of the state's data follow:
  its head with the creation slot, the version and the roles, and its policy after the nonce and the figures,
  as the owner reviewed them (`Vault::fund_step`); for a Custom wallet also the head and the values of its check
  state. The deposit fails when another step changed any of them first: a change of the values or the roles, a
  pause, a close, or a vault that its owner closed and created again at the address. So the funds land only under
  the settings that the owner reviewed for the deposit. The assertions leave out the nonce, the figures and a
  Custom wallet's kept state, which payments change. A creation's first deposit follows Initialize in the same
  transaction and needs no second check.

## Account order

| Instruction | Accounts, in order (w: writable, s: signer) |
| --- | --- |
| Initialize | state (w), owner (w, s), mint, vault token account (w), System, SPL Token, Associated Token |
| Execute | state (w), agent (s), server (s), mint, vault token account (w), destination token account (w), SPL Token; Custom adds the check program, then its optional wallet state (w) |
| SetPause | state (w), owner (s) |
| Stop, Recover, Close | state (w), owner (w, s), mint, vault token account (w), the owner's token account (w), SPL Token |
| UpdatePolicy | state (w), owner (w, s), System |
| VaultOp | state (w), agent (s), server (s), mint, vault token account (w), share mint (w), the vault's share account (w), tokenized vault program, tokenized vault state, its asset account (w), SPL Token |
| RecoverShares | state (w), owner (w, s), share mint, the vault's share account (w), the owner's share account (w), SPL Token |

## Programs that the vault calls
Each call goes to the program that the vault pins, and to no account that the caller names:
- SPL Token (`TokenkegQ…`) on every transfer and close: Execute, Stop, Recover and Close check it before they read
  a token account. A mint or token account owned by another program is refused.
- System and Associated Token at Initialize; System at UpdatePolicy.
- The tokenized vault program that the program pins (`TOKENIZED_VAULT_PROGRAM`: the Devnet test vault
  `EStHV2iCsSeajcHiXcb6Pt93VuJc93Jy183FHcKVkb4H`, `programs/test-vault`) at VaultOp: its Deposit (tag 2), its
  Redeem (tag 3) and its PreviewRedeem (tag 6). The vault reads the state's layout (`alwtvlt` and version 1,
  148 bytes, the asset mint at byte 44, the share mint at byte 76) before the call. Another tokenized vault
  program is another deployment of this program.
- The check program of a Custom wallet: the key in the state, which must be executable. The vault passes it the
  state PDA (read-only, signed) and the wallet's check state, and no token account or program, so the check
  program cannot move the wallet's tokens.

## Close and the creation slot
A request binds `created_slot` beside `nonce` and `version`. A wallet closed in its creation slot could be created
again at the same address in that slot, with the same `created_slot`, version 0 and nonce 0, and a request signed
for the first would then run on the second. Close is therefore refused in the creation slot: every later
instance has another `created_slot`.

## Request lifetime
A request names `expires_at`, and the vault refuses it from that time on, as every Allowit wallet does. The vault
also refuses an `expires_at` more than 600 seconds ahead, an outer bound: the rail signs a request for the
time that its blockhash has left, about 34 seconds on Devnet on 2026-12-29, and never for more than 60 seconds
(`MAX_VALIDITY_SECS`). The transaction's blockhash lapses after 150 blocks. The rail uses no
durable nonces.

## Custom check call
On Execute only. invoke_signed into check_program with the state PDA as a signer and these accounts:
state PDA (signer, read-only), check state PDA of the wallet (writable, optional).
Data, little-endian: abi u8 = 3, amount u64, recipient [32], mint [32], now i64, day u64,
calls u64, spent i128, day_spent i128, day_total i128. The check program refuses by failing.

## Check state of a Custom wallet
The owner's values of a Custom wallet are not in its check program: the program is built from the policy source
alone. They are in the wallet's check state, the account of the check program at the address that the vault
derives from its state PDA (`find_program_address([state], check_program)`). The vault stores no params of a
Custom wallet. The rail names the check state in every payment of a Custom wallet.

Only the check program writes the check state, by the owner's instructions: the write below, or the commit of
staged values (first data byte 2, further below). The write has first data byte 0, then the slot of the vault's
creation as `u64`, the vault's version as `u32`, then the stored values.
Accounts: state PDA (read-only), owner (signer), check state (writable), System for creation or the
Instructions sysvar for an update. The program takes it
only from the owner that the vault's state names, for a Custom vault that pins this program. The owner funds the
account for its size in the same transaction, before the instruction. A later write replaces the values and
keeps the policy's kept state.

A write (and a commit) takes effect only at the version that it names, which must be the vault's version then, and
once at each version: the check state keeps the version of its last write, and a write at that version or an
earlier one is refused (`AccountAlreadyInitialized`). The creation's write names the vault's version at that time; an
update moves the vault to its next version (UpdatePolicy) immediately before its write, in the same transaction.
The program verifies this instruction through the Instructions sysvar before replacing the values. So a write that
the owner signed and that lands late, such as a second attempt of the creation's write after an update lowered a
limit, names a version that is gone and changes nothing, and the values that a payment runs with change only with
the vault's version, which the payment names. A pause and a resume move the version too, and a late write still
names the earlier one.

A check state is one layout byte (4), the 32 bytes of the state PDA, the slot of the vault's creation as `u64`
(the vault state's bytes 168 to 176), the vault's version at the last write of the values as `u32`, the length of the
stored values as `u16`, the stored values, and the policy's kept state.

The slot ties a check state to one life of the wallet. Close does not touch the check state, and a vault that its
owner creates again is at the same address, as are its check program and its check state. That vault has another
creation slot, so the check state of the closed one is not its own: a check refuses it, the rail and the browser
package read it as no values, and the owner's next write starts it again with no kept state. So the creation of a
wallet again writes its values as the first creation does.

Every instruction of the owner to the check program names the slot of the vault's creation, and the program
refuses it for a vault of another creation. So a transaction that the owner signed for a wallet and that did not
land before the owner closed it writes nothing to the wallet that is created again at its address. The staging
account names that slot too: the staging of a closed wallet is not continued and not committed. The browser
package signs a step after the creation only when the slot that the step names is the slot of the vault on the
network.

This holds for a check program that is built from this revision on (check state layout 4). A check program is
immutable. Layout 3 keeps the vault's creation slot and has no write version. The rail reads its values and kept
state for payments after checking the creation slot and the installed program. Owner writes require layout 4.
Layout 2 lacks the creation slot, so the rail cannot use it for payments. An owner can withdraw and close an
earlier wallet with an authored check program using the vault's own steps. The address of a check program follows from the owner and the policy
instance, and the program there cannot change: a wallet of a new build needs a new policy instance. The rail and
the browser package refuse the creation of a vault at an address where a check state of another layout is left.
Where an earlier build left its program and no check state, the creation is held to the code hash of the
installation: the owner's build of this revision gives another code than the program there, so the rail refuses
the creation. Only an installation that still names the code of an earlier build would pass that check: a
deployment whose buffer an earlier build wrote and which is resumed after this one. Its creation deploys that code
and makes it immutable, and the values are never written. The owner closes the vault, which returns the deposit;
the program's own deposit stays with the program. No such deployment exists outside the tests of this repository.

The stored values are canonical. All integers are little-endian:
`count u16`, then the entries in ascending key order, each `key length u8`, the key and a value. A value is a
tag and its body: 0 an `i128`, 1 a flag byte, 2 a text (`length u16`, UTF-8), 3 an address (`length u8`, its
text), 4 a list (`count u16`, its values; at most four lists deep). The bounds are Core's bounds of params. The
rail stores an address as the base58 text of the ledger's address; the check program takes 1 to 64 letters and
digits and compares the text.

The kept state is the policy's own state that Core gives the chain: the value of each state key that a statement
of the on-chain part uses and no statement outside it writes. It is `length u16`, then `count u16` and the
entries in ascending key order, each `key length u8`, the key, the end of its window as `u64` and a stored value
of at most 64 bytes. The end is the last second of the window of a daily key (a key that starts with `day_`),
and 0 for a lasting key. A daily value whose window has ended reads as absent, on the ledger and to the server.
A payment that the policy allows writes what the policy wrote, by Core's rule of the window: an unchanged value
keeps its end, a changed value keeps a window that is still open, and a write after the window ended opens one
of 86,400 seconds from the payment's time. A payment that the ledger refuses leaves nothing. The check state has
the room of every key at that bound from the owner's first write on, since a payment cannot pay for more room. A
check program keeps at most 8 state keys, and the rail writes a check state of at most 2,048 bytes. A value of
more than 64 stored bytes has no room: the check program refuses the payment that would write it. So a policy
whose own value grows past that bound stops its wallet's payments, a lasting key for good and a daily key until
its window ends. The owner can pause and withdraw from the wallet. The check program accepts an explicit check
state close while the vault is paused. Recreating that state starts with empty kept values, and resuming the vault
advances its version.

A program is not called in the slot of its deployment. So the creation of a Custom wallet is two or more
transactions of the owner: the first deploys the check program and creates the vault with its first deposit, and
the next writes the values. Between them the wallet pays nothing: the check program refuses a check without the
values of its wallet, and the rail prepares no payment and reads the wallet as not present. An update of the
values moves the vault to its next version (UpdatePolicy) in the transaction that writes or commits them, so a
payment that was prepared with the earlier values does not run with the new ones. Larger values take
transactions before that one, which stage them (below).

The owner writes values of at most 600 stored bytes with the one instruction above: the ledger test holds that at
least 750 bytes fit the second transaction of the creation, and at least 600 an update. Larger values do not fit
one transaction, so the owner stages them in parts and commits them. The staging account of a wallet is the
account of the check program at `find_program_address([state, "staging"], check_program)`. It holds the slot of the
vault's creation (`u64`), the id of the staging (32 bytes), the length of the whole values and the bytes written so far, each as `u16`, and then the
values. No check reads it. The id of a staging is the SHA-256 of the whole stored values. The program does not
compute it: it takes a part only with the id of the staging that the part continues, and a commit only for a
staging of the id that the commit names. The owner's client signs a part or a commit only with the id of the
values that the owner approved. So a part that the owner once signed for other values, sent again later, starts
or continues a staging of another id, which the commit of the approved values refuses.

- Stage, first data byte 1: the slot of the vault's creation, the id, then the length of the whole values and the
  offset of the part, each as `u16`, then the part. Accounts: state PDA (read-only), owner (signer), staging account (writable), System. A
  part at offset 0 starts the staging again under its slot and id, whatever the account held. Another part must
  name the slot and the id of the staging and start where its last part ended. The owner funds the staging account for the whole
  values before the first part, in the same transaction. The rail stages at most 716 bytes a transaction. The owner's
  client also takes the steps of an earlier release, which staged at most 760 bytes and named no price. The program
  stages no values that would make a check state of more than 2,048 bytes: no commit would take them.
- Commit, first data byte 2, then the slot of the vault's creation, the vault's version (`u32`, as a write names it)
  and the id. Accounts: state PDA (read-only),
  owner (signer, writable), check state (writable), System for creation or the Instructions sysvar for
  an update, staging account (writable). The staging account must
  be of that slot and id and hold the whole values. The program writes them to the check state as the one instruction above writes its data, closes
  the staging account and gives its lamports to the owner. The owner funds the check state before the commit, in
  the same transaction.

The program takes both only from the owner that the vault's state names. The values that a check reads change
only by a whole write, so a wallet whose values are staged and not committed still pays nothing after its
creation. The rail reads the staging account to find the part that is due: the one after the bytes that the
account holds of exactly the installation's values, from the start when it holds none or holds other bytes.

An update to values of more than 600 stored bytes is several transactions too. The rail first prepares the
transactions that stage the parts, each as an owner step with the action `stage_params`: they move no version,
and the wallet pays on with its earlier values. The step after the last part has the action `update_params`: it
moves the vault to its next version (UpdatePolicy) and commits the staged values in one transaction. A host
prepares the update again after each `stage_params` step and records the update only for `update_params`. Only
a commit closes a staging account. Where the owner stages parts and then installs values that fit the one
instruction, the staging account stays with its deposit until the owner stages and commits again.

## Shared rules program of custom-policy wallets
A custom-policy wallet (the Custom kind) whose policy source has a rules plan does not deploy a check program of its
own. Its check program is the shared rules program of the network: `programs/check` built with the feature `rules`
(`scripts/build-sbf.sh` writes `target/deploy/allowit_rules.so`), deployed once and immutable
(`vault::RULES_DEVNET`, code SHA-256 `vault::RULES_DEVNET_SHA256`). The installation decides: a wallet whose module
digest is the shared program's code calls it; a wallet created with a program of its own keeps that program.

The shared program takes a Custom state of the vault programs that its code names (`VAULT_PROGRAMS` of
`programs/check`): on Devnet the vault program of new wallets `49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC` and the
earlier one `4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc`, whose state layout is the same. It refuses every
instruction for a state that another program owns (`InvalidAccountOwner`). Every new wallet, a Custom one too, is a
wallet of the program of new wallets; a rules wallet of the earlier program keeps working. The rail and the browser
package hold the same list (`vault::rules_vault_programs`, `rulesServe`) and make no step of a rules wallet under
another vault program: such a vault would be created and never get its values. Ledger tests run a rules wallet under
each vault program: the write of the plan and the values, payments, refusals by the plan, and the close.

Deployment state: the code of this revision is deployed on Devnet at
`D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6`, immutable (no upgrade authority), in the transaction
`3ohp4gX6F1qBiHmMPGHcihqRNX3qPpgTsVki2VTX9Vg81GHjBDHnS64WsngURqz13XbSBK975iB6bTFqKNAoAbEb` (slot 533,693,697). The
program's code on the ledger is the build of `scripts/build-sbf.sh`: `target/deploy/allowit_rules.so` of 136,600
bytes, SHA-256 `610db86c01bdbdb99cf2a1fa85f7f0396bb734fe828dd3c18ad844db93171ae6`, which is `vault::RULES_DEVNET_SHA256`
and the line of the `Vault program` workflow. `vault::RULES_DEVNET` and `RULES_PROGRAMS` of the browser package name
that address, and the test vectors are written from it. The rail still compares the code on the ledger with the
installation's module digest before it prepares a creation, a write of the values or a payment. A change to
`programs/check` or `crates/policy` is another code and a new deployment: the address, the hash, the workflow line and
this section change together.

The earlier build at `35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx` (SHA-256 `4d2301e9…20b4`,
`vault::RULES_DEVNET_EARLIER`) has wallets of its own: installations that name its code, under the earlier vault
program. The rail knows every shared rules program by its code (`vault::rules_programs`), so such an installation
calls that program at that address: its payments, pause, resume, withdrawals and close run as before. That build
writes a check state of layout 3 and takes writes without the vault's version, so the rail refuses both a new
wallet and an update of an existing wallet's values with that code. The owner can close the wallet and create a
new one with the current build. The browser package holds the same table (`RULES_CODES`,
`rulesCodeOf`): it signs a step that writes the values of a rules wallet only for the code that the review names, of
a program that takes the wallet's vault program and the writes of this revision, so a review that names the earlier
build's code authorizes no creation under the vault program of new wallets.

An interim deployment at `9hCQb3sFXYyQUijNVgDFSwoQtYs7QVMSzjmDdVciWtDy` (SHA-256 `98af0ae5…8226`, 135,840 bytes,
`vault::RULES_DEVNET_INTERIM`) holds the build of an earlier commit of this revision. Its share recovery refuses a
close whose asset is a listed share mint, so it is not the program of new wallets. Both tables hold it as a program
that takes the states of both vault programs and no write of the values: the rail and the browser package create
no wallet of it, nor of a program of the wallet's own with its code, and a close of a wallet that pins it closes
the check state with its instruction `4`.

The rules plan (`custom_plan` of the rail crate, `allowit::plan` of the on-chain binding) is a pure function of the
source: Core derives the on-chain part, and the rail reads it. A plan expresses canonical rules on the owner's params,
typed reads of params (`i128`, `u64`, `u32`, as `ctx.params[KEY].ok()`, `allowit::param(ctx, KEY)` or
`allowit::param::<T>(ctx, KEY)`), assertions of comparisons joined by `&&` and `||` over such reads, integer
literals and the request's `amount`, `amount_in`, `min_out` and `spent_units` (each an `i128`). An `if` whose
condition an assertion could take, with an empty body and no else (or an else of such branches or of an empty block),
runs nothing and adds no step: Core's derivation leaves it of a branch on a call that only the server runs, such as
the owner's decision, so a policy that asks its owner above a threshold has a plan of its checks and of the
threshold's read. Both sides of a
comparison have one type, as Rust requires. A literal needs a typed operand on the other side and must fit that
operand's type. A plan can also express a `match` on the operation, whose
arm for a transfer is the arm that Rust takes (the vault executes transfers only). The other arms add no step, but
they must still compile: a name that they use for the binding's error or `Address` type must be one that the
source's `use` of `allowit` brings into scope, or the path `allowit::...` itself. `Some(name)` takes a local address by
value (`Address` is not `Copy`): a field of the borrowed request cannot move into it, and a moved binding is not used
again. A move is kept by binding: a new `let` of the name binds a new address, but a `let` of the name inside an inner
arm ends with that arm, so the outer binding stays moved after it, and the inner binding's move does not reach the
outer one. A move in an arm that returns from `execute` on every path (a `return`, or a `match` whose every arm
returns) does not reach the code after the `match`, as Rust takes it. `execute` is declared as `fn execute(ctx: &AllowitContext) -> allowit::Result` (or `Result<()>`), with both types
brought into scope by an import of the binding (a name, a rename, or a glob of `allowit` or `allowit::prelude` that
no other import or glob may shadow) or named by their path in the binding; a type that no import resolves does not
compile and has no plan. `execute` ends with `Ok(())`. Any
other statement, a guard, an attribute, an item inside `execute`, a suffixed text, byte or character literal
(`"cap"u32`, which Rust refuses; also in a macro's tokens), more than 64 conditions in all or
a plan over 768 bytes has no plan: the wallet then takes a program of its own. Duplicate constant declarations,
two imports or items that bind one name in one namespace (which Rust refuses) and `let` patterns that name a source
or imported constant, or a value that an import of something outside the binding brings, also have no plan, as has a `let` of a variant of the prelude (`None`, `Some`, `Ok`, `Err`), which Rust resolves as
a pattern; so has a
part where a constant or an imported value is named `ctx`, which Rust would resolve as the pattern of `execute`'s
parameter. A type and a value of one name compile, so an imported type of the binding
(`use allowit::AllowitContext;`) beside a constant of that name keeps the plan; an import of something outside the
binding counts in both namespaces. A read of a param by a text key
that no values can hold (not 1 to 32 ASCII letters, digits or underscores) makes no wallet at all, including
when a constant alias or an immutable local binding names the key, directly or through borrows (`&"key"`) and
their dereference, a binding with `@` (`let key @ _ = "key";`), a part of a tuple, an array (a repeat
`["key"; N]` too, whatever constant fixes `N`), a tuple struct or a struct that a pattern destructures (`let (key,) = ("key",);`, also in `if let`, `let ... else` and `match`, and
in any alternative of a `|` pattern), a
field of such a value (`("key",).0`), an item of such an array at an index that literals and their arithmetic fix
(`["key"; 1][0 + 0]`) or, at any other index, each item (Core's portable gate already refuses an index other than
`ctx.params[key]`, as it refuses a `let` of `Some`, `Ok` or `Err`; the rail's own checks refuse them as well), a constant of such a value, the value that ends a block (with the block's own
bindings and constants, `{ let inner = "key"; inner }`, also a `const` block), either branch of an `if ... else`
(with the bindings of its `if let`, whose initializers see the names outside the `then` block, not its constants;
branches of different shapes, such as `Ok("key")` and `Err("key")`, are each followed), any arm of a `match` (with the arm's pattern bound to the matched value), the
guard of a `matches!` (with its pattern bound to the matched value), any assignment that initializes an immutable
binding declared without a value (`let key; key = "key";`, also by destructuring and in either branch; where a block's
own such binding is its value, an assignment whose value names a binding of a scope inside the block is not followed,
and a read by it makes no wallet, as one past the bound below), and the
items of an array that a `for` loop binds, however many (past 32 kinds of
items the loop body is checked once with the items merged part by part). One resolution of a key follows at most 512
parts: a read by a key past them (an item after the 511th of a long array that a loop binds, a cycle of constants)
makes no wallet either, since the check cannot tell what it holds. A value that a `break` gives a block or a loop,
and the result of a function or a closure, fix no key. Brackets after a block that ends its
statement (`if c { ... } ["key"];`) are an array of a statement of their own, as Rust parses them, and no read. A call is a tuple struct or a variant, whose
arguments are its parts, when the source declares that name as one, or when it starts with an upper-case letter and
the source declares no function of that name; any other call is a function, whose result fixes no part, so a key
that a helper only takes as an argument is not read as that key.

The translator is part of every wallet that it made a plan for. Before each payment the rail derives the plan with
the translator for the installation's rules deployment and compares the plan and values with the check state
(`check_values_ready`, `WalletConfig::payment_check_values_hold`). Wallets on the earlier Devnet rules deployment use
its original translator. The interim Devnet deployment had no release of its own, so a wallet of it pays with the
plan of the current translator or of the earlier one, also where the current translator now refuses its source.
New wallets use the current translator and its source admission checks. When a deployed translator changes,
preserve its plan bytes for existing wallets or keep that deployment's translator for payments.

Stored form of a plan, little-endian: `version u8 = 1`, `count u8`, then the steps. A step is `0` a rule (its index in
`payment_limit, lifetime_spending_limit, daily_spending_limit, daily_volume_limit, call_limit, destinations, tokens,
expires_at, operations`, a key), `1` a read (a type `0` i128, `1` u64, `2` u32, a key), `2` an assertion (a condition).
A key is `length u8` and its bytes. A condition is `0` an `i128`, `1` a param (a type, a key), `2` a request field (its
index), `3` a comparison (`<`, `<=`, `>`, `>=`, `==`, `!=` by index, then two conditions), `4` `&&` or `5` `||` (two
conditions); at most 64 conditions in all, so that the decoded plan and the values fit the program's 32 KiB heap. The
owner writes `plan length u16`, the plan and the stored values where a wallet of its own program writes the values
alone, by the same instructions. The shared program takes a write only when the plan is at most 768 bytes, the values
hold every key that the plan reads and are within Core's budget of a Custom wallet's params, and the check state is at
most 2,048 bytes (a wallet's own program takes the last two bounds too). Within one life of the wallet (one creation
slot) a write does not change the plan: a later write with another plan is refused, and only the values change, as they
do in a wallet of its own program. The plan changes only when the owner closes the check state (instruction `4`) and
writes it again, and the program closes the check state only of a paused wallet. A paused wallet pays nothing, and its
resume moves its version, so a payment that the agent and the server signed runs under the plan that they signed it
under, or not at all. A typed read of another type or range and a false assertion stop the program, as `ok`,
`param` and `assert!` of the compiled source stop it: the ledger gives the same error for both forms, and a rule's refusal is error
3001 in both. A rule answers from the request and its value alone, and no step changes either, so the program runs a
rule that an earlier step of the same rule and key passed only once: the answer is the same, and a plan that repeats
a rule on a long list (32 `operations` steps on one list of 23 custom calls with 32-character function names and
`transfer`) pays within the payment's 200,000 compute units. The steps that still run read lists under different
keys or by different rules, and all of them lie in one check state of at most 2,048 bytes.

The program frees no memory, and its heap is 32 KiB. It decodes the plan and the values once for an instruction and
checks Core's bounds of a value where the value is (`allowit::values` of `crates/policy`): Core's own `check_value`
takes every item of a list by value, which copies all that the item holds. Both forms of the program take values only
within Core's budget of a Custom wallet's params (`check_params`: at most 16,384 bytes, of 40 a key and 80 a value or
list item beside its text), which the rail (`vault::check_values`) and the browser package (`storedValues`) hold before
an owner signs; each value takes its part of the budget before it takes any heap. The budget bounds the decoded values:
an item takes 32 bytes decoded however short it is stored, and without the budget the 2,048 bytes of a check state hold
values that decode to about 30 KiB (14 lists of 64 flags, `crates/policy/tests/heap.rs`). A run of the plan takes no
heap: the rules on a list (`destinations`, `tokens`, `operations`) read the list where it is, with Core's answers. So the heaviest wallets that the heap test of
`programs/check/src/heap.rs` builds, a plan of 32 steps and 63 conditions with values filled by keys, flags, addresses
and texts in each of the 24 orders to the budget, to Core's 32 params or to a check state of 2,048 bytes, take at most
11,282 bytes of the heap at the write and 12,678 at a payment (flags first), counted on the host as the program's bump
allocator counts them; a commit of staged values copies them once more (at most 2 KiB). A ledger test pays through a
plan of 32 steps, 31 of them the rule on a list of 35 sellers that fills the check state (the program runs that rule
once), and the program refuses a plan of 33 steps at the write.

The build hook builds nothing for such a source: the wallet code is `allowit-rules-plan-v1\0` and the plan
(`custom_build::PLAN_CODE`), and its identity is the shared program's code hash. The creation deploys nothing.

Owner instruction `4` of a check program (`Vault::close_check_values`): the slot of the vault's creation (`u64`);
accounts: the vault's state, the owner (signer, writable), the check state and the staging account (writable). It
closes both accounts of that creation and returns their lamports to the owner. The program takes it only while the
vault is paused. The rail puts it right before the vault's `Close` in the close of a wallet of the shared program
(`Vault::close_step`, section "Operations"): the program reads the owner from the vault's state. Where the wallet is
not paused, the same transaction pauses it first (`SetPause` at the next version), and `Close` is then one version
later.

## Build of a check program
The check program of a Custom wallet is the crate `programs/check` with the on-chain part of the owner's policy
source in `programs/check/policy/policy.rs` and the state keys that the program keeps in `state.rs` beside it, a
constant of the keys in key order, each with whether it is daily. Core derives both from the source. The rail's
build hook (`custom_wallet_build`, `crates/allowit-solana/src/custom_build.rs`) writes the crate, the rail's
on-chain policy binding (`crates/policy`), the root manifest, the toolchain file and those two files to a
folder, at the paths that they have in this repository, with the manifests of the other workspace members and an
empty library for each, and runs `cargo build-sbf` on it in the pinned image of `scripts/build-sbf.sh`. The
image fixes the operating system, the tools and the paths, so the owner's device and the server build the same
bytes from the same source. The hook mounts no folder of the caller: it creates the container (`docker create`),
copies the folder into it at `/build` (`docker cp`), runs it (`docker start -a`), copies
`target/check/allowit_check.so` out of it, and removes it (`docker rm -f`) in every case. The Docker client streams
both copies, so a client that runs in a container and drives the Docker of its host builds as well. The hash of a check program is the SHA-256 of those bytes; an installation names it,
and the rail compares it with the program on the ledger before every payment.

The build needs Docker and the network (crates.io, GitHub and the image's registry). `ALLOWIT_DOCKER_BIN` names
the Docker binary; `SBF_TOOLS_CACHE` names a folder or a volume of the Docker host (as `docker create -v` takes it:
a path as the Docker host names it, or a volume's name) that keeps the downloaded platform tools between builds. A
build is stopped after one hour, and its refusal says so. The build refuses,
before it runs, a source over 262,144 bytes, a source whose on-chain part does not pass Core's portable gate or
holds `unsafe`, `include!`, `include_str!`, `include_bytes!` or `#[path`, and a source that keeps more than 8
state keys on chain. The five texts are matched as plain text, anywhere in the part, a name or a comment
included.

The file in the repository is a sample policy. `scripts/build-sbf.sh` builds the crate with it as
`target/deploy/authored_policy.so` for the tests.

The program decodes the values within Core's budget, as the shared program does (section "Shared rules program of
custom-policy wallets"), and then runs the compiled source, whose allocations nothing frees within the 32 KiB. The
on-chain binding's text, address and list hold their contents behind a shared count: a copy of one, which Core's
`destinations`, `tokens` and `operations` take of every item of a list, and `ok` of a whole list, takes no heap. So a
compiled source that calls such rules many times on a long list takes the heap of one call, as the rules plan of the
same source does: 31 calls of `destinations` on a list of 35 addresses of 44 characters take none, with `ok` or
without (`crates/policy/tests/heap.rs`). The heap of a source's own work beyond the canonical rules, such as a list
that it builds, is the owner's to bound.

## Params
Each value follows the type of its rule in Core: amounts and counts as i128 or u64, `expires_at` as i64,
`destinations` and `tokens` as lists of 32-byte addresses, `operations` as `*` or a list of names.

## Errors
A refusal is `ProgramError::Custom(code)` with Allowit's wallet error code and meaning, the same on every rail.
As in every Allowit wallet, a standard rule's denial collapses to `PolicyDenied`; a Core error about owner params, state,
overflow or an unsupported operation keeps its own code. A Custom check program refuses with its own error.

| Code | Name | Meaning |
| ---: | --- | --- |
| 1 | InvalidState | The state or token account is not this wallet's, or Close in the creation slot |
| 2 | InvalidParam | Invalid owner rules or params, or a param that a rule cannot decode (Core `MissingParam`, `InvalidParam`) |
| 3 | UnsupportedAsset | A mint not owned by SPL Token, without 6 decimals, or another token program |
| 4 | InvalidActor | A signer is not the owner, agent or server of the state; the three keys are not distinct |
| 5 | StaleRequest | The version, nonce or creation slot of a request differs from the state |
| 6 | Paused | The wallet is paused |
| 7 | Expired | `expires_at` has passed, or is more than 600 seconds ahead |
| 8 | InvalidAmount | An amount of zero |
| 9 | InvalidRecipient | A destination of another mint, the vault's own token account, an owner step to another owner, or a tokenized vault state of another program, layout or asset |
| 11 | Overflow | An arithmetic overflow (Core `Overflow`) |
| 14 | InsufficientFunds | The amount is above the token account's balance |
| 16 | UnsupportedOperation | An operation that the wallet does not run (Core `Unsupported`) |
| 17 | InvalidInvocation | The accounts do not fit the instruction |
| 18 | PolicyDenied | A standard rule denied the request (every other Core error), or a vault operation moved another amount, gave less than its minimum or lost more than its conversion bound |

The runtime's own errors stay as they are: `MissingRequiredSignature`, `IncorrectProgramId` (another System,
Associated Token or check program) and `InvalidInstructionData`.

## Build
`scripts/build-sbf.sh` builds the vault program, the test check program, the three Custom check fixtures of
`sbf-tests/programs/custom-policy`, the check program of a Custom wallet (`programs/check`) with its sample
policy and the shared rules program (the same crate with the feature `rules`) in the verifiable-build image
`solanafoundation/solana-verifiable-build:4.3.0`, pinned by its digest
(`sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd`, linux/amd64), with platform tools
v1.57:

```bash
scripts/build-sbf.sh   # needs Docker; writes target/deploy and prints the SHA-256 of allowit_vault.so
(cd sbf-tests && cargo test --locked --test vault -- --test-threads=1)
```

The image fixes the operating system, the tools and the paths inside the program, so every host gives the same
bytes. A build outside the image (another OS, another `cargo-build-sbf`, another path to the Cargo registry)
gives other bytes. The Mollusk tests read the programs from `SBF_OUT_DIR`, else from the `deploy` folder of
`CARGO_TARGET_DIR`, else from `target/deploy`. The `Vault program` workflow runs both commands on every pull
request, and compares the SHA-256 of `allowit_vault.so` and of `allowit_rules.so` with the code that the rail names.

## Devnet deployment
Deployed immutable (upgrade authority none) on 2026-12-08 from commit `305a5e3`, with VaultOp and RecoverShares:

| Item | Value |
| --- | --- |
| Network | `solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1` (Devnet) |
| Program ID | [`49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC`](https://explorer.solana.com/address/49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC?cluster=devnet) |
| ProgramData | `7Rogp7R8YcYZMsxpj1g5z3FRhXEhs7FaPY3gpCNuhhm` |
| Deployed in slot | 530604792, transaction [`3GbiaeLG…sexHV`](https://explorer.solana.com/tx/3GbiaeLGzh2cd9JkcS8mqdcbQyx3PFZQa3UAtQ6Mk7Z4cgDgq9GjqWBVQJnw18WQ1hyaXWwRwQM4rF7VRexsexHV?cluster=devnet) |
| ELF | 210,800 bytes, SHA-256 `23e538ce9cb13da0aadadc3cfe920196bd8f742a0349d0d566a84186791b57e1` |
| Build | `scripts/build-sbf.sh` (section "Build") in the pinned image gives these bytes; the deployed file is that build |

`solana program dump` of the program ID gives the same SHA-256. To check the deployment, run
`scripts/build-sbf.sh` on the commit and compare the printed SHA-256 with the one above. A change to the program
is a new deployment under a new program ID.

The earlier program `4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc` (2026-11-25, commit `a58bf18`, SHA-256
`4d3dd61d…ea7b`) runs transfers only; the rail no longer creates wallets of it. Its wallets keep working: a wallet
document names its program by its address, which is the state that one of the two programs derives for the owner
and the instance (the new program is tried first), and its code hash is that program's. Their payments and owner
steps are those of ABI 3 without instructions 7 and 8: the rail refuses a deposit, a redeem and a share recovery on
them before anything is signed, and their close recovers no shares. The check program of a Custom wallet, the shared
rules program too, accepts a vault state of either program.

## Operations
ABI 3 runs transfers (Execute) and, for a Simple or Standard wallet, a deposit into and a redeem from the Devnet
test vault (VaultOp), as typed operations with their own checked effects, not as a general call. A Custom wallet
and a Native wallet make transfers only: the vault program refuses a VaultOp of a Custom wallet
(`UnsupportedOperation`), since a check program reads a transfer's facts only, and the rail refuses its deposit or
redeem before anything is signed. This holds for a wallet of the shared rules program too: on Devnet the rules of a
custom-policy wallet are rules of transfers, and a rules plan keeps the transfer arm of a `match` on the operation.

The rail's deposit or redeem is one transaction that the server pays and that the agent and the server sign: the
compute budget, for a deposit the Associated Token Account program's idempotent creation of the wallet's share
account (the server funds it), VaultOp, and the memo of the operation id. The request names the tokenized vault's
state as its recipient, the assets of a deposit or the shares of a redeem as its units, and the operation with its
minimum. The server's expense bound gives the conversion bound: a deposit's assets less what its least shares
redeem for now, down to zero; a redeem's value now less its least assets, down to zero. The rail refuses a redeem
of shares that the vault cannot value. The wallet counts the conversion bound as spent and no gas, since the
server's key pays the fee.

The owner's close of a wallet of the vault program with deposit and redeem is the same transaction whatever the
ledger holds when it is prepared. For each listed vault (`networks::test_vault_states`) whose share mint differs
from the wallet's asset mint, instruction 5 of the shared rules program checks the wallet's share account at
execution. It skips a missing account or the wallet's asset account, opens the owner's share account only when
shares move, and calls RecoverShares with `shares = u64::MAX` for an existing share account. This
returns the share account's rent and recovers deposits that landed after preparation. The rail uses this
instruction after verifying the immutable program's digest. Before that deployment, it uses the existing close
with idempotent creation of both share accounts per listed vault whose share mint differs from the asset mint.
Both forms then open the owner's asset account if needed, return the wallet's asset balance through Close and
include the memo. On Devnet the rail lists the three test vaults of the
admin `FEEfPYaQ31HwrcAdoDtXg9SUVpMTbT7JotQDSkYivwuA`, in this order: `devnet-usdc`
`523htaHskBWTA2r8pY6TcA99HTr71sdGiXHQEfkkcicM`, `devnet-usdc-b` `6F2a6aqKjhDdDCwxqHdvsxz3gm1DDBF7EnGGRZqt7RJS` and
`devnet-usdc-c` `FffGEDRw6kdT4WZbWR2nDcmr7yiZPFUCK52868UwfMPD`. A ledger test closes with all three in one packet.

The close is one step for every kind (`Vault::close_step_with_recovery`; `vault.ts` of the browser package builds and
reads exactly it). The first instruction asserts the vault's creation slot, so a close signed for one creation fails
for a later creation at the same address, even when its revision matches. A Custom wallet of the new program recovers
the shares too: RecoverShares has no kind, and anyone can send
shares to the wallet's share account. A wallet of the shared rules program adds, between the owner's token account
and Close, the pause of a wallet that is not paused (`SetPause` at the next version) and the rules program's
instruction `4`, which closes the check state and the staging account of the creation slot; Close is then at the
version after the pause. With the three listed vaults and the pause, the conditional close is nine instructions
including the creation's assertion and the memo. A rules wallet of the earlier vault program has no recovery and its
close is six instructions. Ledger tests build, sign and run both.

To test recovery with the earlier immutable Devnet pair, set `EARLIER_VAULT_SO` and `EARLIER_RULES_SO` to the archived
executables and run `cargo test --locked -p allowit-solana --test vault_runtime_ledger legacy_shared_rules_vault_closes -- --ignored --exact`.
The test verifies both executable digests before running the close and checking the returned tokens and deposits.

The owner recovers the shares of another vault of the same program with a step of its own (`recover_shares`) before
the close. A share account that a close leaves behind stays the associated account of the state's address, which the
owner's key and instance id fix: the owner who creates the wallet again with the same instance id holds that account
again and recovers its shares.

Limits, before Mainnet:
- The immutable ABI 3 vault passes the ledger time to Custom checks. The signed `expires_at` stays in the vault,
  where it bounds execution. The check program supplies the earliest still-live deadline (`now + 1`) to Core, which enforces the
  owner's expiry as a ledger-time cutoff. A request whose signed deadline exceeds the owner's policy expiry can
  therefore pass on chain before that cutoff. Off-chain Core policy evaluation can compare the signed deadline
  to the policy expiry and refuse that request.
  A new vault ABI needs to pass the signed deadline to enforce that comparison on chain. For example, at ledger
  time 1,000 with a policy expiry of 1,010, a payment signed with deadline 1,030 can execute before 1,010.
- The loss bound reads the tokenized vault's own preview. The Devnet test vault prices a share at what its admin
  sets and does not hold reserves for every share, so a share that it values can still fail to redeem. A product
  vault needs a program whose preview a redeem honors, and a new deployment of this program that pins it.
- An agent needs its own RPC to confirm a deposit or redeem and report what the wallet received. A server receipt
  can match the signed minimum without proving the transaction landed or showing the actual credit.
- The vault program admits a deposit into any vault state of the pinned test vault program, while a close
  recovers the shares of the vaults that the rail lists (`networks::test_vault_states`). The rail prepares and
  signs a deposit only into a listed vault, so a wallet that only the rail serves holds no shares that its close
  leaves. A deposit that another client builds and the agent and the server sign is not held to the list on chain:
  the owner recovers the shares of another vault with its standalone step (`recover_shares`) before the close;
  shares of that vault that land after that step stay in the wallet's share account, which the owner holds again
  by creating the wallet again with the same instance id, and then recovers. A complete close reads every token
  account of the state (`getTokenAccountsByOwner`) and stops deposits while a close is pending.
- The vault program takes a deposit at the tokenized vault's posted price, whatever the vault holds of its asset:
  a vault with 100 USDC of shares and 10 USDC of reserves admits a deposit of 20 USDC at par, with no recorded
  conversion loss. The rail refuses to prepare and to sign a deposit into a vault whose reserves are less than its
  shares are worth at that price; a deposit that another client builds is not held to it on chain.
