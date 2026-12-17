//! Finalized SPL token holdings for a Native wallet or a vault.
use crate::{
    custom_plan,
    native::{MULTISIG_LEN, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM, Wallet},
    networks,
    owner::{Account, endpoint_network},
    plugin::PLUGIN,
    price::PUBLIC_DEVNET_RPC,
    rpc::Rpc,
    vault::{self, Vault, VaultState},
};
use allowit_core::{
    AllowitValue, CALL_LIMIT, DAILY_SPENDING_LIMIT, DAILY_VOLUME_LIMIT, DAY, DESTINATIONS,
    EXPIRES_AT, LIFETIME_SPENDING_LIMIT, OPERATIONS, PAYMENT_LIMIT, TOKENS,
    policy::PolicyValue,
    vendor::{kinds::STANDARD_PARAMS, plugin::RailPlugin as _},
};
use serde_json::{Value, json};
use solana_address::Address;
use std::cmp::Ordering;

pub const FUNCTION: &str = "balance";

/// Read a listed SPL mint. The host supplies the RPC and may bind the network.
/// A policy passes a portable list of holder address and asset symbol (or mint address).
/// Its result is a portable list of holder, mint, available units, total units, decimals,
/// observed Unix seconds and source. The CLI uses named JSON fields for the same observation.
pub fn balance(args: &Value, facts: &Value) -> Result<Value, String> {
    let requested = args["network"].as_str();
    let network = facts["network"]
        .as_str()
        .or(requested)
        .ok_or("A balance observation needs `network`")?;
    if requested.is_some_and(|asked| asked != network) {
        return Err("A balance observation is for the network of its policy".into());
    }
    let portable = args.get("List").is_some();
    let (holder, asset) = if portable {
        let invalid = "A balance observation needs a portable list of holder address and asset";
        let PolicyValue(AllowitValue::List(fields)) =
            serde_json::from_value(args.clone()).map_err(|_| invalid)?
        else {
            return Err(invalid.into());
        };
        let [AllowitValue::Addr(holder), asset] = fields.as_slice() else {
            return Err(invalid.into());
        };
        let asset = match asset {
            AllowitValue::Str(symbol) => symbol.as_str(),
            AllowitValue::Addr(mint) => mint.as_str(),
            _ => return Err(invalid.into()),
        };
        (holder.as_str().to_owned(), asset.to_owned())
    } else {
        let holder = args["holder"]
            .as_str()
            .ok_or("A balance observation needs `holder`")?;
        let asset = args["asset"]
            .as_str()
            .ok_or("A balance observation needs `asset`")?;
        (holder.to_owned(), asset.to_owned())
    };
    networks::network(network).map_err(|error| error.to_string())?;
    let endpoint = facts["rpc"].as_str().unwrap_or(PUBLIC_DEVNET_RPC);
    let rpc = Rpc(PLUGIN
        .connect(network, endpoint)
        .map_err(|e| e.to_string())?);
    let observation = observe(&rpc, network, &holder, &asset)?;
    if portable {
        serde_json::to_value(PolicyValue(AllowitValue::List(
            vec![
                AllowitValue::Addr(allowit_core::Address::new(observation.holder.to_string())),
                AllowitValue::Addr(allowit_core::Address::new(observation.mint.to_owned())),
                AllowitValue::Int(observation.balance.into()),
                AllowitValue::Int(observation.total.into()),
                AllowitValue::Int(observation.decimals.into()),
                AllowitValue::Int(observation.observed_at.into()),
                AllowitValue::Str(observation.source().into()),
            ]
            .into(),
        )))
        .map_err(|error| error.to_string())
    } else {
        Ok(observation.json())
    }
}

struct Observation {
    holder: Address,
    mint: &'static str,
    balance: u64,
    total: u64,
    decimals: u8,
    observed_at: u64,
    slot: u64,
}

impl Observation {
    fn source(&self) -> String {
        format!("Solana finalized slot {}", self.slot)
    }

    fn json(&self) -> Value {
        json!({
            "holder": self.holder.to_string(),
            "asset": self.mint,
            "balance": self.balance.to_string(),
            "total": self.total.to_string(),
            "decimals": self.decimals,
            "observedAt": self.observed_at,
            "source": self.source(),
        })
    }
}

fn observe(rpc: &Rpc, network: &str, holder: &str, asset: &str) -> Result<Observation, String> {
    let holder: Address = holder
        .parse()
        .map_err(|_| "The balance holder must be a Solana address")?;
    let token = networks::tokens(network)
        .iter()
        .find(|token| {
            token
                .issuer
                .is_some_and(|mint| asset == mint || asset == token.code)
        })
        .ok_or("A balance observation needs a listed Solana SPL asset")?;
    let mint_text = token.issuer.expect("a listed SPL mint");
    let mint = mint_text.parse().expect("a listed Solana address");
    endpoint_network(rpc, network).map_err(|e| e.to_string())?;
    let ata = vault::associated_token_account(&holder, &mint);
    let (mut slot, accounts) = rpc
        .accounts_of_one_bank(&[holder, ata])
        .map_err(|e| e.to_string())?;
    let account = accounts[0]
        .as_ref()
        .ok_or("The balance holder has no finalized account")?;
    let (mut balance, total, standard_state, custom_rules) = if account.owner == TOKEN_PROGRAM {
        let data = token_data(Some(account), &mint, None)?;
        let total = units_at(data, 64);
        let active_delegate = if data[108] == 1 {
            delegate(data)?
        } else {
            None
        };
        let (total, allowance) = match active_delegate {
            Some(address) if total > 0 && units_at(data, 121) > 0 => {
                // Read the delegation and token balance together. A paused wallet keeps its
                // allowance on an address without a multisig, to restore it on resume.
                let (bank, accounts) = rpc
                    .accounts_of_one_bank(&[holder, address])
                    .map_err(|e| e.to_string())?;
                let data = token_data(accounts[0].as_ref(), &mint, None)?;
                if bank < slot || delegate(data)? != Some(address) {
                    return Err(
                        "The Native delegation changed during the balance read. Read again.".into(),
                    );
                }
                slot = bank;
                let total = units_at(data, 64);
                let allowance = accounts[1]
                    .as_ref()
                    .filter(|account| is_native_delegate(account, &holder, &mint, data, &address))
                    .map_or(0, |_| units_at(data, 121));
                (total, allowance)
            }
            _ => (total, 0),
        };
        // A payment leaves the last base unit of the allowance, so that the wallet keeps naming
        // its server (`Runtime::revalidate`, `Wallet::payment_keeping_delegate`). That unit is not
        // available to spend.
        (total.min(allowance.saturating_sub(1)), total, None, None)
    } else {
        let programs = vault::programs(network).map_err(|e| e.to_string())?;
        if !programs
            .iter()
            .any(|(program, _)| *program == account.owner)
        {
            return Err(
                "The balance holder is neither a token account nor an Allowit vault".into(),
            );
        }
        let program = account.owner;
        // The vault state, its holding and whether that is frozen, from one bank's accounts.
        let vault_parts =
            |accounts: &[Option<Account>]| -> Result<(VaultState, u64, bool), String> {
                let account = accounts[0]
                    .as_ref()
                    .filter(|account| account.owner == program)
                    .ok_or("The vault changed during the balance read. Read again.")?;
                let state = VaultState::decode(&account.data).map_err(|e| e.to_string())?;
                let vault = Vault {
                    program,
                    owner: state.owner.into(),
                    instance: state.instance_id,
                    mint,
                    rules: None,
                };
                if state.mint != mint.to_bytes() || vault.state_and_bump() != (holder, state.bump) {
                    return Err(
                        "The balance holder differs from the vault state or its mint".into(),
                    );
                }
                let data = token_data(accounts[1].as_ref(), &mint, Some(&holder))?;
                let frozen = data[108] == 2;
                Ok((state, units_at(data, 64), frozen))
            };
        let (mut state, mut total, mut frozen) = vault_parts(&accounts)?;
        // A Custom vault pays only once its check state holds the owner's values for this
        // creation of the vault: read the check state with the vault, in one bank.
        let mut values_held = true;
        let mut custom_rules = None;
        if state.kind == vault::CUSTOM {
            let check_program = Address::new_from_array(state.check_program);
            let check = vault::check_state_address(&holder, &check_program);
            let (bank, again) = rpc
                .accounts_of_one_bank(&[holder, ata, check])
                .map_err(|e| e.to_string())?;
            let (latest, latest_total, latest_frozen) = vault_parts(&again)?;
            if bank < slot
                || latest.kind != state.kind
                || latest.check_program != state.check_program
                || latest.created_slot != state.created_slot
            {
                return Err("The vault changed during the balance read. Read again.".into());
            }
            slot = bank;
            (state, total, frozen) = (latest, latest_total, latest_frozen);
            let held = again[2]
                .as_ref()
                .filter(|account| account.owner == check_program)
                .and_then(|account| vault::check_state_parts(&account.data, &holder))
                .filter(|held| held.created_slot == state.created_slot);
            values_held = held.is_some();
            // A wallet of a shared rules deployment runs the plan that its check state holds
            // before the values: its rules cap what the vault pays out, as a Standard vault's
            // rules do. A plan or values that the program cannot read pay nothing.
            if let Some(held) = held
                && vault::is_rules_program(network, &check_program)
            {
                custom_rules = Some((custom_plan_of(held.values), state.figures.clone()));
            }
        }
        // A Standard vault that may deposit into the tokenized vaults that its destinations
        // list: read their share prices with the vault and its holding, in one bank, so that
        // the figure describes one finalized slot.
        let mut tokenized = None;
        if state.kind == vault::STANDARD
            && standard_operations(&state).1
            && vault::runs_vault_ops(&program)
            && let Some(keys) = listed_destinations(&state)
                .filter(|keys| !keys.is_empty())
                .cloned()
        {
            if keys.len() > MAX_LISTED {
                return Err("The vault lists more destinations than one read holds".into());
            }
            let mut addresses = vec![holder, ata];
            addresses.extend(keys.iter().map(|key| Address::new_from_array(*key)));
            let (bank, again) = rpc
                .accounts_of_one_bank(&addresses)
                .map_err(|e| e.to_string())?;
            let (latest, latest_total, latest_frozen) = vault_parts(&again[..2])?;
            if bank < slot
                || latest.kind != state.kind
                || latest.created_slot != state.created_slot
                || listed_destinations(&latest) != Some(&keys)
            {
                return Err("The vault changed during the balance read. Read again.".into());
            }
            slot = bank;
            (state, total, frozen) = (latest, latest_total, latest_frozen);
            let listed = tokenized_vaults(&addresses[2..], &again[2..], &mint);
            // A deposit mints shares, and SPL Token refuses a mint past 64 bits of supply: read
            // the share mints with the listed tokenized vaults, the vault and its holding, in
            // one bank.
            let mut found: Vec<((u64, u64), u64)> = Vec::new();
            if !listed.is_empty() {
                if listed.len() > MAX_LISTED / 2 {
                    return Err("The vault lists more tokenized vaults than one read holds".into());
                }
                let mut addresses = vec![holder, ata];
                addresses.extend(listed.iter().map(|(state, _)| *state));
                addresses.extend(listed.iter().map(|(_, share_mint)| *share_mint));
                let (bank, again) = rpc
                    .accounts_of_one_bank(&addresses)
                    .map_err(|e| e.to_string())?;
                let (latest, latest_total, latest_frozen) = vault_parts(&again[..2])?;
                if bank < slot
                    || latest.kind != state.kind
                    || latest.created_slot != state.created_slot
                    || listed_destinations(&latest) != Some(&keys)
                {
                    return Err("The vault changed during the balance read. Read again.".into());
                }
                slot = bank;
                (state, total, frozen) = (latest, latest_total, latest_frozen);
                let count = listed.len();
                let states = &addresses[2..2 + count];
                for (at, (address, account)) in states.iter().zip(&again[2..2 + count]).enumerate()
                {
                    let Some(account) = account
                        .as_ref()
                        .filter(|account| account.owner == vault::TOKENIZED_VAULT_PROGRAM)
                    else {
                        continue;
                    };
                    let Ok(tokenized) =
                        crate::price::TestVault::decode(address, &account.owner, &account.data)
                    else {
                        continue;
                    };
                    // A vault whose share mint reads no supply mints nothing: no deposit goes.
                    let Some(supply) =
                        crate::price::share_supply(again[2 + count + at].as_ref(), address).filter(
                            |_| {
                                tokenized.asset_mint == mint && tokenized.share_mint == listed[at].1
                            },
                        )
                    else {
                        continue;
                    };
                    let price = (tokenized.share_price, tokenized.one_share());
                    let most = supply_cap(price, supply);
                    match found.iter_mut().find(|(known, _)| *known == price) {
                        Some((_, was)) => *was = (*was).max(most),
                        None => found.push((price, most)),
                    }
                }
            }
            tokenized = Some(found);
        }
        let available = if state.paused || frozen || !values_held {
            0
        } else {
            total
        };
        (
            available,
            total,
            (state.kind == vault::STANDARD).then_some((state, tokenized)),
            custom_rules,
        )
    };
    let observed_at = rpc
        .block_time(slot)
        .map_err(|e| e.to_string())?
        .ok_or("The RPC did not date the finalized balance observation")?;
    if let Some((state, tokenized)) = standard_state {
        let daily_remaining =
            |limit: i128, used| daily_left(limit, used, state.figures.day, observed_at);
        let (mut transfers, deposits) = standard_operations(&state);
        // ABI 3 refuses a transfer to the vault's own token account, whose owner is the vault's
        // state: a list of destinations that names no other recipient refuses every transfer.
        if listed_destinations(&state)
            .is_some_and(|keys| keys.iter().all(|key| *key == holder.to_bytes()))
        {
            transfers = false;
        }
        // The tokenized vaults that a deposit may go to, each with its share price, the share
        // units of one share and the most that its share mint lets deposits move
        // ([`supply_cap`]): those that its destinations list, read with the vault, or without
        // a list any vault of the mint, and anyone may open one at par, with no shares yet,
        // whose deposits lose nothing (one share for one unit). An empty list refuses every
        // operation, which the rules below count.
        let deposit_vaults = if deposits
            && vault::runs_vault_ops(&account.owner)
            && lossless_deposit_fits(&state, observed_at)
        {
            tokenized.unwrap_or_else(|| vec![((1, 1), u64::MAX)])
        } else {
            Vec::new()
        };
        let deposits = !deposit_vaults.is_empty();
        if !transfers && !deposits {
            balance = 0;
        }
        // The calls left, the largest payment and what the spending limits leave: together
        // with the holding they cap what the vault moves.
        let mut calls_left = None::<u64>;
        let mut largest = None::<u64>;
        let mut room = u64::MAX;
        for (&rule, param) in state.rules.iter().zip(&state.params) {
            let remaining = match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
                (Some(PAYMENT_LIMIT), vault::Param::Amount(limit)) if *limit <= 0 => 0,
                (Some(PAYMENT_LIMIT), vault::Param::Amount(limit)) => {
                    let limit = u64::try_from(*limit).unwrap_or(u64::MAX);
                    largest = Some(largest.map_or(limit, |was| was.min(limit)));
                    continue;
                }
                (Some(LIFETIME_SPENDING_LIMIT), vault::Param::Amount(limit)) => {
                    let left = limit.saturating_sub(state.figures.spent).max(0);
                    room = room.min(u64::try_from(left).unwrap_or(u64::MAX));
                    continue;
                }
                (Some(DAILY_SPENDING_LIMIT), vault::Param::Amount(limit)) => {
                    let left = daily_remaining(*limit, state.figures.day_spent).max(0);
                    room = room.min(u64::try_from(left).unwrap_or(u64::MAX));
                    continue;
                }
                (Some(DAILY_VOLUME_LIMIT), vault::Param::Amount(limit)) => {
                    daily_remaining(*limit, state.figures.day_total)
                }
                (Some(CALL_LIMIT), vault::Param::Count(limit)) => {
                    let left = limit.saturating_sub(state.figures.calls);
                    calls_left = Some(calls_left.map_or(left, |was| was.min(left)));
                    continue;
                }
                (Some(EXPIRES_AT), vault::Param::Expiry(end))
                    if i128::from(*end) <= i128::from(observed_at) =>
                {
                    0
                }
                // Every operation names a destination: an empty list refuses them all.
                (Some(DESTINATIONS), vault::Param::Addresses(keys)) if keys.is_empty() => 0,
                // Every operation of the vault moves its own mint: a list without it refuses
                // them all.
                (Some(TOKENS), vault::Param::Addresses(keys))
                    if !keys.contains(&mint.to_bytes()) =>
                {
                    0
                }
                _ => continue,
            };
            balance = balance.min(u64::try_from(remaining.max(0)).unwrap_or(u64::MAX));
        }
        if deposits {
            // A deposit charges its conversion loss to the spending limits, as ABI 3 runs it.
            balance = supply_reach(
                &deposit_vaults,
                transfers,
                largest,
                calls_left,
                balance,
                room,
            );
        } else {
            // A transfer charges its amount to the spending limits.
            balance = balance.min(room);
        }
        if let Some(calls) = calls_left {
            // Each call moves at most the payment limit, and nothing once the calls are used.
            let most = largest.map_or(if calls == 0 { 0 } else { u64::MAX }, |limit| {
                calls.saturating_mul(limit)
            });
            balance = balance.min(most);
        }
    }
    if let Some((rules, figures)) = custom_rules {
        balance = match rules {
            Some((steps, values)) => {
                let remaining =
                    custom_remaining(&steps, &values, &figures, observed_at, &mint, &holder);
                let calls = custom_calls_left(&steps, &values, &figures);
                custom_payable(&steps, &values, balance.min(remaining), calls)
            }
            None => 0,
        };
    }
    Ok(Observation {
        holder,
        mint: mint_text,
        balance,
        total,
        decimals: token.decimals,
        observed_at,
        slot,
    })
}

/// What a daily limit `limit` leaves of the day of `observed_at` after `used` on the stored
/// day `stored`.
fn daily_left(limit: i128, used: i128, stored: u64, observed_at: u64) -> i128 {
    match stored.cmp(&(observed_at / DAY)) {
        Ordering::Less => limit,
        Ordering::Equal => limit.saturating_sub(used),
        // Core refuses transfers when the stored day is ahead of the clock.
        Ordering::Greater => 0,
    }
}

/// Whether a deposit at the vault's own price, which charges nothing to the spending limits,
/// passes the lifetime and daily spending limits of the Standard vault `state` at
/// `observed_at`: Core asks `spent + loss <= limit` of each, so a deposit passes only while the
/// recorded spending fits the limit, which the owner may have lowered below it. A daily limit
/// refuses every operation while the stored day is ahead of the clock.
fn lossless_deposit_fits(state: &VaultState, observed_at: u64) -> bool {
    let today = observed_at / DAY;
    state.rules.iter().zip(&state.params).all(|(&rule, param)| {
        match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
            (Some(LIFETIME_SPENDING_LIMIT), vault::Param::Amount(limit)) => {
                *limit >= 0 && state.figures.spent <= *limit
            }
            (Some(DAILY_SPENDING_LIMIT), vault::Param::Amount(limit)) => {
                let used = if state.figures.day == today {
                    state.figures.day_spent
                } else {
                    0
                };
                *limit >= 0 && state.figures.day <= today && used <= *limit
            }
            _ => true,
        }
    })
}

/// Whether the Standard vault `state` makes transfers and whether it deposits into a tokenized
/// vault, where its program runs vault operations. Without a list of operations it runs both.
fn standard_operations(state: &VaultState) -> (bool, bool) {
    state
        .rules
        .iter()
        .zip(&state.params)
        .find_map(
            |(&rule, param)| match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
                (Some(OPERATIONS), vault::Param::Operations(vault::Operations::Names(names))) => {
                    let named = |op: &str| names.iter().any(|name| name == op);
                    Some((named("transfer"), named("deposit")))
                }
                _ => None,
            },
        )
        .unwrap_or((true, true))
}

/// The destinations that the Standard vault `state` lists, or `None` without the rule.
fn listed_destinations(state: &VaultState) -> Option<&Vec<[u8; 32]>> {
    state
        .rules
        .iter()
        .zip(&state.params)
        .find_map(
            |(&rule, param)| match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
                (Some(DESTINATIONS), vault::Param::Addresses(keys)) => Some(keys),
                _ => None,
            },
        )
}

/// The most destinations that the balance read takes in one bank with the vault and its token
/// account: the RPC reads at most 100 accounts at once.
const MAX_LISTED: usize = 98;

/// The tokenized vaults among the listed destinations `keys`, whose `accounts` one bank holds,
/// that a deposit of the mint `mint` may go to, each as its state and its share mint: a
/// deposit names the state of the tokenized vault as its recipient, so a list admits the
/// states that it lists of tokenized vaults of the approved program for that mint.
fn tokenized_vaults(
    keys: &[Address],
    accounts: &[Option<Account>],
    mint: &Address,
) -> Vec<(Address, Address)> {
    let mut found = Vec::new();
    for (address, account) in keys.iter().zip(accounts) {
        let Some(account) = account
            .as_ref()
            .filter(|account| account.owner == vault::TOKENIZED_VAULT_PROGRAM)
        else {
            continue;
        };
        if let Ok(tokenized) =
            crate::price::TestVault::decode(address, &account.owner, &account.data)
            && tokenized.asset_mint == *mint
            && !found.contains(&(*address, tokenized.share_mint))
        {
            found.push((*address, tokenized.share_mint));
        }
    }
    found
}

/// The shares that a deposit of `amount` mints into a tokenized vault of share price `price`
/// and `share` share units in one share, and the loss of the deposit against what those shares
/// redeem for: both rounded down, as the tokenized vault computes them. The vault program
/// asks at least one share of each deposit.
fn deposit_loss((price, share): (u64, u64), amount: u64) -> (u128, u64) {
    let shares = u128::from(amount) * u128::from(share) / u128::from(price);
    let value = shares * u128::from(price) / u128::from(share);
    (
        shares,
        amount - u64::try_from(value).unwrap_or(amount).min(amount),
    )
}

/// The least amount whose deposit into the tokenized vault `vault` the vault program runs: ABI 3
/// asks the deposit to mint a share and its redemption preview to succeed, and the approved
/// vault refuses a redemption of nothing. So the shares must redeem for at least one unit:
/// `s >= ceil(share / price)` of them, which the amounts from `ceil(s price / share)` up mint.
/// Each larger amount mints at least as many shares.
fn least_deposit((price, share): (u64, u64)) -> u64 {
    let (price, share) = (u128::from(price), u128::from(share));
    let shares = share.div_ceil(price).max(1);
    u64::try_from((shares * price).div_ceil(share)).unwrap_or(u64::MAX)
}

/// The largest amount whose deposit into the tokenized vault `vault` the approved vault
/// converts: it mints `floor(amount share / price)` shares and refuses a count that does not fit
/// 64 bits, so the amount is below `2^64 price / share`.
fn most_deposit(vault: (u64, u64)) -> u64 {
    supply_cap(vault, 0)
}

/// The most that deposits into the tokenized vault `vault`, whose share mint holds `supply`
/// share units, move together: SPL Token refuses a mint that takes the supply past 64 bits, so
/// the deposits mint at most `2^64 - 1 - supply` shares. Deposits of `amount` in all mint at
/// most `floor(amount share / price)` of them, each rounded down, so the amount is below
/// `(2^64 - supply) price / share`.
fn supply_cap((price, share): (u64, u64), supply: u64) -> u64 {
    let bound = (u128::from(u64::MAX - supply) + 1) * u128::from(price);
    u64::try_from((bound - 1) / u128::from(share)).unwrap_or(u64::MAX)
}

/// The most that a Standard vault moves of `cap` as [`deposit_reach`] counts it, where each of
/// the tokenized vaults `vaults` takes deposits of at most its [`supply_cap`] in all. For each
/// level of the holding, from the least cap of a vault below `cap` up to `cap`, the vaults
/// whose caps reach the level take deposits of at most the level in all, which no vault's cap
/// stops: the figure is the most of these, less than the vault may move where deposits into
/// vaults of different caps mix, never more.
fn supply_reach(
    vaults: &[((u64, u64), u64)],
    transfers: bool,
    largest: Option<u64>,
    calls: Option<u64>,
    cap: u64,
    room: u64,
) -> u64 {
    let mut levels: Vec<u64> = vaults
        .iter()
        .map(|&(_, most)| most.min(cap))
        .chain([cap])
        .collect();
    levels.sort_unstable();
    levels.dedup();
    levels
        .into_iter()
        .map(|level| {
            let open: Vec<(u64, u64)> = vaults
                .iter()
                .filter(|&&(_, most)| most >= level)
                .map(|&(vault, _)| vault)
                .collect();
            if open.is_empty() && !transfers {
                0
            } else {
                deposit_reach(&open, transfers, largest, calls, level, room)
            }
        })
        .max()
        .unwrap_or(0)
}

/// The least amount whose deposit into the tokenized vault `vault` loses nothing: every
/// lossless deposit is a multiple of it (`price / gcd(price, share)`).
fn lossless_unit((price, share): (u64, u64)) -> u64 {
    let (mut a, mut b) = (price, share);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    price / a
}

/// The largest amount of at most `most` whose deposit into the tokenized vault `vault` mints
/// shares that redeem for at least one unit ([`least_deposit`]) and loses at most `loss`, or
/// `None`. The amounts that mint `s` shares run from
/// `ceil(s price / share)` up, and each loses its excess over `floor(s price / share)`, what the
/// shares redeem for: so the amount is `most` where its loss fits, else, within the shares that
/// `most` mints, `floor(s price / share) + loss` where that still mints them, else (where no
/// loss is allowed) the largest lossless amount, a multiple of the vault's [`lossless_unit`].
fn deposit_within(vault: (u64, u64), most: u64, loss: u64) -> Option<u64> {
    let (price, share) = (u128::from(vault.0), u128::from(vault.1));
    let shares = u128::from(most) * share / price;
    let value = u64::try_from(shares * price / share).expect("at most `most`");
    if value == 0 {
        return None;
    }
    if most - value <= loss {
        return Some(most);
    }
    if u128::from(value) + u128::from(loss) >= (shares * price).div_ceil(share) {
        return Some(value + loss);
    }
    let unit = lossless_unit(vault);
    let lossless = most / unit * unit;
    (lossless > 0).then_some(lossless)
}

/// How many counts of equal deposits that lose some units [`deposit_reach`] tries in a row,
/// from one payment on.
const LOSSY_COUNTS: u64 = 256;

/// The most of `cap` that at most `calls` deposits that lose nothing move, each into one of the
/// tokenized vaults whose lossless units and largest payments are `units`, and the payments that
/// the sum takes. A payment into a vault of unit `u` and largest payment `top` moves a multiple
/// of `u` up to `j u`, with `j = top / u`: so `m` units of it take `ceil(m / j)` payments, and payments into
/// several vaults add up. The search tries the counts of units of each vault, the vaults whose
/// largest payment moves the most first, and stops at `cap`; past its budget of steps the figure
/// is the most that it found, which the deposits do move.
fn lossless_reach(units: &[(u64, u64)], cap: u64, calls: u64) -> (u64, u64) {
    // Each vault's unit and the units of its largest payment, the largest payments first.
    let mut vaults: Vec<(u64, u64)> = units
        .iter()
        .filter(|(unit, top)| (1..=*top).contains(unit))
        .map(|&(unit, top)| (unit, top / unit))
        .collect();
    vaults.sort_by(|a, b| {
        (u128::from(b.0) * u128::from(b.1))
            .cmp(&(u128::from(a.0) * u128::from(a.1)))
            .then(b.cmp(a))
    });
    vaults.dedup();
    struct Free<'v> {
        vaults: &'v [(u64, u64)],
        cap: u64,
        /// The most moved and, as a negative count, the fewest payments that take it.
        best: (u64, i128),
        steps: u32,
    }
    impl Free<'_> {
        fn run(&mut self, at: usize, room: u64, calls: u64, moved: u64, used: u64) {
            self.best = self.best.max((moved, -i128::from(used)));
            if room == 0 || calls == 0 || at == self.vaults.len() || self.best.0 == self.cap {
                return;
            }
            self.steps += 1;
            if self.steps > SEARCH_STEPS {
                return;
            }
            let (unit, per) = self.vaults[at];
            // The vaults from `at` on add at most the largest payment for each call left.
            let bound = calls.saturating_mul(unit * per).min(room);
            if moved + bound < self.best.0 {
                return;
            }
            let most = (room / unit).min(calls.saturating_mul(per));
            // The last vault adds the most with as many units as fit.
            let least = if at + 1 == self.vaults.len() { most } else { 0 };
            for count in (least..=most).rev() {
                let payments = count.div_ceil(per);
                self.run(
                    at + 1,
                    room - count * unit,
                    calls - payments,
                    moved + count * unit,
                    used + payments,
                );
                if self.best.0 == self.cap || self.steps > SEARCH_STEPS {
                    return;
                }
            }
        }
    }
    let mut search = Free {
        vaults: &vaults,
        cap,
        best: (0, 0),
        steps: 0,
    };
    search.run(0, cap, calls, 0, 0);
    let (free, used) = search.best;
    (free, u64::try_from(-used).expect("a count of payments"))
}

/// The most that a Standard vault that deposits into one of the tokenized vaults `vaults`, and
/// makes transfers where `transfers`, moves of `cap`, the holding within its other limits, with
/// each payment at most `largest`, at most `calls` payments, and `room` left of its spending
/// limits (`u64::MAX` without one). ABI 3 charges a transfer's amount and a deposit's
/// conversion loss to the spending limits, and a deposit mints shares that redeem for at least
/// one unit ([`least_deposit`]) and of at most [`most_deposit`], which each vault's payments
/// stay within.
///
/// Without a spending limit a deposit moves any amount from its least one, so the payments
/// take their amounts from those ranges ([`most_moved`]). With one, the deposits that lose
/// nothing (the multiples of each vault's [`lossless_unit`]) move what they reach for free
/// ([`lossless_reach`] under a call limit); the room then pays for transfers, which move any
/// amount it holds, or for payments of what the free deposits leave: transfers, or deposits
/// into one vault whose losses the room pays, equal ones and a last one of what they leave
/// ([`lossy_deposits`]), for the first [`LOSSY_COUNTS`] counts of payments, the fewest payments
/// of the largest amount that cover what is left and the most payments that the calls, the room
/// and what is left allow. The same counts of transfers or lossy deposits are also tried first,
/// with the lossless deposits that the calls and the holding left by them make. A sum that
/// lossy payments of more than two amounts make up together is not counted: the figure is then
/// less than the vault may move, never more.
fn deposit_reach(
    vaults: &[(u64, u64)],
    transfers: bool,
    largest: Option<u64>,
    calls: Option<u64>,
    cap: u64,
    room: u64,
) -> u64 {
    let top = largest.unwrap_or(u64::MAX).min(cap);
    if top == 0 || calls == Some(0) {
        return 0;
    }
    let call_count = calls.unwrap_or(u64::MAX);
    if room == u64::MAX {
        let ranges: Vec<(u64, u64)> = if transfers {
            vec![(1, top)]
        } else {
            vaults
                .iter()
                .filter_map(|&vault| {
                    // The least and the most amount that the vault program deposits.
                    let least = least_deposit(vault);
                    let most = top.min(most_deposit(vault));
                    (least <= most).then_some((least, most))
                })
                .collect()
        };
        return most_moved(&ranges, cap, call_count);
    }
    // The free deposits: what they move, and the payments that it takes.
    let units: Vec<(u64, u64)> = vaults
        .iter()
        .map(|&vault| (lossless_unit(vault), top.min(most_deposit(vault))))
        .filter(|(unit, top)| unit <= top)
        .collect();
    let (free, used) = match calls {
        None if units.is_empty() => (0, 0),
        None => {
            let points: Vec<(u64, u64)> = units.iter().map(|&(unit, _)| (unit, unit)).collect();
            (most_moved(&points, cap, u64::MAX), 0)
        }
        Some(calls) => lossless_reach(&units, cap, calls),
    };
    let mut best = free;
    if transfers {
        best = best.max(cap.min(room).min(call_count.saturating_mul(top)));
    }
    let left = cap - free;
    let calls_after = call_count - used;
    if room > 0 && left > 0 && calls_after > 0 {
        // Transfers of what the free deposits leave, as far as the room pays them.
        let mut extra = if transfers {
            left.min(room).min(calls_after.saturating_mul(top))
        } else {
            0
        };
        // Deposits into one vault that lose some units, as many as the room pays.
        for &vault in vaults {
            let least = least_deposit(vault);
            let top = top.min(most_deposit(vault));
            let most = calls_after.min(room).min(left / least);
            let counts = (1..=most.min(LOSSY_COUNTS)).chain([left.div_ceil(top), most]);
            for count in counts.filter(|count| (1..=most).contains(count)) {
                extra = extra.max(lossy_deposits(vault, top, left, room, count));
            }
        }
        best = best.max(free + extra);
    }
    // Payments that lose some units first, and deposits that lose nothing with the calls and the
    // holding that those leave: a lossless deposit that takes a call leaves less to a payment
    // whose loss the room pays, and the mix may move more than either alone.
    let free_of = |cap: u64, calls_left: u64| -> u64 {
        match calls {
            _ if units.is_empty() => 0,
            None => {
                let points: Vec<(u64, u64)> = units.iter().map(|&(unit, _)| (unit, unit)).collect();
                most_moved(&points, cap, u64::MAX)
            }
            Some(_) => lossless_reach(&units, cap, calls_left).0,
        }
    };
    let counts = |most: u64, top: u64| {
        (1..=most.min(LOSSY_COUNTS))
            .chain([cap.div_ceil(top), most])
            .filter(move |count| (1..=most).contains(count))
    };
    if transfers && room > 0 {
        // Transfers move any amount up to the payment limit: `count` of them move what the room
        // pays, after the lossless deposits that the other calls make.
        for count in counts(call_count, top) {
            let moved = room.min(count.saturating_mul(top));
            best = best.max(cap.min(free_of(cap, call_count - count).saturating_add(moved)));
        }
    }
    for &vault in vaults {
        let least = least_deposit(vault);
        let top = top.min(most_deposit(vault));
        for count in counts(call_count.min(cap / least), top) {
            let lossy = lossy_deposits(vault, top, cap, room, count);
            if lossy > 0 {
                best = best.max(lossy + free_of(cap - lossy, call_count - count));
            }
        }
    }
    best
}

/// The most losses of each of the equal deposits that [`lossy_deposits`] tries in a row, from
/// none on.
const LOSS_LEVELS: u64 = 64;

/// The most of `left` that `count` deposits into the tokenized vault `vault` move, each at most
/// `top`, whose losses together fit `room`: ABI 3 charges each deposit's loss to the spending
/// limits, so the deposits may differ. `count - 1` of them are equal, each of the largest amount
/// that loses at most a given loss ([`deposit_within`]), up to an equal share of `left`, or of
/// what leaves the least deposit to the last one; the last takes the largest amount of what is
/// left that the rest of the room pays. The losses of the equal ones tried are the first
/// [`LOSS_LEVELS`] from none, an equal share of the room for all `count` deposits, and the most
/// that the room pays for each of them: a deposit that loses less leaves more of the room to the
/// last one, which may then move what is left whole. Nothing where no deposit fits.
fn lossy_deposits(vault: (u64, u64), top: u64, left: u64, room: u64, count: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let rest = count - 1;
    let each = room / rest.max(1);
    let mut best = 0;
    let shares = [
        top.min(left / count),
        top.min(left.saturating_sub(least_deposit(vault)) / rest.max(1)),
    ];
    let levels = (0..=each.min(LOSS_LEVELS)).chain([room / count, each]);
    for (most, per) in shares
        .into_iter()
        .flat_map(|most| levels.clone().map(move |per| (most, per)))
    {
        let (moved, loss) = if rest == 0 {
            (0, 0)
        } else {
            let Some(amount) = deposit_within(vault, most, per) else {
                continue;
            };
            let loss = deposit_loss(vault, amount).1;
            (rest * amount, rest * loss)
        };
        if moved > left || loss > room {
            continue;
        }
        let last = deposit_within(vault, top.min(left - moved), room - loss).unwrap_or(0);
        best = best.max(moved + last);
    }
    best
}

/// The rules plan and the owner's values of the values blob `blob` of a wallet of a shared
/// rules deployment, or `None` where the program reads neither.
fn custom_plan_of(
    blob: &[u8],
) -> Option<(
    Vec<custom_plan::Step>,
    std::collections::BTreeMap<String, PolicyValue>,
)> {
    let steps = custom_plan::decode(custom_plan::stored_plan(blob)?)?;
    let values = vault::read_check_values(custom_plan::stored_values(blob)?).ok()?;
    Some((steps, values))
}

/// The most that a Custom vault whose shared rules plan is `steps` pays out of its holding on
/// the owner's `values`, its `figures` and the clock `observed_at`, as far as its rules and reads
/// say: a rule or a read that refuses every transfer leaves nothing. The assertions depend on
/// the amount of the payment: [`custom_payable`] reads them. The vault executes transfers of its
/// own mint only, and never to its own token account, whose owner is its state `holder`.
fn custom_remaining(
    steps: &[custom_plan::Step],
    values: &std::collections::BTreeMap<String, PolicyValue>,
    figures: &vault::Figures,
    observed_at: u64,
    mint: &Address,
    holder: &Address,
) -> u64 {
    use custom_plan::{Step, Type};
    let mut left = u64::MAX;
    for step in steps {
        let remaining = match step {
            Step::Rule { rule, key } => {
                let Some(PolicyValue(value)) = values.get(key) else {
                    return 0;
                };
                // Core's rule decodes its value first: one of another type or range refuses
                // every operation.
                let mut canonical = allowit_core::AllowitMap::new();
                canonical.insert((*rule).into(), value.clone());
                if allowit_core::check_params(&canonical, allowit_core::AllowitTier::Standard)
                    .is_err()
                {
                    return 0;
                }
                match (*rule, value) {
                    (PAYMENT_LIMIT, AllowitValue::Int(limit)) if *limit <= 0 => 0,
                    (LIFETIME_SPENDING_LIMIT, AllowitValue::Int(limit)) => {
                        limit.saturating_sub(figures.spent)
                    }
                    (DAILY_SPENDING_LIMIT, AllowitValue::Int(limit)) => {
                        daily_left(*limit, figures.day_spent, figures.day, observed_at)
                    }
                    (DAILY_VOLUME_LIMIT, AllowitValue::Int(limit)) => {
                        daily_left(*limit, figures.day_total, figures.day, observed_at)
                    }
                    (CALL_LIMIT, AllowitValue::Int(limit))
                        if i128::from(figures.calls) >= *limit =>
                    {
                        0
                    }
                    (EXPIRES_AT, AllowitValue::Int(end)) if *end <= i128::from(observed_at) => 0,
                    // The rail pays a destination at its token account of the mint, and ABI 3
                    // refuses a transfer to the vault's own: a list that names no other
                    // recipient than the vault's state refuses every transfer.
                    (DESTINATIONS, AllowitValue::List(items))
                        if items.as_slice().iter().all(|item| {
                            matches!(item, AllowitValue::Addr(address)
                                if address.as_str() == holder.to_string())
                        }) =>
                    {
                        0
                    }
                    (TOKENS, AllowitValue::List(items))
                        if !items.as_slice().iter().any(|item| {
                            matches!(item, AllowitValue::Addr(token)
                                if token.as_str() == mint.to_string())
                        }) =>
                    {
                        0
                    }
                    (OPERATIONS, AllowitValue::List(items))
                        if !items.as_slice().iter().any(|item| {
                            matches!(item, AllowitValue::Str(name) if name.as_str() == "transfer")
                        }) =>
                    {
                        0
                    }
                    _ => continue,
                }
            }
            // A read stops every payment that runs it where its type cannot hold the value.
            Step::Read { ty, key } => match values.get(key) {
                Some(PolicyValue(AllowitValue::Int(value)))
                    if match ty {
                        Type::I128 => true,
                        Type::U64 => u64::try_from(*value).is_ok(),
                        Type::U32 => u32::try_from(*value).is_ok(),
                    } =>
                {
                    continue;
                }
                _ => 0,
            },
            Step::Assert(_) => continue,
        };
        left = left.min(u64::try_from(remaining.max(0)).unwrap_or(u64::MAX));
    }
    left
}

/// The most of `cap` that at most `calls` payments under the assertions of the shared rules plan
/// `steps` move, on the owner's `values`. The check program runs a transfer of `a` units with the
/// request's `amount`, `amount_in` and `spent_units` of `a` and `min_out` of 0, and an assertion
/// compares only integers, params and these fields: whether it passes changes only at the
/// integers that it compares with. So the amounts from 1 to `cap` that every assertion passes
/// are ranges, and payments may take their amounts from any of them ([`most_moved`]). The figure
/// is nothing when no amount up to `cap` passes, as when an assertion asks more than the vault
/// holds, or when an assertion reads a value that its type cannot hold. The program runs the
/// rules on the same transfer: a positive payment limit refuses every amount above it, so no
/// payment moves more than the lowest one.
fn custom_payable(
    steps: &[custom_plan::Step],
    values: &std::collections::BTreeMap<String, PolicyValue>,
    cap: u64,
    calls: u64,
) -> u64 {
    use custom_plan::{Cond, Step, Type};

    enum Seen {
        Int(i128),
        Truth(bool),
    }
    // The value of `cond` for a transfer of `amount`, as the check program evaluates it; `None`
    // where the run stops.
    fn eval(
        cond: &Cond,
        values: &std::collections::BTreeMap<String, PolicyValue>,
        amount: i128,
    ) -> Option<Seen> {
        Some(match cond {
            Cond::Int(value) => Seen::Int(*value),
            Cond::Param(ty, key) => match values.get(key) {
                Some(PolicyValue(AllowitValue::Int(value)))
                    if match ty {
                        Type::I128 => true,
                        Type::U64 => u64::try_from(*value).is_ok(),
                        Type::U32 => u32::try_from(*value).is_ok(),
                    } =>
                {
                    Seen::Int(*value)
                }
                _ => return None,
            },
            Cond::Field(field) => Seen::Int(if *field == "min_out" { 0 } else { amount }),
            Cond::Compare(op, left, right) => {
                let (Seen::Int(left), Seen::Int(right)) =
                    (eval(left, values, amount)?, eval(right, values, amount)?)
                else {
                    return None;
                };
                Seen::Truth(match *op {
                    "<" => left < right,
                    "<=" => left <= right,
                    ">" => left > right,
                    ">=" => left >= right,
                    "==" => left == right,
                    _ => left != right,
                })
            }
            Cond::And(left, right) | Cond::Or(left, right) => {
                let and = matches!(cond, Cond::And(..));
                let Seen::Truth(first) = eval(left, values, amount)? else {
                    return None;
                };
                if first != and {
                    return Some(Seen::Truth(first));
                }
                let Seen::Truth(second) = eval(right, values, amount)? else {
                    return None;
                };
                Seen::Truth(second)
            }
        })
    }
    // The integers that a condition compares the amount with.
    fn integers(
        cond: &Cond,
        values: &std::collections::BTreeMap<String, PolicyValue>,
        out: &mut Vec<i128>,
    ) {
        match cond {
            Cond::Int(value) => out.push(*value),
            Cond::Param(_, key) => {
                if let Some(PolicyValue(AllowitValue::Int(value))) = values.get(key) {
                    out.push(*value);
                }
            }
            Cond::Field(_) => {}
            Cond::Compare(_, left, right) | Cond::And(left, right) | Cond::Or(left, right) => {
                integers(left, values, out);
                integers(right, values, out);
            }
        }
    }

    let asserts: Vec<&Cond> = steps
        .iter()
        .filter_map(|step| match step {
            Step::Assert(cond) => Some(cond),
            _ => None,
        })
        .collect();
    if cap == 0 || calls == 0 {
        return 0;
    }
    // The largest amount of one payment: the lowest positive payment limit, within `cap`.
    // [`custom_remaining`] leaves nothing where a payment limit is not positive.
    let top = steps
        .iter()
        .filter_map(|step| match step {
            Step::Rule { rule, key } if *rule == PAYMENT_LIMIT => match values.get(key) {
                Some(PolicyValue(AllowitValue::Int(limit))) if *limit > 0 => {
                    Some(u64::try_from(*limit).unwrap_or(u64::MAX))
                }
                _ => None,
            },
            _ => None,
        })
        .fold(cap, u64::min);
    let passes = |amount: u64| {
        asserts.iter().all(|cond| {
            matches!(
                eval(cond, values, i128::from(amount)),
                Some(Seen::Truth(true))
            )
        })
    };
    // The amounts where a comparison may change: each integer and the one after it, within
    // 1 to `top`. Between two of them every assertion passes or fails alike.
    let mut found = Vec::new();
    for cond in &asserts {
        integers(cond, values, &mut found);
    }
    let mut points = vec![1, top];
    for value in found {
        for point in [value, value.saturating_add(1)] {
            if let Ok(point) = u64::try_from(point)
                && (1..=top).contains(&point)
            {
                points.push(point);
            }
        }
    }
    points.sort_unstable();
    points.dedup();
    // The ranges of amounts that pass: each from its first amount to its last.
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (at, &low) in points.iter().enumerate() {
        let high = points.get(at + 1).map_or(top, |next| next - 1);
        if !passes(low) {
            continue;
        }
        match ranges.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(low) => *last = high,
            _ => ranges.push((low, high)),
        }
    }
    most_moved(&ranges, cap, calls)
}

/// The most of `cap` that at most `calls` payments move, each of an amount of one of `ranges`,
/// each a range of amounts from its first to its last, the payments together at most `cap`.
/// Payments of `n_k` amounts of each range `(l_k, h_k)` move any whole sum from `Σ n_k l_k` to
/// `Σ n_k h_k`: so the figure is `cap` where counts that `cap` holds (`Σ n_k l_k <= cap`) reach it,
/// and otherwise the largest `Σ n_k h_k` of such counts. The search takes the ranges that move
/// the most for their least amount first and stops at `cap`. Where it exceeds its budget of
/// steps and the calls do not bind (each payment moves at least the least amount `m`, so at
/// most `cap / m` payments fit), [`most_moved_by_residues`] gives the exact figure for an `m` of
/// at most [`MAX_RESIDUES`]; otherwise [`most_moved_by_counts`] tries the counts of payments
/// from the most down, which gives it where it reaches `cap` or tries every count. Otherwise
/// the figure is the most that the searches found, which payments do move. Where the calls do
/// not bind, a range whose every amount two payments of the other ranges move together adds
/// no sum, and the search leaves it out ([`without_sums`]): two ranges left take their exact
/// figure, and three where the counts of the one of the largest least amount are at most
/// [`MAX_THREE_COUNTS`] ([`three_ranges_most`]).
fn most_moved(ranges: &[(u64, u64)], cap: u64, calls: u64) -> u64 {
    moved(ranges, cap, calls, true)
}

/// [`most_moved`], which tries [`most_moved_by_counts`] where `by_counts`: its own searches
/// do not, so that their work stays bounded.
fn moved(ranges: &[(u64, u64)], cap: u64, calls: u64, by_counts: bool) -> u64 {
    // Each range's least and largest amount, the ranges that move the most per unit first.
    let mut items: Vec<(u128, u128)> = ranges
        .iter()
        .filter(|(low, _)| *low >= 1 && *low <= cap)
        .map(|&(low, high)| (u128::from(low), u128::from(high)))
        .collect();
    let least = items.iter().map(|item| item.0).min().unwrap_or(1);
    if u128::from(calls) >= u128::from(cap) / least {
        items = without_sums(items);
    }
    items.sort_by(|a, b| (b.1 * a.0).cmp(&(a.1 * b.0)).then(b.1.cmp(&a.1)));
    let cap = u128::from(cap);
    struct Search<'i> {
        items: &'i [(u128, u128)],
        cap: u128,
        best: u128,
        steps: u32,
    }
    impl Search<'_> {
        fn run(&mut self, at: usize, room: u128, calls: u128, moved: u128) {
            self.best = self.best.max(moved.min(self.cap));
            if self.best >= self.cap || calls == 0 || at == self.items.len() {
                return;
            }
            self.steps += 1;
            if self.steps > SEARCH_STEPS {
                return;
            }
            // What the ranges from `at` on can still add: the most per unit of the first of
            // them over the room left, and the largest amount for each call left.
            let rest = &self.items[at..];
            let per_unit = room * rest[0].1 / rest[0].0;
            let per_call = calls * rest.iter().map(|item| item.1).max().unwrap_or(0);
            if moved + per_unit.min(per_call) <= self.best {
                return;
            }
            // The last two ranges take their exact figure.
            if rest.len() <= 2
                && let Some(most) = two_ranges_most(rest, room, calls)
            {
                self.best = self.best.max((moved + most).min(self.cap));
                return;
            }
            let (low, high) = self.items[at];
            let most = (room / low).min(calls);
            // The last range adds the most with as many payments as fit.
            let least = if at + 1 == self.items.len() { most } else { 0 };
            for count in (least..=most).rev() {
                self.run(
                    at + 1,
                    room - count * low,
                    calls - count,
                    moved + count * high,
                );
                if self.best >= self.cap || self.steps > SEARCH_STEPS {
                    return;
                }
            }
        }
    }
    let mut search = Search {
        items: &items,
        cap,
        best: 0,
        steps: 0,
    };
    search.run(0, cap, u128::from(calls), 0);
    let found = u64::try_from(search.best).unwrap_or(u64::MAX);
    if search.steps <= SEARCH_STEPS || search.best >= search.cap {
        return found;
    }
    // Three ranges take their exact figure where the counts of one of them stay few.
    if by_counts
        && items.len() == 3
        && let Some(most) = three_ranges_most(&items, cap, u128::from(calls))
    {
        return u64::try_from(most.min(cap)).unwrap_or(u64::MAX).max(found);
    }
    let cap = u64::try_from(cap).unwrap_or(u64::MAX);
    let least = items.iter().map(|item| item.0).min().unwrap_or(0);
    match u64::try_from(least) {
        Ok(least) if (1..=MAX_RESIDUES).contains(&least) && calls >= cap / least => {
            let ranges: Vec<(u64, u64)> = items
                .iter()
                .map(|&(low, high)| (low as u64, high as u64))
                .collect();
            most_moved_by_residues(&ranges, cap, least).max(found)
        }
        _ if by_counts => {
            let ranges: Vec<(u64, u64)> = items
                .iter()
                .map(|&(low, high)| (low as u64, high as u64))
                .collect();
            most_moved_by_counts(&ranges, cap, calls)
                .map_or(found, |(counted, _)| counted.max(found))
        }
        _ => found,
    }
}

/// The ranges `items` without each one whose every amount two payments of the others move
/// together: the amounts of two ranges `(a, b)` and `(c, d)` make up every sum from `a + c` to
/// `b + d`. A payment of such a range is two payments of the others, which move the same: where
/// the calls do not bind, the sums that the payments move are the same without it. The ranges
/// are tried from the largest least amount down, which only ranges of smaller least amounts
/// make up, so that each one left out is made up of ranges that stay.
fn without_sums(mut items: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    items.sort_unstable();
    items.dedup();
    let mut at = items.len();
    while at > 0 {
        at -= 1;
        let (low, high) = items[at];
        let others: Vec<(u128, u128)> = items
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != at)
            .map(|(_, item)| *item)
            .collect();
        let made = others
            .iter()
            .any(|a| others.iter().any(|b| a.0 + b.0 <= low && high <= a.1 + b.1));
        if made {
            items.remove(at);
        }
    }
    items
}

/// The largest `h_1 n_1 + h_2 n_2` (or `h_1 n_1` for one range) over the counts of payments
/// of the one or two `ranges` `(l_k, h_k)` with `l_1 n_1 + l_2 n_2 <= room` and
/// `n_1 + n_2 <= calls`, or `None` where a figure exceeds what the arithmetic holds. With
/// `x = n_2` the best `n_1` is `min(calls - x, floor((room - l_2 x) / l_1))`; the calls bind on
/// an interval of `x` at one end, where the figure is linear in `x`, and elsewhere it is
/// `h_2 x + h_1 floor((room - l_2 x) / l_1)`, whose largest value [`max_linear_floor`] finds.
fn two_ranges_most(ranges: &[(u128, u128)], room: u128, calls: u128) -> Option<u128> {
    let int = |value: u128| i128::try_from(value).ok();
    let (room, calls) = (int(room)?, int(calls)?);
    let (l1, h1) = (int(ranges[0].0)?, int(ranges[0].1)?);
    let Some(&(l2, h2)) = ranges.get(1) else {
        return u128::try_from(calls.min(room / l1).checked_mul(h1)?).ok();
    };
    let (l2, h2) = (int(l2)?, int(h2)?);
    // More calls than payments of the least amount fit change nothing.
    let calls = calls.min(room / l1.min(l2));
    let last = calls.min(room / l2);
    // The calls bind where `room + (l_1 - l_2) x >= calls l_1`: from `bound` on, or up to it.
    let need = calls.checked_mul(l1)?.checked_sub(room)?;
    let (bind_from, bind_to) = match l1.cmp(&l2) {
        Ordering::Equal if need <= 0 => (0, last),
        Ordering::Equal => (1, 0),
        Ordering::Greater => ((need.max(0) + (l1 - l2) - 1) / (l1 - l2), last),
        Ordering::Less => (0, if need > 0 { -1 } else { (-need) / (l2 - l1) }),
    };
    let (bind_from, bind_to) = (bind_from.max(0), bind_to.min(last));
    let mut best = 0_i128;
    if bind_from <= bind_to {
        for x in [bind_from, bind_to] {
            best = best.max(h2.checked_mul(x)?.checked_add(h1.checked_mul(calls - x)?)?);
        }
    }
    // Where the room binds: the interval of `x` in `[0, last]` outside `[bind_from, bind_to]`.
    let free = if bind_from > bind_to {
        Some((0, last))
    } else if bind_from > 0 {
        Some((0, bind_from - 1))
    } else if bind_to < last {
        Some((bind_to + 1, last))
    } else {
        None
    };
    if let Some((low, high)) = free.filter(|(low, high)| low <= high) {
        // `x = high - y`: `room - l_2 x = (room - l_2 high) + l_2 y`.
        let offset = room.checked_sub(l2.checked_mul(high)?)?;
        let most = max_linear_floor(high - low + 1, l1, -h2, h1, l2, offset)?;
        best = best.max(most.checked_add(h2.checked_mul(high)?)?);
    }
    u128::try_from(best).ok()
}

/// The most counts of payments of one range that [`three_ranges_most`] tries.
const MAX_THREE_COUNTS: u128 = 1 << 20;

/// The largest `Σ n_k h_k` over the counts of payments of the three `ranges` `(l_k, h_k)` with
/// `Σ n_k l_k <= room` and `Σ n_k <= calls`, at least `room` where some counts reach it, or
/// `None` where the range of the largest least amount takes more than [`MAX_THREE_COUNTS`]
/// counts or a figure exceeds what the arithmetic holds. For each count of that range, from
/// none on, the other two take their exact figure in what is left ([`two_ranges_most`]).
fn three_ranges_most(ranges: &[(u128, u128)], room: u128, calls: u128) -> Option<u128> {
    let at = (0..ranges.len()).max_by_key(|&k| ranges[k].0)?;
    let (low, high) = ranges[at];
    let rest: Vec<(u128, u128)> = ranges
        .iter()
        .enumerate()
        .filter(|(k, _)| *k != at)
        .map(|(_, range)| *range)
        .collect();
    if ranges.len() != 3 || low == 0 || rest.iter().any(|range| range.0 == 0) {
        return None;
    }
    let most = (room / low).min(calls);
    if most >= MAX_THREE_COUNTS {
        return None;
    }
    let mut best = 0;
    for count in 0..=most {
        let other = two_ranges_most(&rest, room - count * low, calls - count)?;
        best = best.max(count.checked_mul(high)?.checked_add(other)?);
        if best >= room {
            break;
        }
    }
    Some(best)
}

/// The largest `a x + b floor((c x + d) / m)` over the whole `x` from 0 below `n`, for `n` and
/// `m` positive and `c`, `d` not negative, or `None` where a figure exceeds an `i128`. With
/// `y(x) = floor((c x + d) / m)`, which grows by at most one at a time once `c < m`, the figure
/// is largest at an end where `a` and `b` agree in sign; otherwise at the first `x` of a value
/// of `y` (where `a < 0`) or the last (where `b < 0`), whose figures are again of this form with
/// `m` and `c` swapped: the arguments shrink as in Euclid's algorithm.
fn max_linear_floor(n: i128, m: i128, a: i128, b: i128, c: i128, d: i128) -> Option<i128> {
    let (mut a, mut c, mut d) = (a, c, d);
    let mut base = 0_i128;
    if c >= m {
        a = a.checked_add(b.checked_mul(c / m)?)?;
        c %= m;
    }
    if d >= m {
        base = b.checked_mul(d / m)?;
        d %= m;
    }
    let last = n - 1;
    let top = c.checked_mul(last)?.checked_add(d)? / m;
    let end = a.checked_mul(last)?.checked_add(b.checked_mul(top)?)?;
    let most = if top == 0 || (a >= 0) == (b >= 0) || a == 0 || b == 0 {
        end.max(0)
    } else if b > 0 {
        // The first `x` of each value `t = j + 1` of `y`: `ceil((t m - d) / c)`.
        let rest = max_linear_floor(top, c, b, a, m, m - d + c - 1)?.checked_add(b)?;
        rest.max(0)
    } else {
        // The last `x` of each value `t` of `y` below `top`: `floor(((t + 1) m - d - 1) / c)`.
        max_linear_floor(top, c, b, a, m, m - d - 1)?.max(end)
    };
    base.checked_add(most)
}

/// The most counts of payments that [`most_moved_by_counts`] tries.
const MAX_COUNTS: u64 = 256;

/// The largest sum of at most `cap` that at most `calls` payments move, each of an amount of
/// one of `ranges` (each with its least amount at most `cap`), as far as the counts of payments
/// that it tries reach, with whether it reached `cap` or tried every count; `None` without a
/// range. With
/// `l` the least amount of a range and `h` the largest, `n` payments that all take `h` move
/// `n h`, the most for `n`, while `n h` fits `cap`. A larger `n`, up to `cap / l`, moves `n l` and
/// what at most `n` payments add on top of it, each of an amount of a range less `l` (the
/// payment of `l` adds nothing): the search of [`most_moved`] over those smaller amounts, within
/// `cap - n l`. The counts go from the most down and stop at `cap`, after at most
/// [`MAX_COUNTS`] of them.
fn most_moved_by_counts(ranges: &[(u64, u64)], cap: u64, calls: u64) -> Option<(u64, bool)> {
    let least = ranges.iter().map(|range| range.0).min()?;
    let top = ranges.iter().map(|range| range.1).max()?.min(cap);
    let most = (cap / least).min(calls);
    let all_top = (cap / top).min(most);
    let added: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|&(low, high)| {
            let high = high.min(cap) - least;
            let low = (low - least).max(1);
            (low <= high).then_some((low, high))
        })
        .collect();
    let mut best = all_top * top;
    for (tried, count) in (all_top + 1..=most).rev().enumerate() {
        if best == cap {
            break;
        }
        if tried as u64 == MAX_COUNTS {
            return Some((best, false));
        }
        let base = count * least;
        let more = moved(&added, cap - base, count, false);
        best = best.max(base + more);
    }
    Some((best, true))
}

/// The budget of steps of the search of [`most_moved`].
const SEARCH_STEPS: u32 = 200_000;

/// The largest least amount for which [`most_moved_by_residues`] runs: its tables take a few
/// bytes for each residue.
const MAX_RESIDUES: u64 = 1 << 20;

/// The largest sum of at most `cap` that any number of payments move, each of an amount of one
/// of `ranges`, all within `cap`, where `m` is the least amount of a range. A sum that payments
/// move stays one with another payment of `m`, so the sums of each residue modulo `m` are those
/// from the least of them on: a shortest path over the residues finds that least sum (a payment
/// of a range `(l, h)` moves from a residue to the `h - l + 1` residues after `l`, at a cost of its
/// amount), and the figure is the largest sum up to `cap` that its residue reaches.
fn most_moved_by_residues(ranges: &[(u64, u64)], cap: u64, m: u64) -> u64 {
    use std::{cmp::Reverse, collections::BinaryHeap};
    let size = usize::try_from(m).expect("at most MAX_RESIDUES");
    // The least sum of each residue, `u64::MAX` while unknown, and for each residue the next one
    // from it on whose least sum is unknown (`size` for none).
    let mut least = vec![u64::MAX; size];
    let mut next: Vec<u32> = (0..=u32::try_from(size).expect("at most MAX_RESIDUES")).collect();
    fn unknown_from(next: &mut [u32], at: usize) -> usize {
        let mut root = at;
        while next[root] as usize != root {
            root = next[root] as usize;
        }
        let mut walk = at;
        while next[walk] as usize != root {
            let step = next[walk] as usize;
            next[walk] = root as u32;
            walk = step;
        }
        root
    }
    // Runs of candidate sums: `(sum, residue, count)` offers `sum + i` to `residue + i` for each
    // `i` below `count`, within the residues up to `m`.
    let mut runs: BinaryHeap<Reverse<(u64, u64, u64)>> = BinaryHeap::new();
    let offer = |runs: &mut BinaryHeap<Reverse<(u64, u64, u64)>>, sum: u64, count: u64| {
        if sum > cap {
            return;
        }
        let residue = sum % m;
        let first = count.min(m - residue);
        runs.push(Reverse((sum, residue, first)));
        if count > first {
            runs.push(Reverse((sum.saturating_add(first), 0, count - first)));
        }
    };
    let expand = |runs: &mut BinaryHeap<Reverse<(u64, u64, u64)>>, from: u64| {
        for &(low, high) in ranges {
            if let Some(sum) = from.checked_add(low) {
                offer(runs, sum, (high - low).saturating_add(1).min(m));
            }
        }
    };
    least[0] = 0;
    next[0] = 1;
    expand(&mut runs, 0);
    while let Some(Reverse((sum, residue, count))) = runs.pop() {
        if sum > cap {
            break;
        }
        let at = unknown_from(&mut next, residue as usize) as u64;
        if at >= residue + count {
            continue;
        }
        if at > residue {
            // The run's first residues are known: offer the rest from the first unknown one.
            runs.push(Reverse((
                sum.saturating_add(at - residue),
                at,
                count - (at - residue),
            )));
            continue;
        }
        least[at as usize] = sum;
        next[at as usize] = at as u32 + 1;
        expand(&mut runs, sum);
        if count > 1 {
            runs.push(Reverse((sum.saturating_add(1), at + 1, count - 1)));
        }
    }
    // The largest sum up to `cap` whose residue's least sum is at most that sum.
    (cap.saturating_sub(m - 1)..=cap)
        .rev()
        .find(|sum| least[(sum % m) as usize] <= *sum)
        .unwrap_or(0)
}

/// The calls that the rules of the shared rules plan `steps` leave on the owner's `values` and
/// the vault's `figures`: the least of each call limit less the calls made, or no bound.
fn custom_calls_left(
    steps: &[custom_plan::Step],
    values: &std::collections::BTreeMap<String, PolicyValue>,
    figures: &vault::Figures,
) -> u64 {
    steps
        .iter()
        .filter_map(|step| match step {
            custom_plan::Step::Rule { rule, key } if *rule == CALL_LIMIT => match values.get(key) {
                Some(PolicyValue(AllowitValue::Int(limit))) => Some(
                    u64::try_from(limit.saturating_sub(i128::from(figures.calls)).max(0))
                        .unwrap_or(u64::MAX),
                ),
                _ => Some(0),
            },
            _ => None,
        })
        .min()
        .unwrap_or(u64::MAX)
}

fn token_data<'a>(
    account: Option<&'a Account>,
    mint: &Address,
    vault_owner: Option<&Address>,
) -> Result<&'a [u8], String> {
    account
        .filter(|account| {
            account.owner == TOKEN_PROGRAM
                && account.data.len() == TOKEN_ACCOUNT_LEN as usize
                && &account.data[..32] == mint.as_ref()
                // A frozen account still holds tokens.
                && matches!(account.data[108], 1 | 2)
                && vault_owner.is_none_or(|owner| &account.data[32..64] == owner.as_ref())
        })
        .map(|account| account.data.as_slice())
        .ok_or_else(|| "The holder has no initialized token account of the requested mint".into())
}

fn delegate(data: &[u8]) -> Result<Option<Address>, String> {
    match data[72..76] {
        [0, 0, 0, 0] => Ok(None),
        [1, 0, 0, 0] => Ok(Some(key_at(data, 76))),
        _ => Err("The Native token account has an unreadable delegate".into()),
    }
}

fn is_native_delegate(
    account: &Account,
    holder: &Address,
    mint: &Address,
    token: &[u8],
    delegate: &Address,
) -> bool {
    if account.owner != TOKEN_PROGRAM || account.data.len() != MULTISIG_LEN as usize {
        return false;
    }
    let wallet = Wallet {
        owner: key_at(token, 32),
        mint: *mint,
        agent: key_at(&account.data, 3),
        server: key_at(&account.data, 35),
    };
    wallet.is_delegate(&account.data)
        && wallet.is_token_account(token)
        && wallet.delegate() == *delegate
        && wallet.token_account() == *holder
}

fn key_at(data: &[u8], offset: usize) -> Address {
    Address::new_from_array(
        data[offset..offset + 32]
            .try_into()
            .expect("validated layout"),
    )
}

fn units_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        data[offset..offset + 8]
            .try_into()
            .expect("validated layout"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEVNET, USDC_DEVNET, packets::tests::key};
    use allowit_core::vendor::{
        error::Result as RailResult,
        runtime::{Signer, Transport},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    type Exchange = (&'static str, Value, Value);
    const OBSERVED_AT: u64 = 1_800_000_000;
    struct FakeRpc(Mutex<VecDeque<Exchange>>);

    impl Transport for FakeRpc {
        fn call(&self, method: &str, params: Value) -> RailResult<Value> {
            let (wanted, args, reply) = self.0.lock().unwrap().pop_front().unwrap();
            assert_eq!(method, wanted);
            assert_eq!(params, args);
            Ok(reply)
        }
    }

    fn bank(slot: u64, holder: Address, other: Address, accounts: [Value; 2]) -> Exchange {
        (
            "getMultipleAccounts",
            json!([[holder.to_string(), other.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
            json!({"context": {"slot": slot}, "value": accounts}),
        )
    }

    fn account(owner: Address, data: &[u8]) -> Value {
        json!({"owner": owner.to_string(), "lamports": 1, "data": [STANDARD.encode(data), "base64"]})
    }

    fn token(owner: Address, balance: u64) -> Vec<u8> {
        let mut data = vec![0; TOKEN_ACCOUNT_LEN as usize];
        let mint: Address = USDC_DEVNET.parse().unwrap();
        data[..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(owner.as_ref());
        data[64..72].copy_from_slice(&balance.to_le_bytes());
        data[108] = 1;
        data
    }

    thread_local! {
        /// The read of the accounts that a Standard vault's destinations list, for a deposit:
        /// the vault test helpers read them again with the vault and its token account, in one
        /// bank, whose slot the observation reports.
        static AFTER: std::cell::RefCell<Vec<Exchange>> = const { std::cell::RefCell::new(Vec::new()) };
        /// Whether the vault is paused in the bank of that read.
        static PAUSED_AFTER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn read(holder: Address, banks: impl IntoIterator<Item = Exchange>, slot: u64) -> Value {
        let genesis = (
            "getGenesisHash",
            json!([]),
            json!(DEVNET.trim_start_matches("solana:")),
        );
        let after = AFTER.take();
        let slot = after.last().map_or(slot, |(_, _, reply)| {
            reply["context"]["slot"].as_u64().unwrap()
        });
        let time = ("getBlockTime", json!([slot]), json!(OBSERVED_AT));
        let exchanges = std::iter::once(genesis)
            .chain(banks)
            .chain(after)
            .chain([time])
            .collect();
        let rpc = Arc::new(FakeRpc(Mutex::new(exchanges)));
        let observed = observe(&Rpc(rpc.clone()), DEVNET, &holder.to_string(), USDC_DEVNET)
            .unwrap()
            .json();
        assert!(rpc.0.lock().unwrap().is_empty());
        assert_eq!(observed["decimals"], 6);
        assert_eq!(observed["observedAt"], OBSERVED_AT);
        assert_eq!(observed["source"], format!("Solana finalized slot {slot}"));
        observed
    }

    #[test]
    fn native_balance_is_bounded_by_the_active_allowance() {
        let wallet = Wallet {
            owner: key(1).identity().parse().unwrap(),
            agent: key(2).identity().parse().unwrap(),
            server: key(3).identity().parse().unwrap(),
            mint: USDC_DEVNET.parse().unwrap(),
        };
        let holder = wallet.token_account();
        let ata = vault::associated_token_account(&holder, &wallet.mint);
        let mut multisig = vec![0; MULTISIG_LEN as usize];
        multisig[..3].copy_from_slice(&[2, 2, 1]);
        multisig[3..35].copy_from_slice(wallet.agent.as_ref());
        multisig[35..67].copy_from_slice(wallet.server.as_ref());
        // A payment leaves the last base unit of the allowance, so the balance does not count it.
        let active = || account(TOKEN_PROGRAM, &multisig);
        for (delegate, held, allowance, expected) in [
            (wallet.delegate(), active(), 2_000_000_u64, "1999999"),
            (wallet.delegate(), active(), 4_000_000, "3999999"),
            (wallet.delegate(), active(), 5_000_000, "4000000"),
            (wallet.delegate(), active(), 1, "0"),
            (wallet.paused_delegate(), Value::Null, 2_000_000, "0"),
        ] {
            let mut data = token(wallet.owner, 3_000_000);
            data[72..76].copy_from_slice(&1_u32.to_le_bytes());
            data[76..108].copy_from_slice(delegate.as_ref());
            data[121..129].copy_from_slice(&allowance.to_le_bytes());
            let first = account(TOKEN_PROGRAM, &data);
            data[64..72].copy_from_slice(&4_000_000_u64.to_le_bytes());
            let latest = account(TOKEN_PROGRAM, &data);
            let observed = read(
                holder,
                [
                    bank(10, holder, ata, [first, Value::Null]),
                    bank(12, holder, delegate, [latest, held]),
                ],
                12,
            );
            assert_eq!(observed["balance"], expected, "allowance {allowance}");
            assert_eq!(observed["total"], "4000000");
        }
    }

    #[test]
    fn frozen_native_balance_reports_total_and_zero_available() {
        let wallet = Wallet {
            owner: key(1).identity().parse().unwrap(),
            agent: key(2).identity().parse().unwrap(),
            server: key(3).identity().parse().unwrap(),
            mint: USDC_DEVNET.parse().unwrap(),
        };
        let holder = wallet.token_account();
        let ata = vault::associated_token_account(&holder, &wallet.mint);
        let delegate = wallet.delegate();
        let mut data = token(wallet.owner, 3_000_000);
        data[72..76].copy_from_slice(&1_u32.to_le_bytes());
        data[76..108].copy_from_slice(delegate.as_ref());
        data[121..129].copy_from_slice(&2_000_000_u64.to_le_bytes());
        let active = account(TOKEN_PROGRAM, &data);
        data[108] = 2;
        let frozen = account(TOKEN_PROGRAM, &data);
        let observed = read(holder, [bank(10, holder, ata, [frozen, Value::Null])], 10);
        assert_eq!(observed["balance"], "0");
        assert_eq!(observed["total"], "3000000");

        data[64..72].copy_from_slice(&4_000_000_u64.to_le_bytes());
        let mut multisig = vec![0; MULTISIG_LEN as usize];
        multisig[..3].copy_from_slice(&[2, 2, 1]);
        multisig[3..35].copy_from_slice(wallet.agent.as_ref());
        multisig[35..67].copy_from_slice(wallet.server.as_ref());
        let observed = read(
            holder,
            [
                bank(10, holder, ata, [active, Value::Null]),
                bank(
                    12,
                    holder,
                    delegate,
                    [
                        account(TOKEN_PROGRAM, &data),
                        account(TOKEN_PROGRAM, &multisig),
                    ],
                ),
            ],
            12,
        );
        assert_eq!(observed["balance"], "0");
        assert_eq!(observed["total"], "4000000");
    }

    #[test]
    fn solana_balance_observation_round_trips_through_the_policy_host() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
        };

        let wallet = Wallet {
            owner: key(1).identity().parse().unwrap(),
            agent: key(2).identity().parse().unwrap(),
            server: key(3).identity().parse().unwrap(),
            mint: USDC_DEVNET.parse().unwrap(),
        };
        let holder = wallet.token_account();
        let delegate = wallet.delegate();
        let ata = vault::associated_token_account(&holder, &wallet.mint);
        let mut data = token(wallet.owner, 3_000_000);
        data[72..76].copy_from_slice(&1_u32.to_le_bytes());
        data[76..108].copy_from_slice(delegate.as_ref());
        data[121..129].copy_from_slice(&2_000_000_u64.to_le_bytes());
        let holding = account(TOKEN_PROGRAM, &data);
        let mut multisig = vec![0; MULTISIG_LEN as usize];
        multisig[..3].copy_from_slice(&[2, 2, 1]);
        multisig[3..35].copy_from_slice(wallet.agent.as_ref());
        multisig[35..67].copy_from_slice(wallet.server.as_ref());
        let exchanges = [
            (
                "getGenesisHash",
                json!([]),
                json!(DEVNET.trim_start_matches("solana:")),
            ),
            bank(10, holder, ata, [holding.clone(), Value::Null]),
            bank(
                10,
                holder,
                delegate,
                [holding, account(TOKEN_PROGRAM, &multisig)],
            ),
            ("getBlockTime", json!([10]), json!(1_800_000_000)),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for (method, params, result) in exchanges {
                let (stream, _) = listener.accept().unwrap();
                let mut request = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(request.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                request.read_exact(&mut body).unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["method"], method);
                assert_eq!(body["params"], params);
                let reply =
                    json!({"jsonrpc": "2.0", "id": body["id"], "result": result}).to_string();
                write!(request.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
            }
        });
        let (_, function) = PLUGIN
            .policy_functions()
            .iter()
            .find(|(name, _)| *name == FUNCTION)
            .unwrap();
        let args = json!({"List": [{"Addr": holder.to_string()}, {"Str": "USDC"}]});
        let facts = json!({"network": DEVNET, "rpc": endpoint});
        let reply = function(&args, &facts).unwrap();
        server.join().unwrap();
        let PolicyValue(AllowitValue::List(fields)) = serde_json::from_value(reply).unwrap() else {
            panic!("expected a portable observation");
        };
        assert_eq!(
            fields.as_slice(),
            &[
                AllowitValue::Addr(allowit_core::Address::new(holder.to_string())),
                AllowitValue::Addr(allowit_core::Address::new(USDC_DEVNET.to_owned())),
                AllowitValue::Int(1_999_999),
                AllowitValue::Int(3_000_000),
                AllowitValue::Int(6),
                AllowitValue::Int(1_800_000_000),
                AllowitValue::Str("Solana finalized slot 10".into()),
            ],
        );
    }

    fn vault_holding_at_the_state_slot(
        paused: bool,
        status: u8,
        policy: &[(&str, i128)],
        figures: vault::Figures,
    ) -> Value {
        let policy: Vec<(&str, AllowitValue)> = policy
            .iter()
            .map(|(name, value)| (*name, AllowitValue::Int(*value)))
            .collect();
        vault_holding_with(paused, status, &policy, figures)
    }

    fn vault_holding_with(
        paused: bool,
        status: u8,
        policy: &[(&str, AllowitValue)],
        figures: vault::Figures,
    ) -> Value {
        vault_holding_of(vault::STANDARD, paused, status, policy, figures, None)
    }

    /// A Standard vault of `program` that holds 5 USDC.
    fn vault_holding_on(program: Address, policy: &[(&str, AllowitValue)]) -> Value {
        vault_holding_in(
            program,
            vault::STANDARD,
            false,
            1,
            policy,
            Default::default(),
            None,
        )
    }

    /// The program of a Custom vault's checks in these tests.
    fn check_program() -> Address {
        key(7).identity().parse().unwrap()
    }

    /// A vault of `kind` that holds 5 USDC. A Custom vault is read again with its check state,
    /// `check` when the account is there: its owner and data.
    fn vault_holding_of(
        kind: u8,
        paused: bool,
        status: u8,
        policy: &[(&str, AllowitValue)],
        figures: vault::Figures,
        check: Option<(Address, Vec<u8>)>,
    ) -> Value {
        vault_holding_in(
            vault::DEVNET_EARLIER_PROGRAM,
            kind,
            paused,
            status,
            policy,
            figures,
            check,
        )
    }

    /// A vault of `kind` of the vault program `program` that holds 5 USDC, read as
    /// `vault_holding_of` reads it.
    fn vault_holding_in(
        program: Address,
        kind: u8,
        paused: bool,
        status: u8,
        policy: &[(&str, AllowitValue)],
        figures: vault::Figures,
        check: Option<(Address, Vec<u8>)>,
    ) -> Value {
        vault_holding_checked_by(
            program,
            kind,
            paused,
            status,
            policy,
            figures,
            check_program(),
            check,
        )
    }

    /// `vault_holding_in` of a Custom vault that pins the check program `checker`.
    #[allow(clippy::too_many_arguments)]
    fn vault_holding_checked_by(
        program: Address,
        kind: u8,
        paused: bool,
        status: u8,
        policy: &[(&str, AllowitValue)],
        figures: vault::Figures,
        checker: Address,
        check: Option<(Address, Vec<u8>)>,
    ) -> Value {
        let vault = Vault {
            program,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        };
        let (holder, bump) = vault.state_and_bump();
        let (rules, params) = vault::standard_policy(
            &policy
                .iter()
                .map(|(name, _)| (*name).into())
                .collect::<Vec<_>>(),
            &policy
                .iter()
                .map(|(name, value)| ((*name).into(), PolicyValue(value.clone())))
                .collect(),
        )
        .unwrap();
        let state = VaultState {
            abi: vault::ABI,
            bump,
            kind,
            paused,
            version: 1,
            owner: vault.owner.to_bytes(),
            mint: vault.mint.to_bytes(),
            instance_id: vault.instance,
            agent: [0; 32],
            server: [0; 32],
            created_slot: 1,
            source_hash: [0; 32],
            check_program: if kind == vault::CUSTOM {
                checker.to_bytes()
            } else {
                [0; 32]
            },
            nonce: 0,
            figures,
            rules,
            params,
        };
        let mut holding = token(holder, 5_000_000);
        holding[108] = status;
        let accounts = [
            account(vault.program, &borsh::to_vec(&state).unwrap()),
            account(TOKEN_PROGRAM, &holding),
        ];
        if kind != vault::CUSTOM {
            // The read of the listed destinations takes the vault and its token account first.
            let mut later = state.clone();
            later.paused = PAUSED_AFTER.take();
            let later = account(vault.program, &borsh::to_vec(&later).unwrap());
            AFTER.with_borrow_mut(|after| {
                for (_, params, reply) in after.iter_mut() {
                    let mut named = vec![
                        json!(holder.to_string()),
                        json!(vault.token_account().to_string()),
                    ];
                    named.extend(params[0].as_array().unwrap().iter().cloned());
                    params[0] = Value::Array(named);
                    let mut values = vec![later.clone(), accounts[1].clone()];
                    values.extend(reply["value"].as_array().unwrap().iter().cloned());
                    reply["value"] = Value::Array(values);
                }
            });
            return read(
                holder,
                [bank(10, holder, vault.token_account(), accounts)],
                10,
            );
        }
        let check_state = vault::check_state_address(&holder, &checker);
        let check = check.map_or(Value::Null, |(owner, data)| account(owner, &data));
        let again = (
            "getMultipleAccounts",
            json!([[holder.to_string(), vault.token_account().to_string(), check_state.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
            json!({"context": {"slot": 11}, "value": [accounts[0].clone(), accounts[1].clone(), check]}),
        );
        read(
            holder,
            [bank(10, holder, vault.token_account(), accounts), again],
            11,
        )
    }

    /// Check state bytes as a check program writes them for the vault at `state`, created in
    /// the slot `created`, with no values and no kept state.
    fn check_state_bytes(state: &Address, created: u64) -> Vec<u8> {
        let mut data = vec![vault::CHECK_STATE_LAYOUT];
        data.extend_from_slice(state.as_ref());
        data.extend_from_slice(&created.to_le_bytes());
        // The version of the vault at the last write of the values.
        data.extend_from_slice(&1_u32.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data.extend_from_slice(&0_u16.to_le_bytes());
        data
    }

    #[test]
    fn custom_balance_is_zero_until_values_are_installed() {
        let holder = Vault {
            program: vault::DEVNET_EARLIER_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let other: Address = key(8).identity().parse().unwrap();
        for (check, available) in [
            (None, "0"),
            // The check state of an earlier vault at this address.
            (Some((check_program(), check_state_bytes(&holder, 0))), "0"),
            // An account at the address that the check program does not own.
            (Some((other, check_state_bytes(&holder, 1))), "0"),
            // Bytes that are not a check state of this vault.
            (Some((check_program(), check_state_bytes(&other, 1))), "0"),
            (
                Some((check_program(), vec![vault::CHECK_STATE_LAYOUT])),
                "0",
            ),
            (
                Some((check_program(), check_state_bytes(&holder, 1))),
                "5000000",
            ),
        ] {
            let observed = vault_holding_of(
                vault::CUSTOM,
                false,
                1,
                &[],
                Default::default(),
                check.clone(),
            );
            assert_eq!(observed["balance"], available, "{check:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// A Custom vault of the shared rules program pays nothing that its plan's rules refuse:
    /// a payment limit of zero refuses every transfer, and a read that cannot hold its value
    /// stops every payment.
    #[test]
    fn custom_balance_is_zero_when_payment_limit_is_zero() {
        use crate::custom_plan::{self, Step, Type};
        let rules = vault::rules_program(networks::DEVNET).unwrap();
        let holder = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let steps = [
            Step::Rule {
                rule: PAYMENT_LIMIT,
                key: PAYMENT_LIMIT.into(),
            },
            Step::Read {
                ty: Type::U32,
                key: "retries".into(),
            },
        ];
        let checked = |limit: i128, retries: i128| {
            let values = vault::check_values(
                &[
                    (
                        PAYMENT_LIMIT.to_owned(),
                        PolicyValue(AllowitValue::Int(limit)),
                    ),
                    (
                        "retries".to_owned(),
                        PolicyValue(AllowitValue::Int(retries)),
                    ),
                ]
                .into(),
            )
            .unwrap();
            let blob = custom_plan::values_blob(&steps, &values).unwrap();
            let mut data = vec![vault::CHECK_STATE_LAYOUT];
            data.extend_from_slice(holder.as_ref());
            data.extend_from_slice(&1_u64.to_le_bytes());
            // The version of the vault at the last write of the values.
            data.extend_from_slice(&1_u32.to_le_bytes());
            data.extend_from_slice(&u16::try_from(blob.len()).unwrap().to_le_bytes());
            data.extend_from_slice(&blob);
            data.extend_from_slice(&0_u16.to_le_bytes());
            Some((rules, data))
        };
        for (check, available) in [
            (checked(0, 1), "0"),
            (checked(-1, 1), "0"),
            (checked(1_000_000, -1), "0"),
            (checked(1_000_000, 1), "5000000"),
            // Values that the program cannot read pay nothing.
            (Some((rules, check_state_bytes(&holder, 1))), "0"),
        ] {
            let observed = vault_holding_checked_by(
                vault::DEVNET_PROGRAM,
                vault::CUSTOM,
                false,
                1,
                &[],
                Default::default(),
                rules,
                check.clone(),
            );
            assert_eq!(observed["balance"], available, "{check:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// ABI 3 refuses a transfer to the vault's own token account, which the rail pays for a
    /// destination that is the vault's state: a Custom vault of the shared rules program whose
    /// list of destinations names only its own state pays nothing.
    #[test]
    fn custom_balance_is_zero_when_only_self_is_allowed() {
        use crate::custom_plan::{self, Step};
        let rules = vault::rules_program(networks::DEVNET).unwrap();
        let holder = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let steps = [Step::Rule {
            rule: DESTINATIONS,
            key: DESTINATIONS.into(),
        }];
        let checked = |keys: &[String]| {
            let list = AllowitValue::List(
                keys.iter()
                    .map(|key| AllowitValue::Addr(allowit_core::Address::new(key.clone())))
                    .collect::<Vec<_>>()
                    .into(),
            );
            let values =
                vault::check_values(&[(DESTINATIONS.to_owned(), PolicyValue(list))].into())
                    .unwrap();
            let blob = custom_plan::values_blob(&steps, &values).unwrap();
            let mut data = vec![vault::CHECK_STATE_LAYOUT];
            data.extend_from_slice(holder.as_ref());
            data.extend_from_slice(&1_u64.to_le_bytes());
            // The version of the vault at the last write of the values.
            data.extend_from_slice(&1_u32.to_le_bytes());
            data.extend_from_slice(&u16::try_from(blob.len()).unwrap().to_le_bytes());
            data.extend_from_slice(&blob);
            data.extend_from_slice(&0_u16.to_le_bytes());
            Some((rules, data))
        };
        let own = holder.to_string();
        let other_key = key(8);
        let other = other_key.identity().to_string();
        for (check, available) in [
            (checked(std::slice::from_ref(&own)), "0"),
            (checked(&[own.clone(), own.clone()]), "0"),
            (checked(&[own.clone(), other.clone()]), "5000000"),
            (checked(&[other]), "5000000"),
        ] {
            let observed = vault_holding_checked_by(
                vault::DEVNET_PROGRAM,
                vault::CUSTOM,
                false,
                1,
                &[],
                Default::default(),
                rules,
                check.clone(),
            );
            assert_eq!(observed["balance"], available, "{check:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// A Custom vault of the shared rules program pays only amounts that its plan's assertions
    /// pass: one that asks more than the vault holds leaves nothing available, and amounts of
    /// one size move only whole counts of that size.
    #[test]
    fn custom_balance_is_zero_when_assertion_blocks_every_transfer() {
        use crate::custom_plan::{self, Cond, Step, Type};
        let rules = vault::rules_program(networks::DEVNET).unwrap();
        let holder = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let amount = || Box::new(Cond::Field("amount"));
        let checked = |op: &'static str, right: Cond, floor: i128| {
            let steps = [
                Step::Read {
                    ty: Type::I128,
                    key: "floor".into(),
                },
                Step::Assert(Cond::Compare(op, amount(), Box::new(right))),
            ];
            let values = vault::check_values(
                &[("floor".to_owned(), PolicyValue(AllowitValue::Int(floor)))].into(),
            )
            .unwrap();
            let blob = custom_plan::values_blob(&steps, &values).unwrap();
            let mut data = vec![vault::CHECK_STATE_LAYOUT];
            data.extend_from_slice(holder.as_ref());
            data.extend_from_slice(&1_u64.to_le_bytes());
            // The version of the vault at the last write of the values.
            data.extend_from_slice(&1_u32.to_le_bytes());
            data.extend_from_slice(&u16::try_from(blob.len()).unwrap().to_le_bytes());
            data.extend_from_slice(&blob);
            data.extend_from_slice(&0_u16.to_le_bytes());
            Some((rules, data))
        };
        let param = || Cond::Param(Type::I128, "floor".into());
        for (check, available) in [
            // Every transfer must move at least 6 USDC: the vault holds 5.
            (checked(">=", Cond::Int(6_000_000), 0), "0"),
            (checked(">=", param(), 6_000_000), "0"),
            (checked(">", Cond::Int(5_000_000), 0), "0"),
            (checked(">=", Cond::Int(5_000_000), 0), "5000000"),
            (checked(">=", param(), 1), "5000000"),
            // Payments of at most 2 USDC move the whole holding, one by one.
            (checked("<=", Cond::Int(2_000_000), 0), "5000000"),
            // Payments of exactly 2 USDC move 4 of the 5.
            (checked("==", Cond::Int(2_000_000), 0), "4000000"),
            (checked("<", Cond::Int(1), 0), "0"),
        ] {
            let observed = vault_holding_checked_by(
                vault::DEVNET_PROGRAM,
                vault::CUSTOM,
                false,
                1,
                &[],
                Default::default(),
                rules,
                check.clone(),
            );
            assert_eq!(observed["balance"], available, "{check:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// A Custom vault of the shared rules program runs its payment limit and its assertions on
    /// the same transfer: where the assertions pass only amounts above the limit, nothing is
    /// available, and no payment moves more than the limit.
    #[test]
    fn custom_balance_is_zero_when_payment_limit_is_below_every_asserted_amount() {
        use crate::custom_plan::{self, Cond, Step};
        let rules = vault::rules_program(networks::DEVNET).unwrap();
        let holder = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let checked = |op: &'static str, floor: i128, limit: i128| {
            let steps = [
                Step::Rule {
                    rule: PAYMENT_LIMIT,
                    key: "payment_limit".into(),
                },
                Step::Assert(Cond::Compare(
                    op,
                    Box::new(Cond::Field("amount")),
                    Box::new(Cond::Int(floor)),
                )),
            ];
            let values = vault::check_values(
                &[(
                    "payment_limit".to_owned(),
                    PolicyValue(AllowitValue::Int(limit)),
                )]
                .into(),
            )
            .unwrap();
            let blob = custom_plan::values_blob(&steps, &values).unwrap();
            let mut data = vec![vault::CHECK_STATE_LAYOUT];
            data.extend_from_slice(holder.as_ref());
            data.extend_from_slice(&1_u64.to_le_bytes());
            // The version of the vault at the last write of the values.
            data.extend_from_slice(&1_u32.to_le_bytes());
            data.extend_from_slice(&u16::try_from(blob.len()).unwrap().to_le_bytes());
            data.extend_from_slice(&blob);
            data.extend_from_slice(&0_u16.to_le_bytes());
            Some((rules, data))
        };
        for (check, available) in [
            // Every payment must move at least 4 USDC and at most 3.
            (checked(">=", 4_000_000, 3_000_000), "0"),
            // One payment of 3 USDC; the 2 left are too few for a second.
            (checked(">=", 3_000_000, 3_000_000), "3000000"),
            // Payments of 2 to 3 USDC move the whole holding: one of 3 and one of 2.
            (checked(">=", 2_000_000, 3_000_000), "5000000"),
            // Payments of at most 2 USDC under a limit of 3 move the whole holding.
            (checked("<=", 2_000_000, 3_000_000), "5000000"),
            // A limit above the holding caps nothing.
            (checked(">=", 4_000_000, 9_000_000), "5000000"),
        ] {
            let observed = vault_holding_checked_by(
                vault::DEVNET_PROGRAM,
                vault::CUSTOM,
                false,
                1,
                &[],
                Default::default(),
                rules,
                check.clone(),
            );
            assert_eq!(observed["balance"], available, "{check:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_balance_is_zero_when_address_rules_block_all_outflows() {
        let addresses = |keys: &[&str]| {
            AllowitValue::List(
                keys.iter()
                    .map(|key| AllowitValue::Addr(allowit_core::Address::new((*key).to_owned())))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        let other_key = key(8);
        let other = other_key.identity();
        for (rule, keys, available) in [
            (DESTINATIONS, addresses(&[]), "0"),
            (DESTINATIONS, addresses(&[other]), "5000000"),
            (TOKENS, addresses(&[]), "0"),
            (TOKENS, addresses(&[other]), "0"),
            (TOKENS, addresses(&[other, USDC_DEVNET]), "5000000"),
        ] {
            let observed =
                vault_holding_with(false, 1, &[(rule, keys.clone())], Default::default());
            assert_eq!(observed["balance"], available, "{rule} {keys:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn vault_balance_reads_its_token_account_at_the_state_slot() {
        let observed = vault_holding_at_the_state_slot(false, 1, &[], Default::default());
        assert_eq!(observed["balance"], "5000000");
        assert_eq!(observed["total"], "5000000");
    }

    #[test]
    fn vault_balance_reports_zero_available_when_the_vault_is_paused() {
        let observed = vault_holding_at_the_state_slot(true, 1, &[], Default::default());
        assert_eq!(observed["balance"], "0");
        assert_eq!(observed["total"], "5000000");
    }

    #[test]
    fn vault_balance_reports_zero_available_when_the_token_account_is_frozen() {
        let observed = vault_holding_at_the_state_slot(false, 2, &[], Default::default());
        assert_eq!(observed["balance"], "0");
        assert_eq!(observed["total"], "5000000");
    }

    #[test]
    fn expired_standard_vault_reports_zero_available() {
        for (expiry, available) in [
            (1_799_999_999, "0"),
            (1_800_000_000, "0"),
            (1_800_000_001, "5000000"),
        ] {
            let observed = vault_holding_at_the_state_slot(
                false,
                1,
                &[(allowit_core::EXPIRES_AT, expiry)],
                Default::default(),
            );
            assert_eq!(observed["balance"], available, "expiry {expiry}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_vault_at_lifetime_limit_reports_zero_available() {
        let lifetime = [(allowit_core::LIFETIME_SPENDING_LIMIT, 2_000_000)];
        for (spent, available) in [(2_000_000, "0"), (3_000_000, "0"), (500_000, "1500000")] {
            let figures = vault::Figures {
                spent,
                ..Default::default()
            };
            let observed = vault_holding_at_the_state_slot(false, 1, &lifetime, figures);
            assert_eq!(observed["balance"], available, "spent {spent}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_vault_at_daily_limit_reports_zero_available() {
        let daily = [(allowit_core::DAILY_SPENDING_LIMIT, 2_000_000)];
        let today = OBSERVED_AT / allowit_core::DAY;
        for (day, day_spent, available) in [
            (today, 2_000_000, "0"),
            (today, 3_000_000, "0"),
            (today, 500_000, "1500000"),
            (today - 1, 2_000_000, "2000000"),
            (today + 1, 0, "0"),
        ] {
            let figures = vault::Figures {
                spent: 3_000_000,
                day,
                day_spent,
                ..Default::default()
            };
            let observed = vault_holding_at_the_state_slot(false, 1, &daily, figures);
            assert_eq!(
                observed["balance"], available,
                "day {day}, spent {day_spent}"
            );
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_vault_reports_zero_when_an_installed_rule_blocks_all_transfers() {
        let today = OBSERVED_AT / allowit_core::DAY;
        let call = allowit_core::CALL_LIMIT;
        let volume = allowit_core::DAILY_VOLUME_LIMIT;
        for (rule, limit, calls, day, day_total, available) in [
            (allowit_core::PAYMENT_LIMIT, 0, 0, today, 0, "0"),
            (call, 2, 2, today, 0, "0"),
            (call, 2, 1, today, 0, "5000000"),
            (volume, 2_000_000, 0, today, 2_000_000, "0"),
            (volume, 2_000_000, 0, today, 500_000, "1500000"),
            (volume, 2_000_000, 0, today - 1, 2_000_000, "2000000"),
            (volume, 2_000_000, 0, today + 1, 0, "0"),
        ] {
            let figures = vault::Figures {
                calls,
                day,
                day_total,
                ..Default::default()
            };
            let observed = vault_holding_at_the_state_slot(false, 1, &[(rule, limit)], figures);
            assert_eq!(observed["total"], "5000000");
            assert_eq!(
                observed["balance"], available,
                "{rule}, calls {calls}, day {day}, volume {day_total}"
            );
        }
    }

    /// ABI 3 refuses a transfer to the vault's own token account: a list of destinations that
    /// names only the vault's state leaves nothing available of what the vault holds.
    #[test]
    fn standard_balance_is_zero_when_only_self_is_allowed() {
        let state = Vault {
            program: vault::DEVNET_EARLIER_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let other: Address = key(8).identity().parse().unwrap();
        let addresses = |keys: &[Address]| {
            AllowitValue::List(
                keys.iter()
                    .map(|key| AllowitValue::Addr(allowit_core::Address::new(key.to_string())))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        let transfer = AllowitValue::List(vec![AllowitValue::Str("transfer".into())].into());
        for (keys, available) in [
            (addresses(&[state]), "0"),
            (addresses(&[state, other]), "5000000"),
        ] {
            let observed = vault_holding_with(
                false,
                1,
                &[(OPERATIONS, transfer.clone()), (DESTINATIONS, keys.clone())],
                Default::default(),
            );
            assert_eq!(observed["balance"], available, "{keys:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_balance_is_zero_when_no_operations_are_allowed() {
        let names = |names: &[&str]| {
            AllowitValue::List(
                names
                    .iter()
                    .map(|name| AllowitValue::Str((*name).into()))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        for (operations, available) in [
            (names(&[]), "0"),
            (names(&["redeem"]), "0"),
            (names(&["transfer"]), "5000000"),
            // The earlier program of these vaults makes transfers only.
            (names(&["deposit"]), "0"),
            (names(&["deposit", "transfer"]), "5000000"),
            (AllowitValue::Str("*".into()), "5000000"),
        ] {
            let observed = vault_holding_with(
                false,
                1,
                &[(OPERATIONS, operations.clone())],
                Default::default(),
            );
            assert_eq!(observed["balance"], available, "{operations:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    #[test]
    fn standard_balance_counts_a_deposit_only_where_the_program_runs_it() {
        let deposit = AllowitValue::List(vec![AllowitValue::Str("deposit".into())].into());
        for (program, available) in [
            (vault::DEVNET_EARLIER_PROGRAM, "0"),
            (vault::DEVNET_PROGRAM, "5000000"),
        ] {
            let observed = vault_holding_on(program, &[(OPERATIONS, deposit.clone())]);
            assert_eq!(observed["balance"], available, "{program}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// The check state of the shared rules wallet of these tests, created in slot 1, that holds
    /// the plan `steps` and the owner's `values`.
    fn rules_check_state(
        steps: &[crate::custom_plan::Step],
        values: &[(&str, AllowitValue)],
    ) -> Option<(Address, Vec<u8>)> {
        let holder = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: key(1).identity().parse().unwrap(),
            instance: [4; 32],
            mint: USDC_DEVNET.parse().unwrap(),
            rules: None,
        }
        .state();
        let values = vault::check_values(
            &values
                .iter()
                .map(|(key, value)| ((*key).to_owned(), PolicyValue(value.clone())))
                .collect(),
        )
        .unwrap();
        let blob = crate::custom_plan::values_blob(steps, &values).unwrap();
        let mut data = vec![vault::CHECK_STATE_LAYOUT];
        data.extend_from_slice(holder.as_ref());
        data.extend_from_slice(&1_u64.to_le_bytes());
        // The version of the vault at the last write of the values.
        data.extend_from_slice(&1_u32.to_le_bytes());
        data.extend_from_slice(&u16::try_from(blob.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&blob);
        data.extend_from_slice(&0_u16.to_le_bytes());
        Some((vault::rules_program(networks::DEVNET).unwrap(), data))
    }

    /// A shared rules wallet of these tests that holds 5 USDC, with the check state `check`.
    fn rules_vault_holding(figures: vault::Figures, check: Option<(Address, Vec<u8>)>) -> Value {
        vault_holding_checked_by(
            vault::DEVNET_PROGRAM,
            vault::CUSTOM,
            false,
            1,
            &[],
            figures,
            vault::rules_program(networks::DEVNET).unwrap(),
            check,
        )
    }

    /// Each call moves at most the payment limit: one call left under a limit of 3 USDC moves
    /// 3 of the 5 USDC held, in a Standard vault and in a shared rules wallet alike.
    #[test]
    fn balance_caps_available_units_by_remaining_calls() {
        use crate::custom_plan::Step;
        for (calls, limit, available) in [
            (1, 2, "3000000"),
            (0, 2, "5000000"),
            (2, 2, "0"),
            (0, 1, "3000000"),
        ] {
            let figures = vault::Figures {
                calls,
                ..Default::default()
            };
            let standard = vault_holding_at_the_state_slot(
                false,
                1,
                &[(PAYMENT_LIMIT, 3_000_000), (CALL_LIMIT, limit)],
                figures.clone(),
            );
            assert_eq!(standard["balance"], available, "calls {calls} of {limit}");
            assert_eq!(standard["total"], "5000000");
            let steps = [
                Step::Rule {
                    rule: PAYMENT_LIMIT,
                    key: PAYMENT_LIMIT.into(),
                },
                Step::Rule {
                    rule: CALL_LIMIT,
                    key: CALL_LIMIT.into(),
                },
            ];
            let check = rules_check_state(
                &steps,
                &[
                    (PAYMENT_LIMIT, AllowitValue::Int(3_000_000)),
                    (CALL_LIMIT, AllowitValue::Int(limit)),
                ],
            );
            let custom = rules_vault_holding(figures, check);
            assert_eq!(custom["balance"], available, "calls {calls} of {limit}");
            assert_eq!(custom["total"], "5000000");
        }
    }

    /// Payments may take their amounts from different ranges that the assertions pass: one of
    /// exactly 2 USDC and one of exactly 3 USDC move the whole 5 USDC held.
    #[test]
    fn custom_balance_combines_disjoint_allowed_amounts() {
        use crate::custom_plan::{Cond, Step};
        let exactly = |units: i128| {
            Box::new(Cond::Compare(
                "==",
                Box::new(Cond::Field("amount")),
                Box::new(Cond::Int(units)),
            ))
        };
        let either = |a: i128, b: i128| [Step::Assert(Cond::Or(exactly(a), exactly(b)))];
        for (a, b, calls, available) in [
            (2_000_000, 3_000_000, None, "5000000"),
            // One call left moves the larger amount only.
            (2_000_000, 3_000_000, Some(1), "3000000"),
            // 3 + 1 + 1, or 2 + 2 + 1, reach the holding.
            (1_000_000, 3_000_000, None, "5000000"),
            // Payments of 4 or 6 USDC: one of 4.
            (4_000_000, 6_000_000, None, "4000000"),
            // Payments of 2 or 4 USDC: 4 of the 5, as 2 + 2 or 4.
            (2_000_000, 4_000_000, None, "4000000"),
        ] {
            let mut steps = either(a, b).to_vec();
            let mut values = Vec::new();
            if let Some(limit) = calls {
                steps.push(Step::Rule {
                    rule: CALL_LIMIT,
                    key: CALL_LIMIT.into(),
                });
                values.push((CALL_LIMIT, AllowitValue::Int(limit + 1)));
            }
            let figures = vault::Figures {
                calls: 1,
                ..Default::default()
            };
            let observed = rules_vault_holding(figures, rules_check_state(&steps, &values));
            assert_eq!(observed["balance"], available, "{a} or {b}, {calls:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// The search over amounts of several ranges stays exact where many payments make the sum.
    #[test]
    fn most_moved_reaches_the_largest_sum_of_the_ranges() {
        assert_eq!(most_moved(&[(2, 2), (3, 3)], 5, u64::MAX), 5);
        assert_eq!(most_moved(&[(2, 2), (3, 3)], 1, u64::MAX), 0);
        assert_eq!(most_moved(&[(4, 4), (6, 6)], 13, u64::MAX), 12);
        assert_eq!(most_moved(&[(4, 4), (6, 6)], 13, 1), 6);
        assert_eq!(
            most_moved(
                &[(2_000_000, 2_000_000), (3_000_000, 3_000_000)],
                7_000_001,
                3
            ),
            7_000_000
        );
        assert_eq!(most_moved(&[(1, 3)], 5_000_000, 1), 3);
        assert_eq!(most_moved(&[(2, 3)], 5_000_000, u64::MAX), 5_000_000);
        assert_eq!(most_moved(&[(3, 3)], 5, u64::MAX), 3);
        // Two prime amounts whose sums miss the holding by one: the search finds the largest.
        assert_eq!(
            most_moved(
                &[(1_000_003, 1_000_003), (1_000_033, 1_000_033)],
                4_000_101,
                u64::MAX
            ),
            4_000_072
        );
    }

    /// A deposit charges only its conversion loss to the spending limits: a vault whose program
    /// deposits still moves its holding at an exhausted lifetime or daily spending limit, while
    /// one that only transfers moves nothing.
    #[test]
    fn standard_balance_includes_a_lossless_deposit_at_the_spending_limit() {
        let names = |names: &[&str]| {
            AllowitValue::List(
                names
                    .iter()
                    .map(|name| AllowitValue::Str((*name).into()))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        let today = OBSERVED_AT / allowit_core::DAY;
        let figures = vault::Figures {
            spent: 2_000_000,
            day: today,
            day_spent: 2_000_000,
            ..Default::default()
        };
        for limit in [LIFETIME_SPENDING_LIMIT, DAILY_SPENDING_LIMIT] {
            for (program, operations, available) in [
                (vault::DEVNET_PROGRAM, Some(names(&["deposit"])), "5000000"),
                (vault::DEVNET_PROGRAM, None, "5000000"),
                (vault::DEVNET_PROGRAM, Some(names(&["transfer"])), "0"),
                // The earlier program makes transfers only.
                (vault::DEVNET_EARLIER_PROGRAM, None, "0"),
            ] {
                let mut policy = vec![(limit, AllowitValue::Int(2_000_000))];
                policy.extend(operations.clone().map(|ops| (OPERATIONS, ops)));
                let observed = vault_holding_in(
                    program,
                    vault::STANDARD,
                    false,
                    1,
                    &policy,
                    figures.clone(),
                    None,
                );
                assert_eq!(
                    observed["balance"], available,
                    "{limit} {program} {operations:?}"
                );
                assert_eq!(observed["total"], "5000000");
            }
        }
    }

    fn op_names(names: &[&str]) -> AllowitValue {
        AllowitValue::List(
            names
                .iter()
                .map(|name| AllowitValue::Str((*name).into()))
                .collect::<Vec<_>>()
                .into(),
        )
    }

    /// The state of a tokenized vault of the approved program for `mint`, at the address that
    /// the program derives, and that address.
    fn tokenized_state(mint: &Address) -> (Address, Vec<u8>) {
        tokenized_state_at(mint, 1_000_000)
    }

    /// [`tokenized_state`] at the share price `price`, in asset units for one share of 10^6
    /// share units.
    fn tokenized_state_at(mint: &Address, price: u64) -> (Address, Vec<u8>) {
        let program = vault::TOKENIZED_VAULT_PROGRAM;
        let admin: Address = key(9).identity().parse().unwrap();
        let name = [7_u8; 32];
        let (address, bump) = Address::find_program_address(
            &[crate::price::VAULT_SEED, admin.as_ref(), &name],
            &program,
        );
        let (shares, shares_bump) =
            Address::find_program_address(&[crate::price::SHARES_SEED, address.as_ref()], &program);
        let mut data = vec![0; crate::price::STATE_LEN];
        data[..8].copy_from_slice(&crate::price::TAG);
        data[8] = bump;
        data[9] = shares_bump;
        data[10] = 6;
        data[11] = 6;
        data[12..44].copy_from_slice(admin.as_ref());
        data[44..76].copy_from_slice(mint.as_ref());
        data[76..108].copy_from_slice(shares.as_ref());
        data[108..140].copy_from_slice(&name);
        data[140..148].copy_from_slice(&price.to_le_bytes());
        (address, data)
    }

    /// The read of the tokenized vaults `vaults` (each its state's address and bytes) with
    /// their share mints, each of `supply` share units, in the bank of `slot`: the balance reads
    /// it after the listed destinations, with the vault and its token account first.
    fn shares_bank(slot: u64, vaults: &[(Address, &[u8])], supply: u64) -> Exchange {
        let program = vault::TOKENIZED_VAULT_PROGRAM;
        let mints: Vec<Address> = vaults
            .iter()
            .map(|(state, _)| {
                Address::find_program_address(
                    &[crate::price::SHARES_SEED, state.as_ref()],
                    &program,
                )
                .0
            })
            .collect();
        let mut named: Vec<String> = vaults.iter().map(|(state, _)| state.to_string()).collect();
        named.extend(mints.iter().map(Address::to_string));
        let mut values: Vec<Value> = vaults
            .iter()
            .map(|(_, data)| account(program, data))
            .collect();
        values.extend(vaults.iter().map(|(state, _)| {
            let mut mint = vec![0; 82];
            mint[..4].copy_from_slice(&[1, 0, 0, 0]);
            mint[4..36].copy_from_slice(state.as_ref());
            mint[36..44].copy_from_slice(&supply.to_le_bytes());
            mint[44] = 6;
            mint[45] = 1;
            account(TOKEN_PROGRAM, &mint)
        }));
        (
            "getMultipleAccounts",
            json!([named, {"encoding": "base64", "commitment": "finalized"}]),
            json!({"context": {"slot": slot}, "value": values}),
        )
    }

    /// A deposit names the tokenized vault's state as its recipient: a destinations list admits
    /// it only where it lists the state of a tokenized vault of the approved program for the
    /// vault's mint.
    #[test]
    fn standard_balance_respects_deposit_destinations() {
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let owner: Address = key(1).identity().parse().unwrap();
        let (tokenized, data) = tokenized_state(&mint);
        let other_mint: Address = key(11).identity().parse().unwrap();
        let (_, other_data) = tokenized_state(&other_mint);
        let listing = |keys: &[Address]| {
            AllowitValue::List(
                keys.iter()
                    .map(|key| AllowitValue::Addr(allowit_core::Address::new(key.to_string())))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        let system = Address::default();
        for (keys, accounts, available) in [
            // The owner's system account is no tokenized vault.
            (vec![owner], vec![account(system, &[])], "0"),
            (vec![owner], vec![Value::Null], "0"),
            // A state of the approved program for another asset.
            (
                vec![tokenized],
                vec![account(vault::TOKENIZED_VAULT_PROGRAM, &other_data)],
                "0",
            ),
            // The same bytes under another program.
            (vec![tokenized], vec![account(owner, &data)], "0"),
            (
                vec![owner, tokenized],
                vec![
                    account(system, &[]),
                    account(vault::TOKENIZED_VAULT_PROGRAM, &data),
                ],
                "5000000",
            ),
        ] {
            let named: Vec<String> = keys.iter().map(Address::to_string).collect();
            let mut banks = vec![(
                "getMultipleAccounts",
                json!([named, {"encoding": "base64", "commitment": "finalized"}]),
                json!({"context": {"slot": 12}, "value": accounts}),
            )];
            // A listed tokenized vault of the mint is read again with its share mint.
            if available != "0" {
                banks.push(shares_bank(12, &[(tokenized, &data)], 0));
            }
            AFTER.set(banks);
            let observed = vault_holding_on(
                vault::DEVNET_PROGRAM,
                &[
                    (OPERATIONS, op_names(&["deposit"])),
                    (DESTINATIONS, listing(&keys)),
                ],
            );
            assert_eq!(observed["balance"], available, "{keys:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// ABI 3 charges a deposit's conversion loss after share rounding to the spending limits: at
    /// an exhausted lifetime limit, with payments of at most 2 units into a tokenized vault of
    /// 1.5 units a share unit, a deposit of 1 unit mints no share and one of 2 units loses one,
    /// so the vault moves nothing. A payment limit of 3 units deposits 3 at a time at no loss;
    /// with room of 1 unit left the last 2 units go too, as a deposit that loses 1; without a
    /// spending limit a deposit of any amount that mints a share moves.
    #[test]
    fn standard_balance_requires_a_payable_deposit_at_the_spending_limit() {
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let (tokenized, data) = tokenized_state_at(&mint, 1_500_000);
        let listing = AllowitValue::List(
            vec![AllowitValue::Addr(allowit_core::Address::new(
                tokenized.to_string(),
            ))]
            .into(),
        );
        let figures = vault::Figures {
            spent: 2_000_000,
            ..Default::default()
        };
        for (lifetime, payment, available) in [
            (Some(2_000_000), 2, "0"),
            (Some(2_000_000), 3, "4999998"),
            (Some(2_000_001), 3, "5000000"),
            // One deposit of 2 units, which loses the unit of room left.
            (Some(2_000_001), 2, "2"),
            (None, 2, "5000000"),
            (None, 1, "0"),
        ] {
            AFTER.set(vec![
                (
                    "getMultipleAccounts",
                    json!([[tokenized.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
                    json!({"context": {"slot": 12}, "value": [account(vault::TOKENIZED_VAULT_PROGRAM, &data)]}),
                ),
                shares_bank(12, &[(tokenized, &data)], 0),
            ]);
            let mut policy = vec![
                (OPERATIONS, op_names(&["deposit"])),
                (DESTINATIONS, listing.clone()),
                (PAYMENT_LIMIT, AllowitValue::Int(payment)),
            ];
            policy
                .extend(lifetime.map(|limit| (LIFETIME_SPENDING_LIMIT, AllowitValue::Int(limit))));
            let observed = vault_holding_in(
                vault::DEVNET_PROGRAM,
                vault::STANDARD,
                false,
                1,
                &policy,
                figures.clone(),
                None,
            );
            assert_eq!(
                observed["balance"], available,
                "lifetime {lifetime:?}, payment {payment}"
            );
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// The share prices of the listed tokenized vaults are read with the vault and its holding,
    /// in one bank, whose slot the figure names: an active deposit-only vault with an exhausted
    /// lifetime limit and payments of at most 2 units moves nothing into a vault of 1.5 units a
    /// share unit, and everything into one at par. A vault paused in the bank of the prices
    /// moves nothing, whatever the price.
    #[test]
    fn standard_balance_uses_deposit_price_from_the_reported_slot() {
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let figures = vault::Figures {
            spent: 2_000_000,
            ..Default::default()
        };
        for (price, paused, available) in [
            (1_500_000, false, "0"),
            (1_000_000, false, "5000000"),
            (1_000_000, true, "0"),
        ] {
            let (tokenized, data) = tokenized_state_at(&mint, price);
            let listing = AllowitValue::List(
                vec![AllowitValue::Addr(allowit_core::Address::new(
                    tokenized.to_string(),
                ))]
                .into(),
            );
            AFTER.set(vec![
                (
                    "getMultipleAccounts",
                    json!([[tokenized.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
                    json!({"context": {"slot": 12}, "value": [account(vault::TOKENIZED_VAULT_PROGRAM, &data)]}),
                ),
                shares_bank(13, &[(tokenized, &data)], 0),
            ]);
            PAUSED_AFTER.set(paused);
            let observed = vault_holding_in(
                vault::DEVNET_PROGRAM,
                vault::STANDARD,
                false,
                1,
                &[
                    (OPERATIONS, op_names(&["deposit"])),
                    (DESTINATIONS, listing),
                    (PAYMENT_LIMIT, AllowitValue::Int(2)),
                    (LIFETIME_SPENDING_LIMIT, AllowitValue::Int(2_000_000)),
                ],
                figures.clone(),
                None,
            );
            assert_eq!(
                observed["balance"], available,
                "price {price}, paused {paused}"
            );
            assert_eq!(observed["source"], "Solana finalized slot 13");
        }
    }

    /// ABI 3 takes any deposit whose conversion loss fits the spending room: with one unit of
    /// room, a deposit of 5000001 units into a vault of 100000000001 units a million share units
    /// mints 50 shares that redeem for 5000000, so it loses one unit and goes, while the
    /// largest amounts below 5050000 lose more.
    #[test]
    fn standard_balance_counts_affordable_deposit_below_search_window() {
        let vault = (100_000_000_001, 1_000_000);
        assert_eq!(deposit_loss(vault, 5_000_001), (50, 1));
        assert_eq!(deposit_loss(vault, 5_050_000), (50, 50_000));
        assert_eq!(
            deposit_reach(&[vault], false, None, None, 5_050_000, 1),
            5_000_001
        );
        // With no room only lossless deposits go, and this vault has none up to the holding.
        assert_eq!(deposit_reach(&[vault], false, None, None, 5_050_000, 0), 0);
        assert_eq!(deposit_within(vault, 5_050_000, 1), Some(5_000_001));
        assert_eq!(deposit_within(vault, 5_050_000, 50_000), Some(5_050_000));
        assert_eq!(deposit_within(vault, 100_000, 1_000), None);
        assert_eq!(deposit_within((3, 2), 5, 0), Some(3));
    }

    /// The calls left may deposit into different listed vaults: two calls, payments of at most
    /// 3000001 units and no spending room move 5000002 units as lossless deposits of 2000001
    /// and 3000001 into two vaults.
    #[test]
    fn standard_balance_combines_lossless_deposits_with_call_limit() {
        let vaults = [
            (2_000_001_000_000, 1_000_000),
            (3_000_001_000_000, 1_000_000),
        ];
        assert_eq!(lossless_unit(vaults[0]), 2_000_001);
        assert_eq!(lossless_unit(vaults[1]), 3_000_001);
        assert_eq!(
            deposit_reach(&vaults, false, Some(3_000_001), Some(2), 5_000_002, 0),
            5_000_002
        );
        assert_eq!(
            deposit_reach(&vaults, false, Some(3_000_001), Some(1), 5_000_002, 0),
            3_000_001
        );
        assert_eq!(
            lossless_reach(
                &[(2_000_001, 3_000_001), (3_000_001, 3_000_001)],
                5_000_002,
                2
            ),
            (5_000_002, 2)
        );
        // A vault of unit 2 under payments of at most 6 takes 3 units a payment.
        assert_eq!(lossless_reach(&[(2, 6), (5, 6)], 17, 3), (17, 3));
        assert_eq!(lossless_reach(&[(2, 6), (5, 6)], 17, 2), (12, 2));
    }

    /// ABI 3 asks the redemption preview of a deposit's shares to succeed, and the approved vault
    /// refuses a redemption of nothing: at 940000 units a million share units one unit mints
    /// one share unit, which redeems for nothing, so a deposit-only wallet that holds one unit
    /// moves nothing. Two units mint two share units, which redeem for one.
    #[test]
    fn standard_balance_excludes_deposit_with_zero_redeem_preview() {
        let vault = (940_000, 1_000_000);
        assert_eq!(deposit_loss(vault, 1), (1, 1));
        assert_eq!(least_deposit(vault), 2);
        assert_eq!(deposit_within(vault, 1, 1), None);
        assert_eq!(deposit_within(vault, 2, 1), Some(2));
        assert_eq!(deposit_reach(&[vault], false, None, Some(1), 1, 1), 0);
        assert_eq!(deposit_reach(&[vault], false, None, Some(1), 2, 1), 2);
        // Without a spending limit too.
        assert_eq!(
            deposit_reach(&[vault], false, None, Some(1), 1, u64::MAX),
            0
        );
        assert_eq!(
            deposit_reach(&[vault], false, None, Some(1), 2, u64::MAX),
            2
        );
        // A share unit that redeems for a unit or more mints from the price on.
        assert_eq!(least_deposit((1_500_000, 1_000_000)), 2);
        assert_eq!(least_deposit((1, 1)), 1);
    }

    /// ABI 3 takes each deposit whose loss fits the spending room left: at 1333333 units a
    /// million share units, deposits of 2 and 3 units lose one unit each, so with five units
    /// held, two calls, payments of at most 3 and two units of room they move all five.
    #[test]
    fn standard_balance_combines_unequal_lossy_deposits() {
        let vault = (1_333_333, 1_000_000);
        assert_eq!(deposit_loss(vault, 2), (1, 1));
        assert_eq!(deposit_loss(vault, 3), (2, 1));
        assert_eq!(deposit_reach(&[vault], false, Some(3), Some(2), 5, 2), 5);
        assert_eq!(lossy_deposits(vault, 3, 5, 2, 2), 5);
        // One unit of room pays one of them only.
        assert_eq!(deposit_reach(&[vault], false, Some(3), Some(2), 5, 1), 3);
        // At 2.7 units a share unit, deposits of 6 and 9 lose a unit each: with 15 held, two
        // calls, payments of at most 10 and four units of room they move all 15, where two
        // deposits of 7 and 8 would lose five.
        let vault = (2_700_000, 1_000_000);
        assert_eq!(deposit_loss(vault, 6).1, 1);
        assert_eq!(deposit_loss(vault, 9).1, 1);
        assert_eq!(deposit_loss(vault, 7).1, 2);
        assert_eq!(deposit_loss(vault, 8).1, 3);
        assert_eq!(lossy_deposits(vault, 10, 15, 4, 2), 15);
        assert_eq!(deposit_reach(&[vault], false, Some(10), Some(2), 15, 4), 15);
    }

    /// The approved vault refuses a deposit whose shares do not fit 64 bits: at one unit a million
    /// share units, a deposit-only wallet that holds 20000000000000 units with one call moves at
    /// most 18446744073709 of them, with a spending limit or without.
    #[test]
    fn standard_balance_caps_deposit_at_share_mint_overflow() {
        let vault = (1, 1_000_000);
        assert_eq!(most_deposit(vault), 18_446_744_073_709);
        assert!(deposit_loss(vault, 18_446_744_073_709).0 <= u128::from(u64::MAX));
        assert!(deposit_loss(vault, 18_446_744_073_710).0 > u128::from(u64::MAX));
        for room in [u64::MAX, 1, 0] {
            assert_eq!(
                deposit_reach(&[vault], false, None, Some(1), 20_000_000_000_000, room),
                18_446_744_073_709,
                "room {room}"
            );
        }
        // The shares of every deposit stay in the share mint's supply: two calls move no more.
        assert_eq!(
            supply_reach(
                &[(vault, most_deposit(vault))],
                false,
                None,
                Some(2),
                20_000_000_000_000,
                0
            ),
            18_446_744_073_709
        );
        // At par every amount of 64 bits converts.
        assert_eq!(most_deposit((1, 1)), u64::MAX);
    }

    /// SPL Token refuses a mint that takes the share supply past 64 bits: a deposit-only vault
    /// that holds 5000000 units with one call left and no spending limit, listing one test vault
    /// of one unit a million share units whose share mint holds `u64::MAX - 1000000` units,
    /// deposits 1 unit at most, which mints the million shares left. With an empty share mint it
    /// deposits the whole holding.
    #[test]
    fn standard_balance_caps_deposit_at_share_supply() {
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let (tokenized, data) = tokenized_state_at(&mint, 1);
        let listing = AllowitValue::List(
            vec![AllowitValue::Addr(allowit_core::Address::new(
                tokenized.to_string(),
            ))]
            .into(),
        );
        for (supply, available) in [
            (u64::MAX - 1_000_000, "1"),
            (u64::MAX - 999_999, "0"),
            (u64::MAX, "0"),
            (0, "5000000"),
        ] {
            AFTER.set(vec![
                (
                    "getMultipleAccounts",
                    json!([[tokenized.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
                    json!({"context": {"slot": 12}, "value": [account(vault::TOKENIZED_VAULT_PROGRAM, &data)]}),
                ),
                shares_bank(12, &[(tokenized, &data)], supply),
            ]);
            let observed = vault_holding_in(
                vault::DEVNET_PROGRAM,
                vault::STANDARD,
                false,
                1,
                &[
                    (OPERATIONS, op_names(&["deposit"])),
                    (DESTINATIONS, listing.clone()),
                    (CALL_LIMIT, AllowitValue::Int(1)),
                ],
                vault::Figures::default(),
                None,
            );
            assert_eq!(observed["balance"], available, "supply {supply}");
            assert_eq!(observed["total"], "5000000");
        }
        assert_eq!(supply_cap((1, 1_000_000), u64::MAX - 1_000_000), 1);
        assert_eq!(supply_cap((1, 1_000_000), u64::MAX), 0);
        // Deposits into vaults of different caps: each level of the holding takes the vaults
        // whose caps reach it. A vault capped at 2 units and one at 4 at par move 4 of 10 units
        // with any calls; with transfers the whole holding moves.
        let vaults = [((1, 1), 2), ((1, 1), 4)];
        assert_eq!(supply_reach(&vaults, false, None, None, 10, u64::MAX), 4);
        assert_eq!(supply_reach(&vaults, false, None, Some(1), 3, u64::MAX), 3);
        assert_eq!(supply_reach(&vaults, true, None, None, 10, u64::MAX), 10);
        assert_eq!(supply_reach(&vaults[..1], false, None, Some(3), 10, 0), 2);
    }

    /// ABI 3 takes a mix of lossless and lossy deposits while their losses fit the room: with 11
    /// units held, payments of at most 6, one unit of room and a vault of 5 units a share, a
    /// deposit of 5 and one of 6 move all 11 and lose one unit, with two calls or any number.
    #[test]
    fn standard_balance_combines_lossless_and_lossy_deposits() {
        let vault = (5, 1);
        assert_eq!(deposit_loss(vault, 6), (1, 1));
        assert_eq!(deposit_reach(&[vault], false, Some(6), Some(2), 11, 1), 11);
        assert_eq!(deposit_reach(&[vault], false, Some(6), None, 11, 1), 11);
        // Without room only the lossless deposits of 5 go; with one call one deposit of 6.
        assert_eq!(deposit_reach(&[vault], false, Some(6), Some(2), 11, 0), 10);
        assert_eq!(deposit_reach(&[vault], false, Some(6), Some(1), 11, 1), 6);
        // A transfer of one unit after two lossless deposits of 5 takes a third call.
        assert_eq!(deposit_reach(&[vault], true, Some(6), Some(3), 11, 1), 11);
        assert_eq!(deposit_reach(&[(7, 1)], true, Some(7), Some(2), 11, 4), 11);
    }

    /// A lossless deposit passes a spending limit only while the recorded spending fits it: a
    /// limit lowered below the spending refuses deposits too.
    #[test]
    fn standard_balance_blocks_lossless_deposit_after_limit_is_lowered() {
        let today = OBSERVED_AT / allowit_core::DAY;
        for (limit, day, available) in [
            (LIFETIME_SPENDING_LIMIT, today, "0"),
            (DAILY_SPENDING_LIMIT, today, "0"),
            // The day's spending of an earlier day rolls over.
            (DAILY_SPENDING_LIMIT, today - 1, "5000000"),
            // A stored day ahead of the clock refuses every operation.
            (DAILY_SPENDING_LIMIT, today + 1, "0"),
        ] {
            let figures = vault::Figures {
                spent: 2_000_000,
                day,
                day_spent: 2_000_000,
                ..Default::default()
            };
            let observed = vault_holding_in(
                vault::DEVNET_PROGRAM,
                vault::STANDARD,
                false,
                1,
                &[
                    (limit, AllowitValue::Int(1_000_000)),
                    (OPERATIONS, op_names(&["deposit"])),
                ],
                figures,
                None,
            );
            assert_eq!(observed["balance"], available, "{limit} day {day}");
            assert_eq!(observed["total"], "5000000");
        }
    }

    /// Payments of exactly 400003 or 400005 base units reach a holding of 120000900000 in
    /// 300000 payments of 400003: past the search's budget, the residues give the full sum.
    #[test]
    fn custom_balance_finds_full_sum_beyond_search_budget() {
        use crate::custom_plan::{Cond, Step};
        let exactly = |units: i128| {
            Box::new(Cond::Compare(
                "==",
                Box::new(Cond::Field("amount")),
                Box::new(Cond::Int(units)),
            ))
        };
        let steps = [Step::Assert(Cond::Or(exactly(400_003), exactly(400_005)))];
        let values = std::collections::BTreeMap::new();
        assert_eq!(
            custom_payable(&steps, &values, 120_000_900_000, u64::MAX),
            120_000_900_000
        );
        assert_eq!(most_moved_by_residues(&[(4, 4), (6, 6)], 13, 4), 12);
        assert_eq!(most_moved_by_residues(&[(2, 2), (3, 3)], 1, 2), 0);
        assert_eq!(
            most_moved_by_residues(
                &[(1_000_003, 1_000_003), (1_000_033, 1_000_033)],
                4_000_101,
                1_000_003
            ),
            4_000_072
        );
        assert_eq!(most_moved_by_residues(&[(5, 6)], 19, 5), 18);
        assert_eq!(most_moved_by_residues(&[(5, 6)], 20, 5), 20);
    }

    /// Payments of exactly 1100003 or 1100005 base units reach a holding of 330000900000 in
    /// 300000 payments of 1100003: past the search's budget, with a least amount above the
    /// residues' table, the counts of payments give the full sum.
    #[test]
    fn custom_balance_finds_full_sum_above_residue_limit() {
        use crate::custom_plan::{Cond, Step};
        let exactly = |units: i128| {
            Box::new(Cond::Compare(
                "==",
                Box::new(Cond::Field("amount")),
                Box::new(Cond::Int(units)),
            ))
        };
        let steps = [Step::Assert(Cond::Or(
            exactly(1_100_003),
            exactly(1_100_005),
        ))];
        let values = std::collections::BTreeMap::new();
        assert_eq!(
            custom_payable(&steps, &values, 330_000_900_000, u64::MAX),
            330_000_900_000
        );
        // One unit less: at most 299999 payments, which move the most as payments of 1100005.
        assert_eq!(
            most_moved_by_counts(
                &[(1_100_003, 1_100_003), (1_100_005, 1_100_005)],
                330_000_899_999,
                u64::MAX
            ),
            Some((330_000_399_995, true))
        );
        assert_eq!(
            most_moved_by_counts(&[(4, 4), (6, 6)], 13, u64::MAX),
            Some((12, true))
        );
        assert_eq!(
            most_moved_by_counts(&[(4, 4), (6, 6)], 13, 1),
            Some((6, true))
        );
        assert_eq!(
            most_moved_by_counts(&[(5, 6)], 19, u64::MAX),
            Some((18, true))
        );
        // A million payments of 1 move it all, the first count tried.
        assert_eq!(
            most_moved_by_counts(&[(1, 1_000)], 1_000_000, u64::MAX),
            Some((1_000_000, true))
        );
    }

    /// Payments of exactly 1100003 or 1101104 base units reach a holding of 330000900000 in
    /// 300000 payments of 1100003: more counts of payments than the counts tried lie between
    /// the payments of the largest amount and those of the least, but the first count tried
    /// moves the full sum.
    #[test]
    fn custom_balance_finds_full_sum_above_count_limit() {
        use crate::custom_plan::{Cond, Step};
        let exactly = |units: i128| {
            Box::new(Cond::Compare(
                "==",
                Box::new(Cond::Field("amount")),
                Box::new(Cond::Int(units)),
            ))
        };
        let steps = [Step::Assert(Cond::Or(
            exactly(1_100_003),
            exactly(1_101_104),
        ))];
        let values = std::collections::BTreeMap::new();
        assert_eq!(
            custom_payable(&steps, &values, 330_000_900_000, u64::MAX),
            330_000_900_000
        );
        assert_eq!(
            most_moved_by_counts(
                &[(1_100_003, 1_100_003), (1_101_104, 1_101_104)],
                330_000_900_000,
                u64::MAX
            ),
            Some((330_000_900_000, true))
        );
        // 600000 payments of 1100003 and 400000 of 1101104 move 1100443400000: the two amounts
        // take their exact figure, whatever the counts between them.
        assert_eq!(
            custom_payable(&steps, &values, 1_100_443_400_000, u64::MAX),
            1_100_443_400_000
        );
        assert_eq!(
            most_moved(
                &[(1_100_003, 1_100_003), (1_101_104, 1_101_104)],
                1_100_443_400_000,
                u64::MAX
            ),
            1_100_443_400_000
        );
        // A million payments at most: 600000 and 400000 of them still move it all, and fewer
        // move the most that their counts hold.
        assert_eq!(
            most_moved(
                &[(1_100_003, 1_100_003), (1_101_104, 1_101_104)],
                1_100_443_400_000,
                1_000_000
            ),
            1_100_443_400_000
        );
        assert_eq!(
            most_moved(
                &[(1_100_003, 1_100_003), (1_101_104, 1_101_104)],
                1_100_443_400_000,
                10
            ),
            11_011_040
        );
        // A third amount of 2202208, two payments of 1101104, adds no sum: without a call limit
        // the two others still take their exact figure, the whole holding.
        let three = [Step::Assert(Cond::Or(
            exactly(1_100_003),
            Box::new(Cond::Or(exactly(1_101_104), exactly(2_202_208))),
        ))];
        assert_eq!(
            custom_payable(&three, &values, 1_100_443_400_000, u64::MAX),
            1_100_443_400_000
        );
        assert_eq!(
            without_sums(vec![
                (1_100_003, 1_100_003),
                (1_101_104, 1_101_104),
                (2_202_208, 2_202_208)
            ]),
            vec![(1_100_003, 1_100_003), (1_101_104, 1_101_104)]
        );
        // Under a call limit that binds, the third amount takes fewer calls.
        assert_eq!(
            most_moved(
                &[
                    (1_100_003, 1_100_003),
                    (1_101_104, 1_101_104),
                    (2_202_208, 2_202_208)
                ],
                1_100_443_400_000,
                10
            ),
            22_022_080
        );
        // Payments of exactly 1310720, 270270464 or 270532609 units: none is a sum of two of the
        // others, and the least amount takes too many residues. 220002 payments of 270270464
        // move the whole holding, which three ranges take as their exact figure.
        let wide = [Step::Assert(Cond::Or(
            exactly(1_310_720),
            Box::new(Cond::Or(exactly(270_270_464), exactly(270_532_609))),
        ))];
        assert_eq!(
            custom_payable(&wide, &values, 59_460_042_620_928, u64::MAX),
            59_460_042_620_928
        );
        let points: [(u64, u64); 3] = [
            (1_310_720, 1_310_720),
            (270_270_464, 270_270_464),
            (270_532_609, 270_532_609),
        ];
        assert_eq!(
            three_ranges_most(
                &points.map(|(low, high)| (u128::from(low), u128::from(high))),
                59_460_042_620_928,
                u128::from(u64::MAX)
            ),
            Some(59_460_042_620_928)
        );
    }

    /// The figure of three ranges agrees with a count of every triple of counts.
    #[test]
    fn three_ranges_match_every_count() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |most: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % most
        };
        for _ in 0..2_000 {
            let mut ranges = [(0, 0); 3];
            for range in &mut ranges {
                let low = 1 + next(12);
                *range = (low, low + next(4) * next(2));
            }
            let room = next(90);
            let calls = next(12);
            let mut brute = 0;
            for n1 in 0..=calls {
                for n2 in 0..=calls - n1 {
                    for n3 in 0..=calls - n1 - n2 {
                        let [a, b, c] = ranges;
                        if n1 * a.0 + n2 * b.0 + n3 * c.0 <= room {
                            brute = brute.max(n1 * a.1 + n2 * b.1 + n3 * c.1);
                        }
                    }
                }
            }
            let wide = ranges.map(|(low, high)| (u128::from(low), u128::from(high)));
            let exact = three_ranges_most(&wide, u128::from(room), u128::from(calls)).unwrap();
            assert_eq!(
                exact.min(u128::from(room)),
                u128::from(brute.min(room)),
                "{ranges:?} {room} {calls}"
            );
        }
    }

    /// The exact figure of one or two ranges agrees with a count of every pair of counts.
    #[test]
    fn two_ranges_match_every_count() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |most: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % most
        };
        for _ in 0..4_000 {
            let l1 = 1 + next(12);
            let h1 = l1 + next(4) * next(2);
            let l2 = 1 + next(12);
            let h2 = l2 + next(4) * next(2);
            let room = next(90);
            let calls = next(12);
            let mut brute = 0;
            for n1 in 0..=calls {
                for n2 in 0..=calls - n1 {
                    if n1 * l1 + n2 * l2 <= room {
                        brute = brute.max(n1 * h1 + n2 * h2);
                    }
                }
            }
            let ranges = [
                (u128::from(l1), u128::from(h1)),
                (u128::from(l2), u128::from(h2)),
            ];
            let exact = two_ranges_most(&ranges, u128::from(room), u128::from(calls));
            assert_eq!(exact, Some(u128::from(brute)), "{ranges:?} {room} {calls}");
            let single = (0..=calls)
                .filter(|n| n * l1 <= room)
                .map(|n| n * h1)
                .max()
                .unwrap_or(0);
            assert_eq!(
                two_ranges_most(&ranges[..1], u128::from(room), u128::from(calls)),
                Some(u128::from(single))
            );
            assert_eq!(
                most_moved(&[(l1, h1), (l2, h2)], room, calls),
                brute.min(room)
            );
        }
        for _ in 0..4_000 {
            let n = 1 + i128::from(next(30));
            let m = 1 + i128::from(next(20));
            let a = i128::from(next(41)) - 20;
            let b = i128::from(next(41)) - 20;
            let c = i128::from(next(50));
            let d = i128::from(next(50));
            let brute = (0..n).map(|x| a * x + b * ((c * x + d) / m)).max().unwrap();
            assert_eq!(
                max_linear_floor(n, m, a, b, c, d),
                Some(brute),
                "{n} {m} {a} {b} {c} {d}"
            );
        }
    }

    /// Core's payment limit decodes its value first: a value of another type refuses every
    /// transfer of a shared rules wallet.
    #[test]
    fn custom_balance_is_zero_when_payment_limit_has_wrong_type() {
        use crate::custom_plan::Step;
        let steps = [Step::Rule {
            rule: PAYMENT_LIMIT,
            key: "cap".into(),
        }];
        for (cap, available) in [
            (AllowitValue::Bool(true), "0"),
            (AllowitValue::Str("1000000".into()), "0"),
            (AllowitValue::Int(-1), "0"),
            (AllowitValue::Int(1_000_000), "5000000"),
        ] {
            let observed = rules_vault_holding(
                Default::default(),
                rules_check_state(&steps, &[("cap", cap.clone())]),
            );
            assert_eq!(observed["balance"], available, "{cap:?}");
            assert_eq!(observed["total"], "5000000");
        }
    }
}
