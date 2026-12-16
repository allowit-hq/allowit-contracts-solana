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
        (total.min(allowance), total, None, None)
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
        let available = if state.paused || frozen || !values_held {
            0
        } else {
            total
        };
        (
            available,
            total,
            (state.kind == vault::STANDARD).then_some(state),
            custom_rules,
        )
    };
    let observed_at = rpc
        .block_time(slot)
        .map_err(|e| e.to_string())?
        .ok_or("The RPC did not date the finalized balance observation")?;
    if let Some(state) = standard_state {
        let daily_remaining =
            |limit: i128, used| daily_left(limit, used, state.figures.day, observed_at);
        // The vault spends its token by a transfer or, where its program runs vault operations,
        // a deposit into a tokenized vault. Without a list of operations it runs both.
        let (transfers, deposits) = state
            .rules
            .iter()
            .zip(&state.params)
            .find_map(|(&rule, param)| {
                match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
                    (
                        Some(OPERATIONS),
                        vault::Param::Operations(vault::Operations::Names(names)),
                    ) => {
                        let named = |op: &str| names.iter().any(|name| name == op);
                        Some((named("transfer"), named("deposit")))
                    }
                    _ => None,
                }
            })
            .unwrap_or((true, true));
        // The tokenized vaults that a deposit may go to, each with its share price and the
        // share units of one share.
        let deposit_vaults = if deposits
            && vault::runs_vault_ops(&account.owner)
            && lossless_deposit_fits(&state, observed_at)
        {
            deposit_vaults(rpc, &state, &mint)?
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
            balance = deposit_reach(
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
                let remaining = custom_remaining(&steps, &values, &figures, observed_at, &mint);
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

/// The tokenized vaults that the destinations rule of the Standard vault `state` admits a
/// deposit of its mint `mint` to, each as its share price and the share units of one share: a
/// deposit names the state of the tokenized vault as its recipient, so a list of destinations
/// admits the states that it lists of tokenized vaults of the approved program for that mint.
/// Without the rule a deposit may go to any tokenized vault of the mint, and anyone may open
/// one at par, whose deposits lose nothing: one share for one unit. An empty list refuses every
/// operation, which the caller counts. The share price is the one that the read observes.
fn deposit_vaults(
    rpc: &Rpc,
    state: &VaultState,
    mint: &Address,
) -> Result<Vec<(u64, u64)>, String> {
    let listed = state
        .rules
        .iter()
        .zip(&state.params)
        .find_map(|(&rule, param)| {
            match (STANDARD_PARAMS.get(usize::from(rule)).copied(), param) {
                (Some(DESTINATIONS), vault::Param::Addresses(keys)) => Some(keys),
                _ => None,
            }
        });
    let Some(keys) = listed.filter(|keys| !keys.is_empty()) else {
        return Ok(vec![(1, 1)]);
    };
    let keys: Vec<Address> = keys
        .iter()
        .map(|key| Address::new_from_array(*key))
        .collect();
    let mut found = Vec::new();
    for chunk in keys.chunks(100) {
        let (_, accounts) = rpc.accounts_of_one_bank(chunk).map_err(|e| e.to_string())?;
        for (address, account) in chunk.iter().zip(&accounts) {
            let Some(account) = account
                .as_ref()
                .filter(|account| account.owner == vault::TOKENIZED_VAULT_PROGRAM)
            else {
                continue;
            };
            if let Ok(tokenized) =
                crate::price::TestVault::decode(address, &account.owner, &account.data)
                && tokenized.asset_mint == *mint
                && !found.contains(&(tokenized.share_price, tokenized.one_share()))
            {
                found.push((tokenized.share_price, tokenized.one_share()));
            }
        }
    }
    Ok(found)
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

/// The least amount whose deposit into the tokenized vault `vault` loses nothing: every
/// lossless deposit is a multiple of it (`price / gcd(price, share)`).
fn lossless_unit((price, share): (u64, u64)) -> u64 {
    let (mut a, mut b) = (price, share);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    price / a
}

/// How many of the largest amounts of a payment [`deposit_reach`] tries for a deposit that loses
/// some units.
const LOSSY_AMOUNTS: u64 = 64;

/// The most that a Standard vault that deposits into one of the tokenized vaults `vaults`, and
/// makes transfers where `transfers`, moves of `cap`, the holding within its other limits, with
/// each payment at most `largest`, at most `calls` payments, and `room` left of its spending
/// limits (`u64::MAX` without one). ABI 3 charges a transfer's amount and a deposit's
/// conversion loss to the spending limits, and a deposit mints at least one share.
///
/// Without a spending limit a deposit moves any amount that mints a share, so the payments
/// take their amounts from those ranges ([`most_moved`]). With one, the deposits that lose
/// nothing (the multiples of each vault's [`lossless_unit`]) move what they reach for free; the
/// room then pays for transfers, which move any amount it holds, or for payments of what the
/// free deposits leave: transfers, or deposits of one amount, as many as their loss
/// fits the room, among the [`LOSSY_AMOUNTS`] largest amounts of a payment. A sum that payments
/// of several such amounts make up together is not counted: the figure is then less than the
/// vault may move, never more.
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
                .filter_map(|&(price, share)| {
                    // The least amount that mints a share.
                    let least = u64::try_from(u128::from(price).div_ceil(u128::from(share)))
                        .unwrap_or(u64::MAX);
                    (least <= top).then_some((least, top))
                })
                .collect()
        };
        return most_moved(&ranges, cap, call_count);
    }
    // The free deposits: what they move, and the payments that it takes.
    let units: Vec<u64> = vaults
        .iter()
        .map(|&vault| lossless_unit(vault))
        .filter(|unit| *unit <= top)
        .collect();
    let (free, used) = match calls {
        None if units.is_empty() => (0, 0),
        None => {
            let points: Vec<(u64, u64)> = units.iter().map(|&unit| (unit, unit)).collect();
            (most_moved(&points, cap, u64::MAX), 0)
        }
        Some(calls) => units
            .iter()
            .map(|&unit| {
                let chunk = top / unit * unit;
                let free = cap.min(calls.saturating_mul(chunk)) / unit * unit;
                (free, free.div_ceil(chunk))
            })
            .max()
            .unwrap_or((0, 0)),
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
        // Deposits of one amount that loses some units, as many as the room pays: the largest
        // amounts that one payment may take, down to the next lossless amount.
        let most = left.min(top);
        for &vault in vaults {
            let span = lossless_unit(vault).min(LOSSY_AMOUNTS);
            for amount in (most.saturating_sub(span - 1).max(1)..=most).rev() {
                let (shares, loss) = deposit_loss(vault, amount);
                if shares == 0 {
                    break;
                }
                let paid = room.checked_div(loss).unwrap_or(u64::MAX);
                let count = paid.min(calls_after).min(left / amount);
                extra = extra.max(count.saturating_mul(amount));
            }
        }
        best = best.max(free + extra);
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
/// own mint only.
fn custom_remaining(
    steps: &[custom_plan::Step],
    values: &std::collections::BTreeMap<String, PolicyValue>,
    figures: &vault::Figures,
    observed_at: u64,
    mint: &Address,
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
                    (DESTINATIONS, AllowitValue::List(items)) if items.as_slice().is_empty() => 0,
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
/// at most [`MAX_RESIDUES`]; otherwise, where few counts of payments are left to try,
/// [`most_moved_by_counts`] does. Otherwise the figure is the most that the search found, which
/// payments do move.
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
            most_moved_by_counts(&ranges, cap, calls).map_or(found, |exact| exact.max(found))
        }
        _ => found,
    }
}

/// The most counts of payments that [`most_moved_by_counts`] tries.
const MAX_COUNTS: u64 = 256;

/// The largest sum of at most `cap` that at most `calls` payments move, each of an amount of
/// one of `ranges` (each with its least amount at most `cap`), or `None` where more than
/// [`MAX_COUNTS`] counts of payments are to be tried. With `l` the least amount of a range and
/// `h` the largest, `n` payments that all take `h` move `n h`, the most for `n`, while `n h`
/// fits `cap`. A larger `n`, up to `cap / l`, moves `n l` and what at most `n` payments add on
/// top of it, each of an amount of a range less `l` (the payment of `l` adds nothing): the
/// search of [`most_moved`] over those smaller amounts, within `cap - n l`.
fn most_moved_by_counts(ranges: &[(u64, u64)], cap: u64, calls: u64) -> Option<u64> {
    let least = ranges.iter().map(|range| range.0).min()?;
    let top = ranges.iter().map(|range| range.1).max()?.min(cap);
    let most = (cap / least).min(calls);
    let all_top = (cap / top).min(most);
    if most - all_top > MAX_COUNTS {
        return None;
    }
    let added: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|&(low, high)| {
            let high = high.min(cap) - least;
            let low = (low - least).max(1);
            (low <= high).then_some((low, high))
        })
        .collect();
    let mut best = all_top * top;
    for count in (all_top + 1..=most).rev() {
        let base = count * least;
        let more = moved(&added, cap - base, count, false);
        best = best.max(base + more);
        if best == cap {
            break;
        }
    }
    Some(best)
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
        /// The exchanges of a read after the observation's block time: the accounts that a
        /// Standard vault's destinations list, read for a deposit.
        static AFTER: std::cell::RefCell<Vec<Exchange>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn read(holder: Address, banks: impl IntoIterator<Item = Exchange>, slot: u64) -> Value {
        let genesis = (
            "getGenesisHash",
            json!([]),
            json!(DEVNET.trim_start_matches("solana:")),
        );
        let time = ("getBlockTime", json!([slot]), json!(OBSERVED_AT));
        let exchanges = std::iter::once(genesis)
            .chain(banks)
            .chain([time])
            .chain(AFTER.take())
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
        for (delegate, held, expected) in [
            (
                wallet.delegate(),
                account(TOKEN_PROGRAM, &multisig),
                "2000000",
            ),
            (wallet.paused_delegate(), Value::Null, "0"),
        ] {
            let mut data = token(wallet.owner, 3_000_000);
            data[72..76].copy_from_slice(&1_u32.to_le_bytes());
            data[76..108].copy_from_slice(delegate.as_ref());
            data[121..129].copy_from_slice(&2_000_000_u64.to_le_bytes());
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
            assert_eq!(observed["balance"], expected);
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
                AllowitValue::Int(2_000_000),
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
            AFTER.set(vec![(
                "getMultipleAccounts",
                json!([named, {"encoding": "base64", "commitment": "finalized"}]),
                json!({"context": {"slot": 12}, "value": accounts}),
            )]);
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
            AFTER.set(vec![(
                "getMultipleAccounts",
                json!([[tokenized.to_string()], {"encoding": "base64", "commitment": "finalized"}]),
                json!({"context": {"slot": 12}, "value": [account(vault::TOKENIZED_VAULT_PROGRAM, &data)]}),
            )]);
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
            Some(330_000_399_995)
        );
        assert_eq!(
            most_moved_by_counts(&[(4, 4), (6, 6)], 13, u64::MAX),
            Some(12)
        );
        assert_eq!(most_moved_by_counts(&[(4, 4), (6, 6)], 13, 1), Some(6));
        assert_eq!(most_moved_by_counts(&[(5, 6)], 19, u64::MAX), Some(18));
        assert_eq!(
            most_moved_by_counts(&[(1, 1_000)], 1_000_000, u64::MAX),
            None
        );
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
