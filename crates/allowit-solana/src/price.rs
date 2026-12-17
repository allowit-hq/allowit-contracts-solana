//! The `price` evidence function of the Solana rail: what a share of an Allowit test vault pays
//! now. A server policy calls `allowit::price`, and `allowit price VAULT` asks the same function.
//!
//! On this rail the function prices the shares of the Devnet test vault only
//! (`programs/test-vault`): selling a share is a redeem, and the vault itself names the price.
//! The rail reads no order book and no pool: any other `from` is refused, so no swap is priced
//! here.
//!
//! What an observation rests on:
//! - **The approved program.** On Devnet the rail approves the test vault program that this
//!   repository deployed ([`networks::TEST_VAULT_DEVNET`]). A host may approve another one in
//!   its own configuration (`testVaultProgram` of its facts); a caller's argument never names
//!   it. A state account that another program owns is refused: an account says nothing true of
//!   itself by naming its own program.
//! - **One finalized bank.** The vault's state, its asset account and the holder's share
//!   account come from one `getMultipleAccounts` read of the finalized bank. The observation's
//!   time is the time of that bank's block, and its slot is the answer's `vault.ledger`. The RPC
//!   must name the network's genesis hash first: another ledger can hold copies of the accounts.
//! - **A quote is not depth.** `price` and `paid` are what the program's `PreviewRedeem`
//!   computes, with the program's rounding (down). `depth` is the amount that the vault can
//!   redeem in that bank: the asked shares when the price is inside the band, the redeem pays
//!   more than nothing, the vault's asset account holds what it pays, that many shares exist
//!   and, when a holder is named, the holder has them; zero otherwise. The vault's state and
//!   its share mint are no holder: the program signs no burn of shares that they hold. Without
//!   a holder, `executable` says that the vault pays for the shares and that they exist, not
//!   who holds them. `vault.executable` says
//!   whether the vault can redeem them, whatever the band is; `vault.reserves` says what the
//!   asset account holds and `vault.shareSupply` the shares that exist.
//!
//! Prices are units of the vault's asset for each share, in display units, scaled by [`SCALE`].
//! The answer is Core's common form of a price observation (`vendor::price::PriceObservation`),
//! which states the precision of the asset and of the shares: a host reads that form and none
//! of this rail's own. `vault.code` is the approved program.
use crate::native::TOKEN_PROGRAM;
use crate::networks;
use crate::owner::{Account, Ledger as _};
use crate::rpc::Rpc;
use crate::x402::associated_token_account;
use allowit_core::vendor::price::{PRICE_SCALE, PriceObservation, VaultObservation};
use serde_json::Value;
use solana_address::Address;

/// The name under which policies call this function.
pub const FUNCTION: &str = allowit_core::vendor::price::FUNCTION;
/// Prices are scaled as Core's common form scales them.
pub const SCALE: u128 = PRICE_SCALE as u128;
/// The host's fact that names the test vault program that it approves for the network, in place
/// of the one that the rail approves.
pub const APPROVED_PROGRAM: &str = "testVaultProgram";
/// The public RPC of Solana Devnet, read when the host names no RPC of its own.
pub const PUBLIC_DEVNET_RPC: &str = "https://api.devnet.solana.com";

/// The first bytes of a test vault's state: the layout's name and its version.
pub const TAG: [u8; 8] = *b"alwtvlt\x01";
/// The size of a test vault's state.
pub const STATE_LEN: usize = 148;
/// The first seed of a test vault's state; the admin and the name follow.
pub const VAULT_SEED: &[u8] = b"allowit-test-vault";
/// The first seed of a test vault's share mint; the state follows.
pub const SHARES_SEED: &[u8] = b"shares";
/// The size of an SPL Token mint.
const MINT_LEN: usize = 82;
/// The size of an SPL Token account.
const TOKEN_ACCOUNT_LEN: usize = 165;
/// Most decimals of a price read: ten to their power fits 64 bits.
const MAX_DECIMALS: u8 = 18;

/// A price band: the expected price, scaled by [`SCALE`], and the slip in basis points.
pub type Band = Option<(u128, u32)>;

/// The state of a test vault, as `programs/test-vault` writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestVault {
    /// The address of the state.
    pub address: Address,
    /// The program that owns the state.
    pub program: Address,
    pub admin: Address,
    pub asset_mint: Address,
    pub share_mint: Address,
    pub asset_decimals: u8,
    pub share_decimals: u8,
    /// Asset base units for one share (ten to the share decimals in share units).
    pub share_price: u64,
}

fn key(data: &[u8], at: usize) -> Address {
    let bytes: [u8; 32] = data[at..at + 32].try_into().expect("32 bytes");
    Address::from(bytes)
}

impl TestVault {
    /// Read the state account at `address`, owned by `program`. It refuses bytes of another
    /// layout and a state that is not at the address that `program` derives from its seeds, or
    /// whose share mint is not.
    pub fn decode(address: &Address, program: &Address, data: &[u8]) -> Result<Self, String> {
        if data.len() != STATE_LEN || data[..8] != TAG {
            return Err(format!(
                "{address} is not the state of an Allowit test vault; name the state address of a deployed test vault"
            ));
        }
        let (bump, shares_bump) = (data[8], data[9]);
        let (asset_decimals, share_decimals) = (data[10], data[11]);
        let admin = key(data, 12);
        let name = &data[108..140];
        let derived = |seeds: &[&[u8]]| Address::create_program_address(seeds, program).ok();
        if derived(&[VAULT_SEED, admin.as_ref(), name, &[bump]]) != Some(*address) {
            return Err(format!(
                "{address} is not at the address that its program {program} derives for a test vault"
            ));
        }
        let share_mint = key(data, 76);
        if derived(&[SHARES_SEED, address.as_ref(), &[shares_bump]]) != Some(share_mint) {
            return Err(format!(
                "The test vault {address} names a share mint that its program {program} does not derive"
            ));
        }
        if asset_decimals > MAX_DECIMALS || share_decimals > MAX_DECIMALS {
            return Err(format!(
                "The test vault {address} names unreadable decimals"
            ));
        }
        let share_price = u64::from_le_bytes(data[140..148].try_into().expect("8 bytes"));
        if share_price == 0 {
            return Err(format!("The test vault {address} has no share price"));
        }
        Ok(Self {
            address: *address,
            program: *program,
            admin,
            asset_mint: key(data, 44),
            share_mint,
            asset_decimals,
            share_decimals,
            share_price,
        })
    }

    /// Share units in one share.
    pub fn one_share(&self) -> u64 {
        10u64.pow(self.share_decimals.into())
    }

    /// The asset base units that redeeming `shares` pays now, as the program's `PreviewRedeem`
    /// computes them: rounded down. `None` when they do not fit 64 bits.
    pub fn preview_redeem(&self, shares: u64) -> Option<u64> {
        let paid = u128::from(shares) * u128::from(self.share_price) / u128::from(self.one_share());
        u64::try_from(paid).ok()
    }

    /// The shares that depositing `assets` mints now, as the program's `PreviewDeposit` computes
    /// them: rounded down. `None` when they do not fit 64 bits.
    pub fn preview_deposit(&self, assets: u64) -> Option<u64> {
        let minted =
            u128::from(assets) * u128::from(self.one_share()) / u128::from(self.share_price);
        u64::try_from(minted).ok()
    }

    /// What `paid` asset base units for `shares` share units are per share, in display units,
    /// scaled by [`SCALE`]; rounded down.
    pub fn display_price(&self, paid: u64, shares: u64) -> Option<u128> {
        let asset_unit = 10u128.pow(self.asset_decimals.into());
        u128::from(paid)
            .checked_mul(u128::from(self.one_share()))?
            .checked_mul(SCALE)?
            .checked_div(u128::from(shares).checked_mul(asset_unit)?)
    }
}

/// One observation of a test vault, in the shape that hosts read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub vault: TestVault,
    /// The asset's code when this rail lists it, such as `USDC`.
    pub asset_code: Option<&'static str>,
    /// What one share pays, in display units, scaled by [`SCALE`].
    pub price: u128,
    /// The share units that `price` and `paid` are for.
    pub shares: u64,
    /// What redeeming `shares` pays now, in asset base units.
    pub paid: u64,
    /// Whether the price is inside the host's band; true without one.
    pub inside: bool,
    /// What the vault's asset account holds in the observed bank, in asset base units.
    pub reserves: u64,
    /// The share units that exist in the observed bank: the supply of the share mint.
    pub share_supply: u64,
    /// The slot of the finalized bank that every account of the observation was read from.
    pub slot: u64,
    /// The holder's share units and what redeeming them pays now.
    pub held: Option<(u64, u64)>,
    /// The time of the finalized block that the observation read.
    pub observed_at: u64,
}

impl Observation {
    /// Whether the vault can redeem `shares` in the observed bank: the program refuses a redeem
    /// that pays nothing and one that pays more than its asset account holds, and nobody can
    /// burn more shares than exist, or than the named holder has. The host's band has no part
    /// in it: a vault can redeem at a price that the host does not accept.
    pub fn executable(&self) -> bool {
        self.paid > 0
            && self.reserves >= self.paid
            && self.share_supply >= self.shares
            && self.held.is_none_or(|(held, _)| held >= self.shares)
    }

    /// The observation in Core's common form, which is all that a host reads. The program is
    /// the code that the host approved: [`observe_vault`] reads a vault only as an account of
    /// that program. The ledger is the slot of the one finalized bank of every figure.
    pub fn common(&self) -> PriceObservation {
        let v = &self.vault;
        let units = |amount: u64| i128::from(amount);
        PriceObservation {
            // A price that does not fit is no price: the read refuses it before this point.
            price: i128::try_from(self.price).unwrap_or(i128::MAX),
            // Depth is what the vault can redeem in the observed bank at a price inside the
            // band, not the quote alone.
            depth: if self.inside && self.executable() {
                units(self.shares)
            } else {
                0
            },
            trade_average: 0,
            trades: 0,
            observed_at: self.observed_at,
            source: format!("{} test vault state, program {}", v.address, v.program),
            vault: Some(VaultObservation {
                asset: v.asset_mint.to_string(),
                asset_code: self.asset_code.map(str::to_owned),
                asset_decimals: v.asset_decimals,
                share_decimals: v.share_decimals,
                shares: units(self.shares),
                paid: units(self.paid),
                executable: self.executable(),
                ledger: self.slot,
                code: Some(v.program.to_string()),
                reserves: Some(units(self.reserves)),
                share_supply: Some(units(self.share_supply)),
                held: self.held.map(|(held, _)| units(held)),
                held_value: self.held.map(|(_, value)| units(value)),
            }),
        }
    }

    /// The common form as the value that the `price` function answers.
    pub fn to_json(&self) -> Value {
        self.common()
            .to_value()
            .expect("an observation of integers and text encodes")
    }
}

/// The code of the asset that `mint` is on `network`, when this rail lists it.
fn asset_code(network: &str, mint: &Address) -> Option<&'static str> {
    let mint = mint.to_string();
    networks::tokens(network)
        .iter()
        .find(|token| token.issuer == Some(mint.as_str()))
        .map(|token| token.code)
}

/// The supply of the share mint `mint` of the test vault at `vault`: an initialized SPL Token
/// mint whose authority is the vault's state, or `None`.
pub(crate) fn share_supply(mint: Option<&Account>, vault: &Address) -> Option<u64> {
    mint.filter(|mint| {
        mint.owner == TOKEN_PROGRAM
            && mint.data.len() == MINT_LEN
            && mint.data[..4] == [1, 0, 0, 0]
            && key(&mint.data, 4) == *vault
            && mint.data[45] == 1
    })
    .map(|mint| u64::from_le_bytes(mint.data[36..44].try_into().expect("8 bytes")))
}

/// The amount of the token account `account`, when it is an initialized SPL Token account of
/// `mint` that `holder` owns.
fn token_amount(account: &Account, mint: &Address, holder: &Address) -> Option<u64> {
    (account.owner == TOKEN_PROGRAM
        && account.data.len() == TOKEN_ACCOUNT_LEN
        && key(&account.data, 0) == *mint
        && key(&account.data, 32) == *holder
        && account.data[108] == 1)
        .then(|| u64::from_le_bytes(account.data[64..72].try_into().expect("8 bytes")))
}

/// Observe what redeeming `shares` share units of the test vault at `vault` pays; without
/// `shares`, one whole share. The vault's state must be owned by `program`, the test vault
/// program that the host approved. `to`, when given, must be the vault's asset, by code or by
/// mint. With `holder`, the observation adds the shares in the holder's associated token account
/// and what they pay. Every account is read from one finalized bank.
#[allow(clippy::too_many_arguments)]
pub fn observe_vault(
    chain: &Rpc,
    network: &str,
    program: &Address,
    vault: &Address,
    to: Option<&str>,
    shares: Option<u64>,
    band: Band,
    holder: Option<&Address>,
) -> Result<Observation, String> {
    let gave = |e: allowit_core::vendor::error::Error| {
        format!("The Solana RPC gave no finalized account of the test vault {vault}: {e}")
    };
    let decode = |account: &Account| {
        if account.owner != *program {
            return Err(format!(
                "{vault} is owned by {}, not by the test vault program {program} that this host approved",
                account.owner
            ));
        }
        TestVault::decode(vault, program, &account.data)
    };
    // The figures are of the network only when the endpoint serves its ledger: a host's own
    // RPC may serve another ledger that holds copies of the same accounts.
    let genesis = chain
        .0
        .call("getGenesisHash", serde_json::json!([]))
        .map_err(|e| format!("The Solana RPC gave no genesis hash: {e}"))?;
    let id = network.strip_prefix("solana:").unwrap_or_default();
    if id.is_empty() || !genesis.as_str().is_some_and(|hash| hash.starts_with(id)) {
        return Err(format!(
            "The Solana RPC serves another ledger than {network}; name an RPC of {network}"
        ));
    }
    // The vault's state can sign no burn of shares that it holds itself.
    if holder == Some(vault) {
        return Err(format!(
            "The test vault {vault} redeems no shares of its own; name another holder"
        ));
    }
    // A first read names the asset, whose account the bank read below needs.
    let first = chain.account(vault).map_err(gave)?.ok_or_else(|| {
        format!(
            "The Solana RPC holds no account at {vault}; name the state address of a deployed test vault"
        )
    })?;
    let named = decode(&first)?;
    // Nor can its share mint, the program's other address.
    if holder == Some(&named.share_mint) {
        return Err(format!(
            "The share mint of the test vault {vault} redeems no shares; name another holder"
        ));
    }
    let asset_account = associated_token_account(vault, &named.asset_mint);
    let share_account = holder.map(|holder| associated_token_account(holder, &named.share_mint));
    let mut addresses = vec![*vault, asset_account, named.share_mint];
    addresses.extend(share_account);
    // One finalized bank for the state, the reserves and the holder's shares.
    let (slot, accounts) = chain.accounts_of_one_bank(&addresses).map_err(gave)?;
    let state = decode(accounts[0].as_ref().ok_or_else(|| {
        format!("The test vault {vault} left the ledger during the read; read it again")
    })?)?;
    if (state.asset_mint, state.share_mint) != (named.asset_mint, named.share_mint) {
        return Err(format!(
            "The test vault {vault} changed during the read; read it again"
        ));
    }
    let reserves = accounts[1]
        .as_ref()
        .and_then(|account| token_amount(account, &state.asset_mint, vault))
        .ok_or_else(|| {
            format!("{asset_account} is not the asset account of the test vault {vault}")
        })?;
    let share_supply = share_supply(accounts[2].as_ref(), vault).ok_or_else(|| {
        format!(
            "{} is not the share mint of the test vault {vault}",
            state.share_mint
        )
    })?;
    let code = asset_code(network, &state.asset_mint);
    if let Some(to) = to
        && to != state.asset_mint.to_string()
        && Some(to) != code
    {
        return Err(format!(
            "The test vault {vault} holds {}, not {to}",
            state.asset_mint
        ));
    }
    let shares = shares.unwrap_or(state.one_share());
    if shares == 0 {
        return Err("A price observation needs a positive amount".into());
    }
    let overflow = || "The price observation overflows".to_string();
    let paid = state.preview_redeem(shares).ok_or_else(overflow)?;
    // The common form holds a price as a signed integer.
    let price = state
        .display_price(paid, shares)
        .filter(|price| i128::try_from(*price).is_ok())
        .ok_or_else(overflow)?;
    let inside = match band {
        Some((expected, slip)) => {
            let slip = u128::from(slip.min(10_000));
            matches!(
                (
                    price.checked_mul(10_000),
                    expected.checked_mul(10_000 - slip),
                    expected.checked_mul(10_000 + slip),
                ),
                (Some(p), Some(floor), Some(ceiling)) if p >= floor && p <= ceiling
            )
        }
        None => true,
    };
    let held = match (holder, share_account) {
        (Some(holder), Some(at)) => {
            let held = match accounts[3].as_ref() {
                None => 0,
                Some(account) => {
                    token_amount(account, &state.share_mint, holder).ok_or_else(|| {
                        format!(
                            "{at} is not the share account of {holder} in the test vault {vault}"
                        )
                    })?
                }
            };
            let worth = state.preview_redeem(held).ok_or_else(overflow)?;
            Some((held, worth))
        }
        _ => None,
    };
    let observed_at = chain
        .block_time(slot)
        .map_err(|e| format!("The Solana RPC gave no time for the finalized block: {e}"))?
        .ok_or(
            "The Solana RPC gave no time for the finalized block; try again or name another RPC",
        )?;
    Ok(Observation {
        vault: state,
        asset_code: code,
        price,
        shares,
        paid,
        inside,
        reserves,
        share_supply,
        slot,
        held,
        observed_at,
    })
}

/// The test vault program whose vaults a price read on `network` accepts: the host's
/// `testVaultProgram` when its facts name one, or the program that the rail approves there.
pub fn approved_program(network: &str, facts: &Value) -> Result<Address, String> {
    let named = match &facts[APPROVED_PROGRAM] {
        Value::Null => networks::test_vault_program(network).ok_or_else(|| {
            format!(
                "No test vault program is approved on {network}: the host's configuration names none as `{APPROVED_PROGRAM}`, so the Solana rail observes no vault price"
            )
        })?,
        Value::String(named) => named.as_str(),
        _ => "",
    };
    named.parse().map_err(|_| {
        format!(
            "The host's `{APPROVED_PROGRAM}` is not a Solana address; correct the host's configuration"
        )
    })
}

/// The `price` function of a server policy. `from` is the state address of a test vault;
/// `amount` (share units), `to`, `holder` and the band (`price`, `slip`) are optional. The host
/// may approve a test vault program of its own as `testVaultProgram` in its facts; otherwise the
/// program that the rail approves on the network is read ([`approved_program`]). A caller's
/// argument never names it. The host may name its own Solana RPC as `rpc` in its facts;
/// otherwise the public Devnet RPC is read.
pub fn price(args: &Value, facts: &Value) -> Result<Value, String> {
    let network = match (facts["network"].as_str(), args["network"].as_str()) {
        (Some(host), Some(asked)) if host != asked => {
            return Err("A price observation is for the network of its policy".into());
        }
        (Some(network), _) | (None, Some(network)) => network,
        (None, None) => return Err("A price observation needs `network`".into()),
    };
    networks::network(network).map_err(|e| e.to_string())?;
    let band = match (args["price"].as_str(), args["slip"].as_u64()) {
        (Some(price), Some(slip)) => Some((
            price
                .parse::<u128>()
                .ok()
                .filter(|price| *price > 0)
                .ok_or("A price band needs a positive decimal `price`")?,
            u32::try_from(slip)
                .ok()
                .filter(|slip| *slip <= 10_000)
                .ok_or("A price band needs `slip` in basis points")?,
        )),
        _ => None,
    };
    let shares = match args["amount"].as_str() {
        Some(text) => Some(
            text.parse()
                .map_err(|_| "A price observation needs a decimal `amount` of share units")?,
        ),
        None => None,
    };
    let from = args["from"]
        .as_str()
        .ok_or("A price observation needs `from`")?;
    if networks::tokens(network)
        .iter()
        .any(|token| token.code == from || token.issuer == Some(from))
    {
        return Err(format!(
            "The Solana rail reads no order book; it prices the shares of an Allowit test vault, not {from}"
        ));
    }
    let vault: Address = from
        .parse()
        .map_err(|_| format!("{from} is not a Solana address"))?;
    let holder: Option<Address> = match args["holder"].as_str() {
        Some(text) => Some(
            text.parse()
                .map_err(|_| format!("{text} is not a Solana address"))?,
        ),
        None => None,
    };
    let program = approved_program(network, facts)?;
    let endpoint = facts["rpc"].as_str().unwrap_or(PUBLIC_DEVNET_RPC);
    let transport = allowit_core::vendor::plugin::RailPlugin::connect(
        &crate::plugin::PLUGIN,
        network,
        endpoint,
    )
    .map_err(|e| e.to_string())?;
    let observed = observe_vault(
        &Rpc(transport),
        network,
        &program,
        &vault,
        args["to"].as_str(),
        shares,
        band,
        holder.as_ref(),
    )?;
    Ok(observed.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::{DEVNET, USDC_DEVNET};
    use allowit_core::vendor::{
        error::{Error, Result},
        runtime::Transport,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::sync::Arc;

    /// The state account of a test vault, as the program wrote it in a LiteSVM run of
    /// `programs/test-vault/sbf-tests`, which checks that its run still writes these bytes.
    const RECORDED: &str = include_str!("../tests/fixtures/test_vault_state.json");

    fn recorded() -> (Address, Address, Vec<u8>) {
        let fixture: Value = serde_json::from_str(RECORDED).unwrap();
        let text = |name: &str| fixture[name].as_str().unwrap().to_string();
        (
            text("address").parse().unwrap(),
            text("owner").parse().unwrap(),
            STANDARD.decode(text("data")).unwrap(),
        )
    }

    /// A node that answers each method from a table.
    struct Node(Vec<(&'static str, Value)>);
    impl Transport for Node {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            let address = params[0].as_str().unwrap_or_default().to_string();
            self.0
                .iter()
                .find(|(name, reply)| {
                    *name == method
                        && (method != "getAccountInfo" || reply["address"] == address.as_str())
                })
                .map(|(_, reply)| reply["reply"].clone())
                .ok_or_else(|| Error::config("refused"))
        }
    }
    fn account(address: &Address, owner: &Address, data: &[u8]) -> (&'static str, Value) {
        (
            "getAccountInfo",
            json!({"address": address.to_string(), "reply": {"context":{"slot":9},"value":{
                "lamports": 1_000_000u64, "owner": owner.to_string(),
                "data": [STANDARD.encode(data), "base64"],
            }}}),
        )
    }
    /// The genesis hash of Solana Devnet.
    const GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
    /// A node that holds `accounts`: it answers one account, and several of one bank at slot 120.
    fn node(accounts: Vec<(&'static str, Value)>) -> Rpc {
        struct Bank(Node);
        impl Transport for Bank {
            fn call(&self, method: &str, params: Value) -> Result<Value> {
                match method {
                    "getMultipleAccounts" => {
                        assert_eq!(params[1]["commitment"], "finalized");
                        let values: Vec<Value> = params[0]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|address| {
                                self.0
                                    .call("getAccountInfo", json!([address]))
                                    .map_or(Value::Null, |reply| reply["value"].clone())
                            })
                            .collect();
                        Ok(json!({"context": {"slot": 120}, "value": values}))
                    }
                    "getGenesisHash" => Ok(json!(GENESIS)),
                    "getBlockTime" => {
                        assert_eq!(params, json!([120]), "the time of the bank that was read");
                        Ok(json!(1_800_000_000u64))
                    }
                    _ => self.0.call(method, params),
                }
            }
        }
        Rpc(Arc::new(Bank(Node(accounts))))
    }
    /// The share mint of the recorded vault with `supply` share units.
    fn shares(supply: u64) -> (&'static str, Value) {
        let (address, owner, data) = recorded();
        let vault = TestVault::decode(&address, &owner, &data).unwrap();
        let mut mint = vec![0; MINT_LEN];
        mint[..4].copy_from_slice(&[1, 0, 0, 0]);
        mint[4..36].copy_from_slice(address.as_ref());
        mint[36..44].copy_from_slice(&supply.to_le_bytes());
        mint[44] = vault.share_decimals;
        mint[45] = 1;
        account(&vault.share_mint, &TOKEN_PROGRAM, &mint)
    }
    /// The vault's asset account with `amount` base units of USDC.
    fn reserves(vault: &Address, amount: u64) -> (&'static str, Value) {
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let mut token = vec![0; TOKEN_ACCOUNT_LEN];
        token[..32].copy_from_slice(mint.as_ref());
        token[32..64].copy_from_slice(vault.as_ref());
        token[64..72].copy_from_slice(&amount.to_le_bytes());
        token[108] = 1;
        account(
            &associated_token_account(vault, &mint),
            &TOKEN_PROGRAM,
            &token,
        )
    }

    #[test]
    fn the_recorded_state_reads_as_the_vault_that_its_program_derives() {
        let (address, owner, data) = recorded();
        let vault = TestVault::decode(&address, &owner, &data).unwrap();
        assert_eq!(vault.asset_mint.to_string(), USDC_DEVNET);
        assert_eq!((vault.asset_decimals, vault.share_decimals), (6, 6));
        // The run set the price to 0.94 USDC a share.
        assert_eq!(vault.share_price, 940_000);
        // Another program, another address or another layout is not this vault.
        let other: Address = USDC_DEVNET.parse().unwrap();
        assert!(TestVault::decode(&address, &other, &data).is_err());
        assert!(TestVault::decode(&other, &owner, &data).is_err());
        let mut tagged = data.clone();
        tagged[7] = 2;
        assert!(TestVault::decode(&address, &owner, &tagged).is_err());
        assert!(TestVault::decode(&address, &owner, &data[1..]).is_err());
        let mut minted = data.clone();
        minted[76] ^= 1;
        assert!(TestVault::decode(&address, &owner, &minted).is_err());
    }

    #[test]
    fn a_price_read_of_recorded_bytes_is_what_preview_redeem_pays() {
        let (address, owner, data) = recorded();
        let chain = node(vec![
            account(&address, &owner, &data),
            reserves(&address, 5_000_000),
            shares(10_000_000),
        ]);
        let observe = |to, shares, band| {
            observe_vault(&chain, DEVNET, &owner, &address, to, shares, band, None)
        };
        let seen = observe(Some("USDC"), None, None).unwrap();
        // One share pays 0.94 USDC: 0.94 scaled by 10^7.
        assert_eq!(
            (seen.shares, seen.paid, seen.price),
            (1_000_000, 940_000, 9_400_000)
        );
        // The time is the time of the bank that held every account, and the answer names it.
        assert_eq!((seen.observed_at, seen.slot), (1_800_000_000, 120));
        let out = seen.to_json();
        assert_eq!(out["price"], "9400000");
        assert_eq!(out["depth"], "1000000");
        assert_eq!(out["vault"]["asset"], USDC_DEVNET);
        assert_eq!(out["vault"]["assetCode"], "USDC");
        assert_eq!(out["vault"]["paid"], "940000");
        // The payout's precision is stated: the asset's own six decimals.
        assert_eq!(out["vault"]["assetDecimals"], 6);
        assert_eq!(out["vault"]["reserves"], "5000000");
        assert_eq!(out["vault"]["executable"], true);
        assert_eq!(out["vault"]["code"], owner.to_string());
        assert_eq!(out["vault"]["ledger"], 120);
        // The answer is Core's common form: a host decodes it as such, with the precision of
        // every amount.
        let common = PriceObservation::from_value(&out).unwrap();
        assert_eq!(common, seen.common());
        let vault = common.vault.unwrap();
        assert_eq!((vault.asset_decimals, vault.share_decimals), (6, 6));
        // An amount rounds down, as the program does: 3 share units pay 2.82, so 2.
        let seen = observe(None, Some(3), None).unwrap();
        assert_eq!((seen.paid, seen.price), (2, 6_666_666));
        // A band around 0.95 with 1.5% slip holds 0.94; with 1% it does not.
        let band = |slip| Some((9_500_000, slip));
        assert_eq!(
            observe(None, None, band(150)).unwrap().to_json()["depth"],
            "1000000"
        );
        // Outside the band the observation has no depth, and the vault can still redeem: the
        // band is the host's, and `executable` is the rail's reading of the vault alone.
        let outside = observe(None, None, band(100)).unwrap();
        let out = outside.to_json();
        assert_eq!(
            (&out["depth"], &out["vault"]["executable"]),
            (&json!("0"), &json!(true))
        );
        assert!(outside.executable() && !outside.inside);
        assert_eq!(
            PriceObservation::from_value(&out).unwrap(),
            outside.common()
        );
        // Another asset, no amount and no account are refused.
        assert!(observe(Some("SOL"), None, None).is_err());
        assert!(observe(None, Some(0), None).is_err());
        assert!(observe_vault(&chain, DEVNET, &owner, &owner, None, None, None, None).is_err());
    }

    #[test]
    fn a_quote_that_the_vault_cannot_redeem_reports_no_depth() {
        let (address, owner, data) = recorded();
        let with = |amount| {
            node(vec![
                account(&address, &owner, &data),
                reserves(&address, amount),
                shares(10_000_000),
            ])
        };
        let observe = |chain: &Rpc, shares| {
            observe_vault(chain, DEVNET, &owner, &address, None, shares, None, None).unwrap()
        };
        // The asset account holds less than one share pays: the price is quoted, with no depth.
        let short = observe(&with(939_999), None);
        assert_eq!((short.price, short.paid), (9_400_000, 940_000));
        assert!(!short.executable());
        let out = short.to_json();
        assert_eq!(
            (&out["depth"], &out["vault"]["executable"]),
            (&json!("0"), &json!(false))
        );
        assert_eq!(out["vault"]["reserves"], "939999");
        // Exactly what it pays is enough.
        assert!(observe(&with(940_000), None).executable());
        // One share unit pays 0.94 base units, which rounds down to nothing: the program refuses
        // a redeem that pays nothing, so it has no depth either.
        let nothing = observe(&with(5_000_000), Some(1));
        assert_eq!(nothing.paid, 0);
        assert_eq!(nothing.to_json()["depth"], "0");
        // Assets that someone sent to the vault while no share exists: nothing can be redeemed.
        let unissued = node(vec![
            account(&address, &owner, &data),
            reserves(&address, 5_000_000),
            shares(0),
        ]);
        let seen = observe(&unissued, None);
        assert!(!seen.executable());
        assert_eq!(seen.to_json()["vault"]["shareSupply"], "0");
        assert_eq!(seen.to_json()["depth"], "0");
        // Without the vault's asset account in the bank, nothing is observed.
        let bare = node(vec![account(&address, &owner, &data)]);
        let error =
            observe_vault(&bare, DEVNET, &owner, &address, None, None, None, None).unwrap_err();
        assert!(error.contains("is not the asset account"), "{error}");
    }

    #[test]
    fn a_state_of_another_program_than_the_approved_one_is_refused() {
        let (address, owner, data) = recorded();
        let chain = node(vec![
            account(&address, &owner, &data),
            reserves(&address, 5_000_000),
            shares(10_000_000),
        ]);
        // The account names its own program truthfully, and the host approved another one.
        let approved = Address::from([7; 32]);
        let error =
            observe_vault(&chain, DEVNET, &approved, &address, None, None, None, None).unwrap_err();
        assert!(
            error.contains("not by the test vault program") && error.contains("approved"),
            "{error}"
        );
        // The approved program is the host's, or the rail's own on the network: never the
        // caller's.
        let rail: Address = networks::TEST_VAULT_DEVNET.parse().unwrap();
        assert_eq!(
            approved_program(DEVNET, &json!({"network": DEVNET})),
            Ok(rail)
        );
        assert_eq!(
            approved_program(DEVNET, &json!({"testVaultProgram": owner.to_string()})),
            Ok(owner)
        );
        let unknown = approved_program("solana:other", &json!({})).unwrap_err();
        assert!(
            unknown.contains("No test vault program is approved"),
            "{unknown}"
        );
        let number = approved_program(DEVNET, &json!({"testVaultProgram": 7})).unwrap_err();
        assert!(
            number.contains("correct the host's configuration"),
            "{number}"
        );
        let from = address.to_string();
        let odd = price(
            &json!({"from": from}),
            &json!({"network": DEVNET, "testVaultProgram": "x"}),
        )
        .unwrap_err();
        assert!(odd.contains("correct the host's configuration"), "{odd}");
    }

    #[test]
    fn a_ledger_of_another_network_and_the_vaults_own_position_are_refused() {
        let (address, owner, data) = recorded();
        let accounts = || {
            vec![
                account(&address, &owner, &data),
                reserves(&address, 5_000_000),
                shares(10_000_000),
            ]
        };
        // A local validator that holds copies of the Devnet accounts is not Devnet.
        struct Local(Rpc);
        impl Transport for Local {
            fn call(&self, method: &str, params: Value) -> Result<Value> {
                match method {
                    "getGenesisHash" => Ok(json!("4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY")),
                    _ => self.0.0.call(method, params),
                }
            }
        }
        let local = Rpc(Arc::new(Local(node(accounts()))));
        let error =
            observe_vault(&local, DEVNET, &owner, &address, None, None, None, None).unwrap_err();
        assert!(error.contains("serves another ledger"), "{error}");
        // The vault's state signs no burn of its own shares, so they are no position.
        let chain = node(accounts());
        let error = observe_vault(
            &chain,
            DEVNET,
            &owner,
            &address,
            None,
            None,
            None,
            Some(&address),
        )
        .unwrap_err();
        assert!(error.contains("redeems no shares of its own"), "{error}");
        let mint = TestVault::decode(&address, &owner, &data)
            .unwrap()
            .share_mint;
        let error = observe_vault(
            &chain,
            DEVNET,
            &owner,
            &address,
            None,
            None,
            None,
            Some(&mint),
        )
        .unwrap_err();
        assert!(error.contains("share mint"), "{error}");
        assert!(observe_vault(&chain, DEVNET, &owner, &address, None, None, None, None).is_ok());
    }

    #[test]
    fn a_holder_position_reads_its_share_account() {
        let (address, owner, data) = recorded();
        let vault = TestVault::decode(&address, &owner, &data).unwrap();
        let holder = Address::from([42; 32]);
        let at = associated_token_account(&holder, &vault.share_mint);
        let mut token = vec![0; TOKEN_ACCOUNT_LEN];
        token[..32].copy_from_slice(vault.share_mint.as_ref());
        token[32..64].copy_from_slice(holder.as_ref());
        token[64..72].copy_from_slice(&6_000_000u64.to_le_bytes());
        token[108] = 1;
        let chain = node(vec![
            account(&address, &owner, &data),
            reserves(&address, 5_000_000),
            shares(10_000_000),
            account(&at, &TOKEN_PROGRAM, &token),
        ]);
        let observe = |chain: &Rpc| {
            observe_vault(
                chain,
                DEVNET,
                &owner,
                &address,
                None,
                None,
                None,
                Some(&holder),
            )
            .unwrap()
        };
        let seen = observe(&chain);
        assert_eq!(seen.held, Some((6_000_000, 5_640_000)));
        assert_eq!(seen.to_json()["vault"]["heldValue"], "5640000");
        // The holder has the one share that is asked: it can be redeemed.
        assert!(seen.executable());
        // A holder without a share account holds none.
        let chain = node(vec![
            account(&address, &owner, &data),
            reserves(&address, 5_000_000),
            shares(10_000_000),
        ]);
        let none = observe(&chain);
        assert_eq!(none.held, Some((0, 0)));
        // A holder without the asked shares cannot redeem them: quoted, with no depth.
        assert!(!none.executable());
        assert_eq!(none.to_json()["depth"], "0");
    }

    #[test]
    fn the_function_refuses_an_order_book_and_another_network() {
        let facts = json!({"network": DEVNET});
        for from in ["USDC", USDC_DEVNET, "SOL"] {
            let error = price(&json!({"from": from}), &facts).unwrap_err();
            assert!(error.contains("reads no order book"), "{error}");
        }
        assert!(price(&json!({"from": "x"}), &facts).is_err());
        let error = price(&json!({"from": "x", "network": "solana:mainnet"}), &facts).unwrap_err();
        assert!(error.contains("network of its policy"), "{error}");
        assert!(price(&json!({"from": "x"}), &json!({"network": "solana:mainnet"})).is_err());
    }
}
