//! Networks, tokens, units, explorer links and deadlines.
use allowit_core::vendor::{
    error::{Error, Result},
    input::asset::{AssetDisplay, Token},
    plugin::{Deadlines, LinkKind},
    routing::{Family, RailInfo},
};

/// The rail id: store namespaces, element tags and the policy-function namespace.
pub const ID: &str = "solana";
pub const FAMILY: Family = Family(ID);

/// Solana Devnet by its CAIP-2 id: the first 32 characters of its genesis hash. x402 offers carry
/// this id. The rail accepts no other spelling.
pub const DEVNET: &str = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

/// Circle's USDC mint on Solana Devnet, 6 decimals.
pub const USDC_DEVNET: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

/// The test vault program on Solana Devnet (`programs/test-vault`), deployed immutable. The
/// price read accepts the vaults of this program on Devnet unless the host approves another.
pub const TEST_VAULT_DEVNET: &str = "EStHV2iCsSeajcHiXcb6Pt93VuJc93Jy183FHcKVkb4H";

/// The state of the test vault `devnet-usdc` of [`TEST_VAULT_DEVNET`]: Devnet USDC, one USDC a
/// share at its deployment (`programs/test-vault/README.md`).
pub const TEST_VAULT_STATE_DEVNET: &str = "523htaHskBWTA2r8pY6TcA99HTr71sdGiXHQEfkkcicM";
/// The state of the test vault `devnet-usdc-b` of [`TEST_VAULT_DEVNET`], of the same admin.
pub const TEST_VAULT_STATE_DEVNET_B: &str = "6F2a6aqKjhDdDCwxqHdvsxz3gm1DDBF7EnGGRZqt7RJS";
/// The state of the test vault `devnet-usdc-c` of [`TEST_VAULT_DEVNET`], of the same admin.
pub const TEST_VAULT_STATE_DEVNET_C: &str = "FffGEDRw6kdT4WZbWR2nDcmr7yiZPFUCK52868UwfMPD";

/// The tokenized vaults that the rail knows on `network`: the vaults whose shares an owner's
/// close of a wallet recovers first. A wallet's shares of another vault are recovered with a
/// step of their own before the close.
pub fn test_vault_states(network: &str) -> &'static [&'static str] {
    if network == DEVNET {
        &[
            TEST_VAULT_STATE_DEVNET,
            TEST_VAULT_STATE_DEVNET_B,
            TEST_VAULT_STATE_DEVNET_C,
        ]
    } else {
        &[]
    }
}

/// The networks that this rail serves. Mainnet joins after the Devnet acceptance.
pub static NETWORKS: &[RailInfo] = &[RailInfo {
    id: DEVNET,
    label: "Solana Devnet",
    aliases: &[],
    family: FAMILY,
    testnet: true,
}];

static DEVNET_TOKENS: &[Token] = &[
    Token {
        code: "USDC",
        decimals: 6,
        native: false,
        issuer: Some(USDC_DEVNET),
    },
    Token {
        code: "SOL",
        decimals: 9,
        native: true,
        issuer: None,
    },
];

/// The network of `id`. Every other id, an alias included, is refused.
pub fn network(id: &str) -> Result<&'static RailInfo> {
    NETWORKS
        .iter()
        .find(|n| n.id == id)
        .ok_or_else(|| Error::usage(format!("unknown Solana network {id}")))
}

/// The tokens that the rail knows by code on `network`; none on an unknown network.
pub fn tokens(network: &str) -> &'static [Token] {
    match self::network(network) {
        Ok(_) => DEVNET_TOKENS,
        Err(_) => &[],
    }
}

/// The test vault program that this rail approves on `network` for a price read; none on an
/// unknown network.
pub fn test_vault_program(network: &str) -> Option<&'static str> {
    (network == DEVNET).then_some(TEST_VAULT_DEVNET)
}

/// SOL: 9 decimals. Fees and deposits are in its base unit, the lamport.
pub fn native_display() -> AssetDisplay {
    AssetDisplay {
        symbol: "SOL".into(),
        decimals: 9,
        name: "Solana".into(),
        native: true,
    }
}

/// The Solana Explorer link of an address, a program or a transaction signature on `network`.
/// A signature can also be given as 128 hexadecimal characters, the form in which a host keeps
/// a settlement's transaction (`Settlement::transaction`); the link names it in base58. `None`
/// for an unknown network, or an id that is not base58 (or, for a signature, hexadecimal) of the
/// kind's length.
pub fn explorer(network: &str, kind: LinkKind, id: &str) -> Option<String> {
    let cluster = match self::network(network).ok()?.id {
        DEVNET => "devnet",
        _ => return None,
    };
    let signature_hex = matches!(kind, LinkKind::Transaction) && id.len() == 128;
    let id = if signature_hex {
        let bytes = (0..64)
            .map(|i| u8::from_str_radix(id.get(2 * i..2 * i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        bs58::encode(bytes).into_string()
    } else {
        id.to_owned()
    };
    // An address or a program is 32 bytes (at most 44 base58 characters), a transaction signature
    // 64 (at most 88). Longer input is refused before it is decoded.
    let (path, len, chars) = match kind {
        LinkKind::Address | LinkKind::Contract => ("address", 32, 44),
        LinkKind::Transaction => ("tx", 64, 88),
    };
    if id.len() > chars || bs58::decode(&id).into_vec().ok()?.len() != len {
        return None;
    }
    Some(format!(
        "https://explorer.solana.com/{path}/{id}?cluster={cluster}"
    ))
}

/// The client's timeouts: the longest that a request and an owner step are given. A recent
/// blockhash is valid for 150 blocks. On 2026-12-29 that was about 36 seconds on Devnet and 32
/// seconds on Mainnet, so most steps end before the 60 seconds: each prepared step states its own
/// end. The time is a timeout, not the proof of a lapse: blocks can come slower than that. A signed
/// transaction counts as lapsed only when the finalized block height is past its blockhash's last
/// valid block height and its signature has no status; only then is a replacement prepared.
pub fn deadlines(_network: &str) -> Deadlines {
    Deadlines {
        max_validity_secs: 60,
        owner_step_ttl_secs: 60,
        block_time_secs: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnet_is_the_only_network_and_has_no_alias() {
        assert_eq!(network(DEVNET).unwrap().label, "Solana Devnet");
        assert!(network(DEVNET).unwrap().testnet);
        for other in [
            "solana:devnet",
            "solana:testnet",
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z",
            "other:testnet",
            "",
        ] {
            assert!(network(other).is_err(), "{other}");
            assert!(tokens(other).is_empty(), "{other}");
        }
    }

    #[test]
    fn tokens_name_usdc_and_sol_with_their_units() {
        let tokens = tokens(DEVNET);
        let usdc = tokens.iter().find(|t| t.code == "USDC").unwrap();
        assert_eq!(
            (usdc.decimals, usdc.native, usdc.issuer),
            (6, false, Some(USDC_DEVNET))
        );
        let sol = tokens.iter().find(|t| t.code == "SOL").unwrap();
        assert_eq!((sol.decimals, sol.native, sol.issuer), (9, true, None));
        assert_eq!(native_display().decimals, 9);
        assert_eq!(bs58::decode(USDC_DEVNET).into_vec().unwrap().len(), 32);
    }

    #[test]
    fn explorer_links_name_each_kind_on_devnet_only() {
        let address = "9nZKgB5L7Gnhuu78yGifL4HA1Zc9rZdiNkpwQDMwuA11";
        assert_eq!(
            explorer(DEVNET, LinkKind::Address, address).unwrap(),
            format!("https://explorer.solana.com/address/{address}?cluster=devnet")
        );
        assert_eq!(
            explorer(DEVNET, LinkKind::Contract, address).unwrap(),
            format!("https://explorer.solana.com/address/{address}?cluster=devnet")
        );
        let signature = "5j3ocYm83XapXBs594S8nh2z9HLhU6gmqneXFKzfRu4KbJ7fE7GtXCtm3nMdbe3TCBvHeJ1xt1hmQBufrsUwYnW9";
        assert_eq!(
            explorer(DEVNET, LinkKind::Transaction, signature).unwrap(),
            format!("https://explorer.solana.com/tx/{signature}?cluster=devnet")
        );
        assert_eq!(explorer("solana:testnet", LinkKind::Address, address), None);
        assert_eq!(explorer(DEVNET, LinkKind::Address, "not/base58?x=1"), None);
        assert_eq!(explorer(DEVNET, LinkKind::Address, ""), None);
        assert_eq!(explorer(DEVNET, LinkKind::Transaction, "1"), None);
        assert_eq!(explorer(DEVNET, LinkKind::Transaction, address), None);
        assert_eq!(explorer(DEVNET, LinkKind::Address, signature), None);
        // A host keeps the signature as hexadecimal text; the link names it in base58.
        let bytes = bs58::decode(signature).into_vec().unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            explorer(DEVNET, LinkKind::Transaction, &hex).unwrap(),
            format!("https://explorer.solana.com/tx/{signature}?cluster=devnet")
        );
        assert_eq!(
            explorer(DEVNET, LinkKind::Transaction, &hex.to_uppercase()).unwrap(),
            format!("https://explorer.solana.com/tx/{signature}?cluster=devnet")
        );
        assert_eq!(explorer(DEVNET, LinkKind::Address, &hex), None);
        assert_eq!(explorer(DEVNET, LinkKind::Transaction, &hex[..64]), None);
        assert_eq!(
            explorer(DEVNET, LinkKind::Transaction, &format!("{}zz", &hex[..126])),
            None
        );
        assert_eq!(
            explorer(DEVNET, LinkKind::Transaction, &"é".repeat(64)),
            None
        );
        assert_eq!(
            explorer(DEVNET, LinkKind::Address, &"2".repeat(10_000)),
            None
        );
    }

    #[test]
    fn deadlines_fit_one_blockhash() {
        let d = deadlines(DEVNET);
        assert!(d.max_validity_secs <= 60 && d.owner_step_ttl_secs <= 60);
        assert_eq!(d.block_time_secs, 1);
    }
}
