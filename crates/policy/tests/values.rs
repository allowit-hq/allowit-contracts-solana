//! The stored form of a Custom wallet's owner values: one canonical encoding per set of values,
//! and nothing is read from bytes that are not that encoding.
use allowit::{Address, AllowitMap, AllowitValue, String, Vec, values};

fn sample() -> AllowitMap {
    let mut map = AllowitMap::new();
    map.insert("payment_cap".into(), AllowitValue::Int(3_000_000));
    map.insert("daily_spending_limit".into(), AllowitValue::Int(-1));
    map.insert("strict".into(), AllowitValue::Bool(true));
    map.insert("note".into(), AllowitValue::Str(String::from("caf\u{e9}")));
    map.insert(
        "destinations".into(),
        AllowitValue::List(Vec::from(vec![
            AllowitValue::Addr(Address::new("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU")),
            AllowitValue::List(Vec::from(vec![AllowitValue::Bool(false)])),
        ])),
    );
    map
}

#[test]
fn values_come_back_from_their_stored_form() {
    let stored = values::encode(&sample()).unwrap();
    assert_eq!(values::decode(&stored).unwrap(), sample());
    // No values are two zero bytes.
    assert_eq!(values::encode(&AllowitMap::new()).unwrap(), [0, 0]);
    assert!(values::decode(&[0, 0]).unwrap().is_empty());
    // One amount: its key, a tag and sixteen bytes.
    let mut one = AllowitMap::new();
    one.insert("cap".into(), AllowitValue::Int(5));
    let stored = values::encode(&one).unwrap();
    assert_eq!(stored.len(), 2 + 1 + 3 + 1 + 16);
    assert_eq!(&stored[..7], [1, 0, 3, b'c', b'a', b'p', 0]);
}

#[test]
fn only_the_canonical_form_is_read() {
    let stored = values::encode(&sample()).unwrap();
    // A byte more, a byte less.
    let mut longer = stored.clone();
    longer.push(0);
    assert!(values::decode(&longer).is_none());
    assert!(values::decode(&stored[..stored.len() - 1]).is_none());
    assert!(values::decode(&[]).is_none());
    // Keys out of order, and a key twice.
    let entry = |key: &str| {
        let mut bytes = vec![key.len() as u8];
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&[1, 1]);
        bytes
    };
    let two = |a: &str, b: &str| [vec![2, 0], entry(a), entry(b)].concat();
    assert!(values::decode(&two("a", "b")).is_some());
    assert!(values::decode(&two("b", "a")).is_none());
    assert!(values::decode(&two("a", "a")).is_none());
    // A key that no map holds, a flag that is no flag, an unknown tag.
    assert!(values::decode(&[vec![1, 0], entry("no key")].concat()).is_none());
    assert!(values::decode(&[1, 0, 1, b'a', 1, 2]).is_none());
    assert!(values::decode(&[1, 0, 1, b'a', 9]).is_none());
    // A count beyond the entries.
    assert!(values::decode(&[vec![2, 0], entry("a")].concat()).is_none());
}

#[test]
fn values_beyond_the_bounds_have_no_stored_form() {
    // More keys than Core's params.
    let mut many = AllowitMap::new();
    for i in 0..=allowit::MAX_PARAMS {
        many.insert(format!("k{i}"), AllowitValue::Bool(true));
    }
    assert!(values::encode(&many).is_none());
    let with = |value: AllowitValue| {
        let mut map = AllowitMap::new();
        map.insert("v".into(), value);
        values::encode(&map)
    };
    // A text beyond Core's bound, an address that no rail writes, a list too deep.
    let long = "x".repeat(allowit::MAX_TEXT as usize + 1);
    assert!(with(AllowitValue::Str(String::from(long.as_str()))).is_none());
    assert!(with(AllowitValue::Addr(Address::new("not an address"))).is_none());
    assert!(with(AllowitValue::Addr(Address::new(""))).is_none());
    let mut deep = AllowitValue::Bool(true);
    for _ in 0..6 {
        deep = AllowitValue::List(Vec::from(vec![deep]));
    }
    assert!(with(deep).is_none());
    // The same bytes by hand are not read either.
    let mut stored = vec![1, 0, 1, b'v'];
    stored.extend_from_slice(&[4, 1, 0].repeat(6));
    stored.extend_from_slice(&[1, 1]);
    assert!(values::decode(&stored).is_none());
}

#[test]
fn kept_state_values_come_back_and_only_from_their_canonical_form() {
    let kept: values::Kept = vec![
        ("day_count".into(), 1_800_086_399, AllowitValue::Int(2)),
        ("largest".into(), 0, AllowitValue::Int(3_000_000)),
        ("seen".into(), 0, AllowitValue::Bool(true)),
    ];
    let stored = values::encode_kept(&kept).unwrap();
    assert_eq!(values::decode_kept(&stored).unwrap(), kept);
    assert_eq!(
        values::kept_value(&kept, "largest"),
        Some((0, &AllowitValue::Int(3_000_000)))
    );
    assert_eq!(values::kept_value(&kept, "other"), None);
    // The room of the check state holds every key at its value's bound.
    assert!(stored.len() <= values::kept_room(["day_count", "largest", "seen"]));
    assert_eq!(values::kept_room([]), 2);
    assert_eq!(
        values::kept_room(["k"]),
        2 + 1 + 1 + 8 + values::MAX_STATE_VALUE
    );
    assert_eq!(values::encode_kept(&values::Kept::new()).unwrap(), [0, 0]);
    // A byte more, a byte less, keys out of order.
    let mut longer = stored.clone();
    longer.push(0);
    assert!(values::decode_kept(&longer).is_none());
    assert!(values::decode_kept(&stored[..stored.len() - 1]).is_none());
    let entry = |key: &str| {
        let mut bytes = vec![key.len() as u8];
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&7u64.to_le_bytes());
        bytes.extend_from_slice(&[1, 1]);
        bytes
    };
    assert!(values::decode_kept(&[vec![2, 0], entry("a"), entry("b")].concat()).is_some());
    assert!(values::decode_kept(&[vec![2, 0], entry("b"), entry("a")].concat()).is_none());
    let unordered: values::Kept = vec![
        ("b".into(), 0, AllowitValue::Bool(true)),
        ("a".into(), 0, AllowitValue::Bool(true)),
    ];
    assert!(values::encode_kept(&unordered).is_none());
    // A value over its bound, and more keys than a check program keeps, have no stored form.
    let text = "x".repeat(values::MAX_STATE_VALUE);
    let long: values::Kept = vec![(
        "note".into(),
        0,
        AllowitValue::Str(String::from(text.as_str())),
    )];
    assert!(values::encode_kept(&long).is_none());
    let many: values::Kept = (0..=values::MAX_KEPT_KEYS)
        .map(|i| (format!("k{i}"), 0, AllowitValue::Bool(true)))
        .collect();
    assert!(values::encode_kept(&many).is_none());
}
