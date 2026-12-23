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

/// The stored form holds a value to Core's bounds without Core's `check_value`, which copies
/// every item of a list: both give one answer at each bound.
#[test]
fn the_bounds_of_a_value_are_cores() {
    let flags = |count: usize| AllowitValue::List(Vec::from(vec![AllowitValue::Bool(true); count]));
    let list = |items: std::vec::Vec<AllowitValue>| AllowitValue::List(Vec::from(items));
    let text = |len: usize| AllowitValue::Str(String::from("x".repeat(len).as_str()));
    let most = allowit::MAX_ITEMS as usize;
    let cases = [
        (flags(most), true),
        (flags(most + 1), false),
        // Every value nested in the value counts, at any depth: the lists and their items.
        (list(vec![flags(most - 1)]), true),
        (list(vec![flags(most)]), false),
        (list(vec![flags(31), flags(31)]), true),
        (list(vec![flags(31), flags(32)]), false),
        (list(vec![list(vec![list(vec![flags(most - 3)])])]), true),
        (list(vec![list(vec![list(vec![flags(most - 2)])])]), false),
        (text(allowit::MAX_TEXT as usize), true),
        (text(allowit::MAX_TEXT as usize + 1), false),
        (list(vec![text(allowit::MAX_TEXT as usize)]), true),
        (list(vec![text(allowit::MAX_TEXT as usize + 1)]), false),
    ];
    // The stored form of one value, by hand: the encoder writes none beyond the bounds.
    fn put(out: &mut std::vec::Vec<u8>, value: &AllowitValue) {
        match value {
            AllowitValue::Bool(flag) => out.extend_from_slice(&[1, u8::from(*flag)]),
            AllowitValue::Str(text) => {
                out.push(2);
                out.extend_from_slice(&(text.as_str().len() as u16).to_le_bytes());
                out.extend_from_slice(text.as_str().as_bytes());
            }
            AllowitValue::List(items) => {
                out.push(4);
                out.extend_from_slice(&(items.as_slice().len() as u16).to_le_bytes());
                for item in items.as_slice() {
                    put(out, item);
                }
            }
            _ => unreachable!("the cases hold flags, texts and lists"),
        }
    }
    for (value, within) in cases {
        assert_eq!(allowit::check_value(&value).is_ok(), within, "{value:?}");
        let mut map = AllowitMap::new();
        map.insert("v".into(), value.clone());
        assert_eq!(values::encode(&map).is_some(), within, "{value:?}");
        let mut stored = vec![1, 0, 1, b'v'];
        put(&mut stored, &value);
        assert_eq!(values::decode(&stored).is_some(), within, "{value:?}");
        // A kept value is short: the same count of items is beyond its 64 bytes anyway.
        let kept: values::Kept = vec![("v".into(), 0, value)];
        assert!(values::encode_kept(&kept).is_none() || within);
    }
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

/// The values of a wallet are within Core's budget of the params' encoded size, as Core's
/// `check_params` holds a Custom wallet's params: 40 bytes a key, 80 a value and each item of a
/// list, and the bytes of a text padded to four. The encoding and the decoding give Core's
/// answer at the budget's last byte.
#[test]
fn the_values_are_within_cores_budget_of_the_params() {
    let flags = |count: usize| AllowitValue::List(Vec::from(vec![AllowitValue::Bool(true); count]));
    let text = |len: usize| AllowitValue::Str(String::from("n".repeat(len).as_str()));
    // Three lists of 64 flags are 3 * (40 + 80 + 64 * 80) = 15,720 of the 16,384 bytes; four
    // numbers are 480 more, and a text of 64 bytes beside them 40 + 80 + 64, the last of the
    // budget. A text of 65 bytes counts 68; a number 120, and a list of one flag 200.
    let mut map = AllowitMap::new();
    for key in ["a", "b", "c"] {
        map.insert(key.into(), flags(64));
    }
    for at in 0..4 {
        map.insert(format!("n{at}"), AllowitValue::Int(1));
    }
    let cases = [
        (text(64), true),
        (text(65), false),
        (AllowitValue::Int(1), true),
        (flags(1), false),
    ];
    for (last, within) in cases {
        let mut values = map.clone();
        values.insert("note".into(), last.clone());
        let core = allowit::check_params(&values, allowit::AllowitTier::Custom).is_ok();
        assert_eq!(core, within, "{last:?}");
        assert_eq!(values::encode(&values).is_some(), within, "{last:?}");
        // The same bytes by hand: the encoding of the values within the budget, then the
        // last value changed.
        let mut lighter = values.clone();
        lighter.insert("note".into(), AllowitValue::Bool(true));
        let mut stored = values::encode(&lighter).unwrap();
        let at = stored
            .windows(5)
            .position(|w| w == [4, b'n', b'o', b't', b'e'])
            .unwrap()
            + 5;
        let mut last_stored = std::vec::Vec::new();
        match &last {
            AllowitValue::Str(text) => {
                last_stored.push(2);
                last_stored.extend_from_slice(&(text.as_str().len() as u16).to_le_bytes());
                last_stored.extend_from_slice(text.as_str().as_bytes());
            }
            AllowitValue::Int(value) => {
                last_stored.push(0);
                last_stored.extend_from_slice(&value.to_le_bytes());
            }
            AllowitValue::List(_) => last_stored.extend_from_slice(&[4, 1, 0, 1, 1]),
            _ => unreachable!("texts, numbers and a list of a flag"),
        }
        stored.splice(at..at + 2, last_stored);
        let decoded = values::decode(&stored);
        assert_eq!(decoded.is_some(), within, "{last:?}");
        if let Some(decoded) = decoded {
            assert_eq!(decoded, values);
        }
    }
}
