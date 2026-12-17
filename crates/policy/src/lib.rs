#![no_std]
//! Solana bindings of the shared Allowit policy rules, for a Custom wallet's check program.
//!
//! The shared types and rule algorithms are the exact `core.rs` of the pinned Core release
//! (`allowit_core::SOURCE_CORE_RS`, written by the build script). This crate supplies what that
//! source asks of a rail: the value types, the owner's params, the map primitives and the stop
//! of a failed read. The values are the chain-neutral ones of Core's host binding, so an
//! authored policy compiles here unchanged, under the same crate name `allowit`.
//!
//! What differs from Core's host binding is the native stop. A failed read (`ctx.params[key]`
//! of an unset key, `ok`, `param`, `arg`), a `panic!` or an integer overflow panics, the program
//! ends, the instruction fails and the ledger discards the transaction's writes. Nothing is
//! recorded per thread and nothing is caught: the SBF target has neither thread-local storage
//! nor unwinding. A check program builds with `overflow-checks = true`.
//!
//! The server-only calls of Core (`price`, `fetch`, the searches, `request_screening`,
//! `decision`) do not exist here: a source that names one does not compile as a check program.
extern crate alloc;

/// The Solana binding of the shared policy source.
pub mod solana {
    use alloc::collections::BTreeMap;
    use alloc::rc::Rc;
    use core::cell::{RefCell, RefMut};

    // A check program frees no memory: every allocation of an instruction stays until it ends,
    // and its heap is 32 KiB. Core's rules take a copy of a value and of every item of a list
    // that they read, on each call. The text, the address and the list of this binding hold
    // their contents behind a shared count, so a copy of one takes no heap: a compiled source
    // that calls a rule on a long list many times takes no more heap than one call, as the
    // shared rules program's plan of the same source (`tests/heap.rs`).

    /// Portable text with the traits of a native contract string: comparison, ordering, `clone`
    /// and `{:?}`. It has no `str` dereference, `Display`, `Default`, `AsRef` or `Add`, so
    /// authored code cannot use it as a key, compare it with a literal, format it with `{}` or
    /// extend it. Host integration builds one with `From` and reads it with `as_str`. A clone
    /// shares the bytes.
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub struct String(Rc<str>);

    impl String {
        /// The text, for the server.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl From<&str> for String {
        /// The portable text of `text`.
        fn from(text: &str) -> Self {
            Self(Rc::from(text))
        }
    }

    impl From<alloc::string::String> for String {
        /// The portable text of `text`.
        fn from(text: alloc::string::String) -> Self {
            Self(Rc::from(text))
        }
    }

    /// Exact account or contract identity, held as the text that its rail supplies. It compares
    /// only for equality. Rails own native address validation and ordering. Portable authored
    /// code cannot order addresses. A clone shares the text.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Address(Rc<str>);

    impl Address {
        /// The address with this text. The rail supplies text that it has validated.
        pub fn new(text: impl Into<alloc::string::String>) -> Self {
            Self(Rc::from(text.into()))
        }

        /// The address with the text `text`, copied once.
        pub(crate) fn of_text(text: &str) -> Self {
            Self(Rc::from(text))
        }

        /// The text of this address.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// Portable list. Iterating a borrowed list yields owned clones, including a list borrowed
    /// from `ctx.params[key]`. Authored code cannot dereference the list to a slice.
    /// Host integration can read a slice with `as_slice`. A clone shares the items, and a clone
    /// of an item of this binding takes no heap.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Vec<T>(Rc<alloc::vec::Vec<T>>);

    impl<T> Vec<T> {
        /// The items, for the server.
        pub fn as_slice(&self) -> &[T] {
            &self.0
        }
    }

    impl<T> From<alloc::vec::Vec<T>> for Vec<T> {
        /// The list of these items.
        fn from(items: alloc::vec::Vec<T>) -> Self {
            Self(Rc::new(items))
        }
    }

    impl<T> FromIterator<T> for Vec<T> {
        /// The list of the iterated items.
        fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
            Self(Rc::new(items.into_iter().collect()))
        }
    }

    impl<T: Clone> IntoIterator for Vec<T> {
        /// An owned item.
        type Item = T;
        /// The items in order.
        type IntoIter = alloc::vec::IntoIter<T>;
        /// The items in order: the list's own when no clone shares them, and clones of them
        /// otherwise.
        fn into_iter(self) -> Self::IntoIter {
            Rc::unwrap_or_clone(self.0).into_iter()
        }
    }

    impl<'a, T: Clone> IntoIterator for &'a Vec<T> {
        /// A clone of an item.
        type Item = T;
        /// Clones of the items in order.
        type IntoIter = core::iter::Cloned<core::slice::Iter<'a, T>>;
        /// Clones of the items in order.
        fn into_iter(self) -> Self::IntoIter {
            self.0.iter().cloned()
        }
    }

    /// Portable map with bounded text keys.
    type Map<K, V> = BTreeMap<K, V>;
    /// Host map key.
    type Symbol = alloc::string::String;

    /// The environment of one check. It buffers the policy's `set_state` writes for
    /// `post_flight`; clones share the buffer. A program runs one check on one thread, and a
    /// panic ends the program, so the buffer needs no lock.
    #[derive(Clone, Debug)]
    pub struct AllowitEnv {
        writes: Rc<RefCell<AllowitMap>>,
    }

    impl AllowitEnv {
        /// The environment of a new check, with no buffered writes.
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            Self {
                writes: Rc::new(RefCell::new(BTreeMap::new())),
            }
        }

        /// The write buffer.
        fn buffer(&self) -> RefMut<'_, AllowitMap> {
            self.writes.borrow_mut()
        }
    }

    /// Keep a `core.rs` value type a plain Rust type.
    macro_rules! value {
        ($item:item) => {
            $item
        };
    }
    /// Keep the `core.rs` error enum a plain Rust enum.
    macro_rules! error {
        ($item:item) => {
            $item
        };
    }
    /// Keep the map of `AllowitArgs` private to this crate, so the std-only compile of authored
    /// policy rejects any read other than `arg` and `contains`. The server converts with `From`.
    macro_rules! args {
        ($(#[$meta:meta])* $name:ident($($map:tt)*)) => {
            $(#[$meta])*
            pub struct $name(
                /// The key => value map.
                pub(crate) $($map)*,
            );
        };
    }
    include!(concat!(env!("OUT_DIR"), "/core.rs"));

    /// The owner's params, read by key: `ctx.params[allowit::DESTINATIONS]`. The map stays
    /// private to this crate, so the std-only compile of authored policy rejects any read other
    /// than indexing, `contains` and `param`. The server converts with `From`. It derives only
    /// `Clone`, so authored policies cannot compare entire parameter maps.
    #[derive(Clone)]
    pub struct AllowitParams(pub(crate) AllowitMap);

    impl AllowitParams {
        /// The key => value map.
        pub(crate) fn map(&self) -> &AllowitMap {
            &self.0
        }
    }

    /// The server converts params and args to and from key => value maps.
    macro_rules! map_conversions {
        ($($name:ident),*) => {$(
            /// The server builds this from a key => value map.
            impl From<AllowitMap> for $name {
                /// The value holding `map`.
                fn from(map: AllowitMap) -> Self {
                    Self(map)
                }
            }
            /// The server reads back the key => value map.
            impl From<$name> for AllowitMap {
                /// The map of `value`.
                fn from(value: $name) -> Self {
                    value.0
                }
            }
        )*};
    }
    map_conversions!(AllowitParams, AllowitArgs);

    /// The value of `key` in `params`, or `None` when it is unset or no map can hold the key.
    fn find<'a>(params: &'a AllowitParams, key: &str) -> Option<&'a AllowitValue> {
        key_ok(key).then(|| params.0.get(key)).flatten()
    }

    /// Stop the program with a message that names `MissingParam` and the unset param `key`.
    #[track_caller]
    fn missing(_params: &AllowitParams, key: &str) -> ! {
        stop(AllowitError::MissingParam, key)
    }

    /// The value of `key` in `map`, or `None` when it is absent or no map can hold the key.
    fn lookup(map: &AllowitMap, key: &str) -> Option<AllowitValue> {
        key_ok(key).then(|| map.get(key).cloned()).flatten()
    }

    /// Set `key` to `value` in `map`. An invalid key is `InvalidParam`.
    fn insert(map: &mut AllowitMap, key: &str, value: AllowitValue) -> Result {
        if !key_ok(key) {
            return Err(AllowitError::InvalidParam);
        }
        map.insert(Symbol::from(key), value);
        Ok(())
    }

    /// The number of entries in `map`.
    fn count(map: &AllowitMap) -> u32 {
        u32::try_from(map.len()).unwrap_or(u32::MAX)
    }

    /// The byte length of a text value.
    fn text_len(text: &String) -> u32 {
        u32::try_from(text.0.len()).unwrap_or(u32::MAX)
    }

    /// The bytes of a text value, or `None` beyond `MAX_TEXT` bytes.
    fn text_bytes<'a>(text: &'a String, _buf: &'a mut [u8; MAX_TEXT as usize]) -> Option<&'a [u8]> {
        (text.0.len() <= MAX_TEXT as usize).then_some(text.0.as_bytes())
    }

    /// The text of an address, as its rail supplied it: the same bytes, shared.
    fn address_text(address: &Address) -> String {
        String(address.0.clone())
    }

    /// Stop the program with a message that names `error` and `key`.
    #[track_caller]
    fn fail(_env: &AllowitEnv, error: AllowitError, key: &str) -> ! {
        stop(error, key)
    }

    /// Stop the program: a typed read met a value of another type or range. A value carries no
    /// key, so the message names none.
    #[track_caller]
    fn mistyped() -> ! {
        stop(AllowitError::InvalidParam, "value")
    }

    /// The native hard stop. A panic ends the program, the instruction fails and the ledger
    /// discards every write of the transaction: there is no failed-read record to keep and no
    /// unwinding to catch.
    #[track_caller]
    fn stop(error: AllowitError, key: &str) -> ! {
        panic!("allowit: {error:?} for `{key}`")
    }

    /// Run the policy. Its panic is the program's: nothing here turns it into a returned denial.
    fn guarded(_env: &AllowitEnv, run: impl FnOnce() -> Result) -> Result {
        run()
    }

    /// Read a `List` of `Addr` values as addresses; any other value is `InvalidParam`.
    impl TryFrom<AllowitValue> for Vec<Address> {
        /// A value of another type.
        type Error = AllowitError;
        /// The addresses of a `List` of `Addr`.
        fn try_from(value: AllowitValue) -> Result<Self> {
            match value {
                AllowitValue::List(items) => items.into_iter().map(Address::try_from).collect(),
                _ => Err(AllowitError::InvalidParam),
            }
        }
    }

    /// Run `check` on each value of `map`. An invalid portable key is `InvalidParam`.
    fn each_value(map: &AllowitMap, mut check: impl FnMut(AllowitValue) -> Result) -> Result {
        for (key, value) in map {
            if !key_ok(key) {
                return Err(AllowitError::InvalidParam);
            }
            check(value.clone())?;
        }
        Ok(())
    }

    /// Run `check` on each item of a list.
    fn each_item(items: &Vec<AllowitValue>, check: impl FnMut(AllowitValue) -> Result) -> Result {
        items.into_iter().try_for_each(check)
    }

    /// Buffer one policy write for `post_flight`.
    fn record(env: &AllowitEnv, key: &str, value: AllowitValue) -> Result {
        insert(&mut env.buffer(), key, value)
    }

    /// Remove and return the buffered policy writes.
    fn take_writes(env: &AllowitEnv) -> AllowitMap {
        core::mem::take(&mut *env.buffer())
    }

    /// Apply `writes` over `state`.
    fn merge(state: &mut AllowitMap, writes: AllowitMap) {
        state.extend(writes);
    }

    /// The stored form of the owner's values of a Custom wallet: the bytes that the owner writes
    /// to the wallet's check state and that the check program reads as `ctx.params`.
    ///
    /// The form is canonical, so one set of values has one encoding. All integers are
    /// little-endian. `count: u16`, then `count` entries in ascending key order, each
    /// `key length: u8`, the key and a value. A value is a tag and its body: `0` an `i128`,
    /// `1` a flag byte (0 or 1), `2` a text (`length: u16` and UTF-8 bytes), `3` an address
    /// (`length: u8` and its text as the rail writes it), `4` a list (`count: u16` and its
    /// values). The bounds are Core's: at most `MAX_PARAMS` keys, each a valid key, and each
    /// value within the bounds of `check_value`, all of them within Core's budget of the params'
    /// encoded size (`MAX_PARAM_BYTES`), as `check_params` holds a Custom wallet's params.
    ///
    /// The budget bounds the heap that the decoded values take. Core counts at least
    /// `VALUE_BYTES` (80) for each value and each item of a list, which takes 32 bytes decoded,
    /// and each text with its bytes; the stored form counts two or three bytes for a flag or an
    /// empty text. Without the budget, the 2,048 bytes of a check state hold values that decode
    /// to 30 KiB of a check program's 32 KiB heap (`tests/heap.rs`).
    pub mod values {
        use super::{
            Address, AllowitMap, AllowitValue, KEY_BYTES, MAX_ITEMS, MAX_PARAM_BYTES, MAX_PARAMS,
            MAX_TEXT, String, Symbol, VALUE_BYTES, Vec, key_ok,
        };
        use alloc::vec::Vec as Bytes;

        /// The most bytes of the stored form of one state value that a check program keeps: a
        /// number, a flag, an address or a short text. The check state has this room for every
        /// state key of the policy from the owner's first write on, since a payment cannot pay
        /// for more room.
        pub const MAX_STATE_VALUE: usize = 64;
        /// The most state keys that a check program keeps.
        pub const MAX_KEPT_KEYS: usize = 8;

        /// The state values that a check program keeps for its policy, in ascending key order:
        /// each key with the last second of its window for a daily key, and 0 for a lasting one,
        /// and its value. A list, since a check program keeps few keys and a map of its own
        /// costs code.
        pub type Kept = Bytes<(Symbol, u64, AllowitValue)>;

        /// The kept value of `key` in `kept`, with the end of its window.
        pub fn kept_value<'a>(kept: &'a Kept, key: &str) -> Option<(u64, &'a AllowitValue)> {
            kept.iter()
                .find(|(held, _, _)| held == key)
                .map(|(_, end, value)| (*end, value))
        }

        /// The bytes that the check state holds for the kept values of the state keys `keys`:
        /// the stored form of [`Kept`] with every key present and every value at its bound.
        pub fn kept_room<'a>(keys: impl IntoIterator<Item = &'a str>) -> usize {
            2 + keys
                .into_iter()
                .map(|key| 1 + key.len() + 8 + MAX_STATE_VALUE)
                .sum::<usize>()
        }

        /// The stored form of `kept`, or `None` when it passes a bound. It is canonical, as the
        /// stored form of the values is: `count: u16`, then the entries in ascending key order,
        /// each `key length: u8`, the key, the window's end as `u64` and the value. Entries out
        /// of that order have no stored form.
        pub fn encode_kept(kept: &Kept) -> Option<Bytes<u8>> {
            if kept.len() > MAX_KEPT_KEYS {
                return None;
            }
            let mut out = Bytes::new();
            out.extend_from_slice(&u16::try_from(kept.len()).ok()?.to_le_bytes());
            let mut last: Option<&str> = None;
            for (key, end, value) in kept {
                if !key_ok(key) || last.is_some_and(|last| last >= key.as_str()) {
                    return None;
                }
                last = Some(key);
                if !bounded(value, &mut 0) {
                    return None;
                }
                out.push(u8::try_from(key.len()).ok()?);
                out.extend_from_slice(key.as_bytes());
                out.extend_from_slice(&end.to_le_bytes());
                let at = out.len();
                put(&mut out, value, 0)?;
                if out.len() - at > MAX_STATE_VALUE {
                    return None;
                }
            }
            Some(out)
        }

        /// The kept values of the stored form `bytes`, or `None` when the bytes are not the
        /// canonical form of kept values within the bounds.
        pub fn decode_kept(bytes: &[u8]) -> Option<Kept> {
            let mut rest = bytes;
            let count = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?);
            if usize::from(count) > MAX_KEPT_KEYS {
                return None;
            }
            let mut kept = Kept::new();
            let mut last: Option<&str> = None;
            for _ in 0..count {
                let len = usize::from(take(&mut rest, 1)?[0]);
                let key = core::str::from_utf8(take(&mut rest, len)?).ok()?;
                if !key_ok(key) || last.is_some_and(|last| last >= key) {
                    return None;
                }
                let end = u64::from_le_bytes(take(&mut rest, 8)?.try_into().ok()?);
                let before = rest.len();
                // A kept value is bounded by its stored bytes: Core's budget is the params'.
                let mut unbounded = u32::MAX;
                let value = get(&mut rest, 0, &mut unbounded)?;
                if before - rest.len() > MAX_STATE_VALUE || !bounded(&value, &mut 0) {
                    return None;
                }
                kept.push((Symbol::from(key), end, value));
                last = Some(key);
            }
            rest.is_empty().then_some(kept)
        }

        const INT: u8 = 0;
        const BOOL: u8 = 1;
        const STR: u8 = 2;
        const ADDR: u8 = 3;
        const LIST: u8 = 4;
        /// The deepest list in a list.
        const MAX_DEPTH: u8 = 4;
        /// The longest address text.
        const MAX_ADDRESS: usize = 64;

        /// Whether `text` can be an address: 1 to 64 ASCII letters and digits.
        fn address_ok(text: &[u8]) -> bool {
            (1..=MAX_ADDRESS).contains(&text.len()) && text.iter().all(u8::is_ascii_alphanumeric)
        }

        /// The stored form of `values`, or `None` when they pass a bound.
        pub fn encode(values: &AllowitMap) -> Option<Bytes<u8>> {
            if values.len() > MAX_PARAMS as usize {
                return None;
            }
            let mut out = Bytes::new();
            out.extend_from_slice(&u16::try_from(values.len()).ok()?.to_le_bytes());
            let mut budget = MAX_PARAM_BYTES;
            for (key, value) in values {
                if !key_ok(key) || !bounded(value, &mut 0) {
                    return None;
                }
                budget = budget.checked_sub(KEY_BYTES + size(value))?;
                out.push(u8::try_from(key.len()).ok()?);
                out.extend_from_slice(key.as_bytes());
                put(&mut out, value, 0)?;
            }
            Some(out)
        }

        fn put(out: &mut Bytes<u8>, value: &AllowitValue, depth: u8) -> Option<()> {
            match value {
                AllowitValue::Int(value) => {
                    out.push(INT);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                AllowitValue::Bool(value) => {
                    out.push(BOOL);
                    out.push(u8::from(*value));
                }
                AllowitValue::Str(text) => {
                    let text = text.as_str().as_bytes();
                    out.push(STR);
                    out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_le_bytes());
                    out.extend_from_slice(text);
                }
                AllowitValue::Addr(address) => {
                    let text = address.as_str().as_bytes();
                    if !address_ok(text) {
                        return None;
                    }
                    out.push(ADDR);
                    out.push(u8::try_from(text.len()).ok()?);
                    out.extend_from_slice(text);
                }
                AllowitValue::List(items) => {
                    if depth == MAX_DEPTH {
                        return None;
                    }
                    let items = items.as_slice();
                    out.push(LIST);
                    out.extend_from_slice(&u16::try_from(items.len()).ok()?.to_le_bytes());
                    for item in items {
                        put(out, item, depth + 1)?;
                    }
                }
            }
            Some(())
        }

        /// The values of the stored form `bytes`, or `None` when the bytes are not the canonical
        /// form of values within the bounds: nothing is read from a form that is not exact. The
        /// bounds of a value are Core's, checked in place. Each value takes its part of Core's
        /// budget before it takes any heap.
        pub fn decode(bytes: &[u8]) -> Option<AllowitMap> {
            let mut rest = bytes;
            let count = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?);
            if u32::from(count) > MAX_PARAMS {
                return None;
            }
            let mut values = AllowitMap::new();
            let mut last: Option<&str> = None;
            let mut budget = MAX_PARAM_BYTES;
            for _ in 0..count {
                let len = usize::from(take(&mut rest, 1)?[0]);
                let key = core::str::from_utf8(take(&mut rest, len)?).ok()?;
                if !key_ok(key) || last.is_some_and(|last| last >= key) {
                    return None;
                }
                budget = budget.checked_sub(KEY_BYTES)?;
                let value = get(&mut rest, 0, &mut budget)?;
                if !bounded(&value, &mut 0) {
                    return None;
                }
                values.insert(Symbol::from(key), value);
                last = Some(key);
            }
            rest.is_empty().then_some(values)
        }

        /// The next `len` bytes of `rest`.
        fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
            if rest.len() < len {
                return None;
            }
            let (head, tail) = rest.split_at(len);
            *rest = tail;
            Some(head)
        }

        /// Whether `value` is within Core's bounds of one value, as `check_value` holds them:
        /// at most `MAX_ITEMS` values nested in it, counted into `total`, and at most
        /// `MAX_TEXT` bytes a text. Core's own check takes every item of a list by value, a
        /// copy of all that the item holds; this one reads the items where they are. A check
        /// program frees no memory, so its heap then holds a decoded value once.
        fn bounded(value: &AllowitValue, total: &mut u32) -> bool {
            match value {
                AllowitValue::Str(text) => text.as_str().len() <= MAX_TEXT as usize,
                AllowitValue::List(items) => items.as_slice().iter().all(|item| {
                    *total += 1;
                    *total <= MAX_ITEMS && bounded(item, total)
                }),
                _ => true,
            }
        }

        /// Core's encoded-size bound of `value` (`check_value`'s answer): `VALUE_BYTES` for the
        /// value and for each value nested in it, and the bytes of each text padded to four.
        fn size(value: &AllowitValue) -> u32 {
            VALUE_BYTES
                + match value {
                    AllowitValue::Str(text) => text.as_str().len().div_ceil(4) as u32 * 4,
                    AllowitValue::List(items) => items.as_slice().iter().map(size).sum(),
                    _ => 0,
                }
        }

        /// One stored value, which takes its size (`size`) from `budget` as it is read: a text
        /// before its bytes are copied, and a list the least that its items take before it
        /// takes room for them. Values over the budget are not read, and the heap that a
        /// decoding takes is bounded by the budget.
        fn get(rest: &mut &[u8], depth: u8, budget: &mut u32) -> Option<AllowitValue> {
            *budget = budget.checked_sub(VALUE_BYTES)?;
            Some(match take(rest, 1)?[0] {
                INT => AllowitValue::Int(i128::from_le_bytes(take(rest, 16)?.try_into().ok()?)),
                BOOL => AllowitValue::Bool(match take(rest, 1)?[0] {
                    0 => false,
                    1 => true,
                    _ => return None,
                }),
                STR => {
                    let len = usize::from(u16::from_le_bytes(take(rest, 2)?.try_into().ok()?));
                    if len > MAX_TEXT as usize {
                        return None;
                    }
                    *budget = budget.checked_sub(len.div_ceil(4) as u32 * 4)?;
                    AllowitValue::Str(String::from(core::str::from_utf8(take(rest, len)?).ok()?))
                }
                ADDR => {
                    let len = usize::from(take(rest, 1)?[0]);
                    let text = take(rest, len)?;
                    if !address_ok(text) {
                        return None;
                    }
                    AllowitValue::Addr(Address::of_text(core::str::from_utf8(text).ok()?))
                }
                LIST if depth < MAX_DEPTH => {
                    let count = u16::from_le_bytes(take(rest, 2)?.try_into().ok()?);
                    if u32::from(count) > MAX_ITEMS {
                        return None;
                    }
                    if *budget < u32::from(count) * VALUE_BYTES {
                        return None;
                    }
                    let mut items = Bytes::with_capacity(usize::from(count));
                    for _ in 0..count {
                        items.push(get(rest, depth + 1, budget)?);
                    }
                    AllowitValue::List(Vec::from(items))
                }
                _ => return None,
            })
        }
    }

    /// The rules plan of a custom-policy wallet that the shared rules program runs: the on-chain
    /// part of the owner's policy source as an ordered list of steps. The rail derives it from
    /// the source (`custom_plan` of the rail crate); the owner writes it with the values to the
    /// wallet's check state; the program runs its steps in order for every payment.
    ///
    /// A step is a canonical rule on the owner's param of a key, a typed read of a param, or an
    /// assertion: a condition over the owner's params, the request's amounts and integers, of
    /// comparisons joined by `&&` and `||`. A failed read or a false assertion stops the
    /// program, as the compiled source stops.
    ///
    /// A run takes no heap. The rules on a list (`destinations`, `tokens`, `operations`) read
    /// the items where the values hold them, with Core's answers: Core's own functions take a
    /// copy of every item, and a check program frees no memory, so a plan of many such steps on
    /// long lists would pass its 32 KiB.
    ///
    /// The stored form is canonical and little-endian: `VERSION: u8`, `count: u8`, then the
    /// steps. A step is a tag and its body: `0` a rule (its index in [`RULES`], a key), `1` a
    /// read (a type, a key), `2` an assertion (a condition). A key is `length: u8` and the key;
    /// a type is `0` `i128`, `1` `u64`, `2` `u32`. A condition is a tag and its body: `0` an
    /// integer (`i128`), `1` a param (a type, a key), `2` a field of the request (its index in
    /// [`FIELDS`]), `3` a comparison (its index in [`COMPARISONS`] and two conditions), `4`
    /// `&&` and `5` `||` (two conditions each). At most [`MAX_STEPS`] steps, conditions at most
    /// [`MAX_DEPTH`] deep and [`MAX_CONDS`] in all, each key a valid param key.
    pub mod plan {
        use super::{
            Address, AllowitContext, AllowitError, AllowitOperation, AllowitValue, MAX_TEXT,
            Result, admits, call_limit, daily_spending_limit, daily_volume_limit, expires_at,
            key_ok, lifetime_spending_limit, op_name_ok, operation_match, payment_limit,
            text_bytes,
        };
        use alloc::boxed::Box;
        use alloc::string::String as Text;
        use alloc::vec::Vec as Bytes;

        /// The version of the stored form.
        pub const VERSION: u8 = 1;
        /// The most steps of one plan.
        pub const MAX_STEPS: usize = 32;
        /// The most nested conditions of one assertion.
        pub const MAX_DEPTH: u8 = 8;
        /// The most conditions of one plan, all assertions together: a plan's decoded form
        /// takes heap beside the owner's values, and the program's heap is 32 KiB.
        pub const MAX_CONDS: u16 = 64;
        /// The canonical rules that a plan runs, by their index in the stored form.
        pub const RULES: [&str; 9] = [
            "payment_limit",
            "lifetime_spending_limit",
            "daily_spending_limit",
            "daily_volume_limit",
            "call_limit",
            "destinations",
            "tokens",
            "expires_at",
            "operations",
        ];
        /// The integer fields of the request that a condition reads, by their index.
        pub const FIELDS: [&str; 4] = ["amount", "amount_in", "min_out", "spent_units"];
        /// The comparisons of a condition, by their index.
        pub const COMPARISONS: [&str; 6] = ["<", "<=", ">", ">=", "==", "!="];

        /// The integer type of a param read.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Type {
            I128,
            U64,
            U32,
        }

        impl Type {
            fn fits(self, value: i128) -> bool {
                match self {
                    Self::I128 => true,
                    Self::U64 => u64::try_from(value).is_ok(),
                    Self::U32 => u32::try_from(value).is_ok(),
                }
            }
        }

        /// A condition of an assertion.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Cond {
            Int(i128),
            Param(Type, Text),
            Field(u8),
            Compare(u8, Box<Cond>, Box<Cond>),
            And(Box<Cond>, Box<Cond>),
            Or(Box<Cond>, Box<Cond>),
        }

        fn comparison_fits(left: &Cond, right: &Cond) -> bool {
            let ty = |operand: &Cond| match operand {
                Cond::Param(ty, _) => Some(*ty),
                Cond::Field(_) => Some(Type::I128),
                _ => None,
            };
            // A literal takes the other operand's type. Two literals are outside the plan grammar.
            match (left, right) {
                (Cond::Int(value), other) | (other, Cond::Int(value)) => {
                    ty(other).is_some_and(|ty| ty.fits(*value))
                }
                _ => ty(left)
                    .zip(ty(right))
                    .is_some_and(|(left, right)| left == right),
            }
        }

        /// One step of a plan.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Step {
            /// The canonical rule at `rule` in [`RULES`], on the owner's param `key`.
            Rule { rule: u8, key: Text },
            /// A read of the owner's param `key` as an integer of `ty`.
            Read { ty: Type, key: Text },
            /// An assertion.
            Assert(Cond),
        }

        /// The index of the canonical rule `name` in [`RULES`].
        pub fn rule_index(name: &str) -> Option<u8> {
            RULES
                .iter()
                .position(|rule| *rule == name)
                .map(|at| at as u8)
        }

        /// The stored form of `steps`, or `None` beyond the bounds.
        pub fn encode(steps: &[Step]) -> Option<Bytes<u8>> {
            if steps.len() > MAX_STEPS {
                return None;
            }
            let mut out = Bytes::from([VERSION, steps.len() as u8]);
            let mut conds = MAX_CONDS;
            for step in steps {
                match step {
                    Step::Rule { rule, key } => {
                        if usize::from(*rule) >= RULES.len() {
                            return None;
                        }
                        out.extend_from_slice(&[0, *rule]);
                        put_key(&mut out, key)?;
                    }
                    Step::Read { ty, key } => {
                        out.extend_from_slice(&[1, type_code(*ty)]);
                        put_key(&mut out, key)?;
                    }
                    Step::Assert(cond) => {
                        out.push(2);
                        put_cond(&mut out, cond, true, 0, &mut conds)?;
                    }
                }
            }
            Some(out)
        }

        fn type_code(ty: Type) -> u8 {
            match ty {
                Type::I128 => 0,
                Type::U64 => 1,
                Type::U32 => 2,
            }
        }

        fn put_key(out: &mut Bytes<u8>, key: &str) -> Option<()> {
            if !key_ok(key) {
                return None;
            }
            out.push(u8::try_from(key.len()).ok()?);
            out.extend_from_slice(key.as_bytes());
            Some(())
        }

        fn put_cond(
            out: &mut Bytes<u8>,
            cond: &Cond,
            boolean: bool,
            depth: u8,
            conds: &mut u16,
        ) -> Option<()> {
            if depth >= MAX_DEPTH
                || boolean != matches!(cond, Cond::Compare(..) | Cond::And(..) | Cond::Or(..))
            {
                return None;
            }
            *conds = conds.checked_sub(1)?;
            match cond {
                Cond::Int(value) => {
                    out.push(0);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Cond::Param(ty, key) => {
                    out.extend_from_slice(&[1, type_code(*ty)]);
                    put_key(out, key)?;
                }
                Cond::Field(field) => {
                    if usize::from(*field) >= FIELDS.len() {
                        return None;
                    }
                    out.extend_from_slice(&[2, *field]);
                }
                Cond::Compare(op, left, right) => {
                    if usize::from(*op) >= COMPARISONS.len() || !comparison_fits(left, right) {
                        return None;
                    }
                    out.extend_from_slice(&[3, *op]);
                    put_cond(out, left, false, depth + 1, conds)?;
                    put_cond(out, right, false, depth + 1, conds)?;
                }
                Cond::And(left, right) | Cond::Or(left, right) => {
                    out.push(if matches!(cond, Cond::And(..)) { 4 } else { 5 });
                    put_cond(out, left, true, depth + 1, conds)?;
                    put_cond(out, right, true, depth + 1, conds)?;
                }
            }
            Some(())
        }

        /// The steps of the stored form `bytes`, or `None` when the bytes are not exactly a
        /// plan within the bounds.
        pub fn decode(bytes: &[u8]) -> Option<Bytes<Step>> {
            let (&[version, count], mut rest) = bytes.split_first_chunk::<2>()?;
            if version != VERSION || usize::from(count) > MAX_STEPS {
                return None;
            }
            let mut steps = Bytes::with_capacity(usize::from(count));
            let mut conds = MAX_CONDS;
            for _ in 0..count {
                let step = match take(&mut rest, 1)?[0] {
                    0 => {
                        let rule = take(&mut rest, 1)?[0];
                        if usize::from(rule) >= RULES.len() {
                            return None;
                        }
                        Step::Rule {
                            rule,
                            key: get_key(&mut rest)?,
                        }
                    }
                    1 => Step::Read {
                        ty: get_type(&mut rest)?,
                        key: get_key(&mut rest)?,
                    },
                    2 => Step::Assert(get_cond(&mut rest, true, 0, &mut conds)?),
                    _ => return None,
                };
                steps.push(step);
            }
            rest.is_empty().then_some(steps)
        }

        fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
            if rest.len() < len {
                return None;
            }
            let (head, tail) = rest.split_at(len);
            *rest = tail;
            Some(head)
        }

        fn get_key(rest: &mut &[u8]) -> Option<Text> {
            let len = usize::from(take(rest, 1)?[0]);
            let key = core::str::from_utf8(take(rest, len)?).ok()?;
            key_ok(key).then(|| Text::from(key))
        }

        fn get_type(rest: &mut &[u8]) -> Option<Type> {
            Some(match take(rest, 1)?[0] {
                0 => Type::I128,
                1 => Type::U64,
                2 => Type::U32,
                _ => return None,
            })
        }

        fn get_cond(rest: &mut &[u8], boolean: bool, depth: u8, conds: &mut u16) -> Option<Cond> {
            if depth >= MAX_DEPTH {
                return None;
            }
            // The budget is spent before the condition is built: a plan over it allocates no
            // more than the budget's conditions.
            *conds = conds.checked_sub(1)?;
            let tag = take(rest, 1)?[0];
            if boolean != matches!(tag, 3..=5) {
                return None;
            }
            Some(match tag {
                0 => Cond::Int(i128::from_le_bytes(take(rest, 16)?.try_into().ok()?)),
                1 => Cond::Param(get_type(rest)?, get_key(rest)?),
                2 => {
                    let field = take(rest, 1)?[0];
                    if usize::from(field) >= FIELDS.len() {
                        return None;
                    }
                    Cond::Field(field)
                }
                3 => {
                    let op = take(rest, 1)?[0];
                    if usize::from(op) >= COMPARISONS.len() {
                        return None;
                    }
                    let left = get_cond(rest, false, depth + 1, conds)?;
                    let right = get_cond(rest, false, depth + 1, conds)?;
                    if !comparison_fits(&left, &right) {
                        return None;
                    }
                    Cond::Compare(op, Box::new(left), Box::new(right))
                }
                tag @ (4 | 5) => {
                    let left = Box::new(get_cond(rest, true, depth + 1, conds)?);
                    let right = Box::new(get_cond(rest, true, depth + 1, conds)?);
                    if tag == 4 {
                        Cond::And(left, right)
                    } else {
                        Cond::Or(left, right)
                    }
                }
                _ => return None,
            })
        }

        /// The owner's param `key` as an integer of `ty`, as `ctx.params[key].ok()` reads it.
        fn read(ctx: &AllowitContext, ty: Type, key: &str) -> Result<i128> {
            let AllowitValue::Int(value) = ctx.params[key] else {
                return Err(AllowitError::InvalidParam);
            };
            if ty.fits(value) {
                Ok(value)
            } else {
                Err(AllowitError::InvalidParam)
            }
        }

        /// A condition's value: an integer, or a truth value.
        enum Seen {
            Int(i128),
            Truth(bool),
        }

        fn eval(ctx: &AllowitContext, cond: &Cond) -> Result<Seen> {
            Ok(match cond {
                Cond::Int(value) => Seen::Int(*value),
                Cond::Param(ty, key) => Seen::Int(read(ctx, *ty, key)?),
                Cond::Field(field) => Seen::Int(match field {
                    0 => ctx.request.amount,
                    1 => ctx.request.amount_in,
                    2 => ctx.request.min_out,
                    _ => ctx.request.spent_units,
                }),
                Cond::Compare(op, left, right) => {
                    let (Seen::Int(left), Seen::Int(right)) = (eval(ctx, left)?, eval(ctx, right)?)
                    else {
                        return Err(AllowitError::InvalidParam);
                    };
                    Seen::Truth(match op {
                        0 => left < right,
                        1 => left <= right,
                        2 => left > right,
                        3 => left >= right,
                        4 => left == right,
                        _ => left != right,
                    })
                }
                Cond::And(left, right) | Cond::Or(left, right) => {
                    let and = matches!(cond, Cond::And(..));
                    let Seen::Truth(first) = eval(ctx, left)? else {
                        return Err(AllowitError::InvalidParam);
                    };
                    // `&&` and `||` read their right side only when the left one leaves the
                    // answer open, as Rust does.
                    if first != and {
                        return Ok(Seen::Truth(first));
                    }
                    let Seen::Truth(second) = eval(ctx, right)? else {
                        return Err(AllowitError::InvalidParam);
                    };
                    Seen::Truth(second)
                }
            })
        }

        /// Core's `allowed` on the list `value`, read in place: every item must be an address,
        /// and one of them `wanted`. An empty list denies.
        fn allowed(value: &AllowitValue, wanted: &Address, denied: AllowitError) -> Result {
            let AllowitValue::List(items) = value else {
                return Err(AllowitError::InvalidParam);
            };
            let mut found = false;
            for item in items.as_slice() {
                let AllowitValue::Addr(address) = item else {
                    return Err(AllowitError::InvalidParam);
                };
                found |= address == wanted;
            }
            if found { Ok(()) } else { Err(denied) }
        }

        /// Core's `destinations`, with the list read in place.
        fn destinations(ctx: &AllowitContext, value: &AllowitValue) -> Result {
            allowed(
                value,
                &ctx.request.recipient,
                AllowitError::DestinationNotAllowed,
            )
        }

        /// Core's `tokens`, with the list read in place: the asset and, for a swap, its other
        /// token.
        fn tokens(ctx: &AllowitContext, value: &AllowitValue) -> Result {
            let r = &ctx.request;
            let denied = AllowitError::TokenNotAllowed;
            if r.operation == AllowitOperation::swap {
                let other = match &r.token_out {
                    Some(out) if r.token_in == r.asset => out,
                    _ => &r.token_in,
                };
                allowed(value, other, denied)?;
            }
            allowed(value, &r.asset, denied)
        }

        /// Core's `operations`, with the entries read in place: `Str` `*`, or a `List` of `Str`
        /// op names, one of which admits the request's operation.
        fn operations(ctx: &AllowitContext, value: &AllowitValue) -> Result {
            let mut found = false;
            operation_match(&ctx.request, |op| {
                let mut buf = [0; MAX_TEXT as usize];
                let mut seen = |entry: &[u8]| found |= op.is_some_and(|op| admits(entry, op));
                match value {
                    AllowitValue::Str(text)
                        if text_bytes(text, &mut buf) == Some(b"*".as_slice()) =>
                    {
                        seen(b"*");
                        Ok(())
                    }
                    AllowitValue::List(items) => items.as_slice().iter().try_for_each(|item| {
                        let AllowitValue::Str(text) = item else {
                            return Err(AllowitError::InvalidParam);
                        };
                        match text_bytes(text, &mut buf) {
                            Some(name) if op_name_ok(name) => {
                                seen(name);
                                Ok(())
                            }
                            _ => Err(AllowitError::InvalidParam),
                        }
                    }),
                    _ => Err(AllowitError::InvalidParam),
                }
            })?;
            if found {
                Ok(())
            } else {
                Err(AllowitError::OperationNotAllowed)
            }
        }

        /// Whether `params` holds every key that `steps` reads: a rule's, a read's and an
        /// assertion's.
        pub fn reads_held(steps: &[Step], params: &super::AllowitMap) -> bool {
            fn held(cond: &Cond, params: &super::AllowitMap) -> bool {
                match cond {
                    Cond::Int(_) | Cond::Field(_) => true,
                    Cond::Param(_, key) => params.contains_key(key.as_str()),
                    Cond::Compare(_, left, right)
                    | Cond::And(left, right)
                    | Cond::Or(left, right) => held(left, params) && held(right, params),
                }
            }
            steps.iter().all(|step| match step {
                Step::Rule { key, .. } | Step::Read { key, .. } => {
                    params.contains_key(key.as_str())
                }
                Step::Assert(cond) => held(cond, params),
            })
        }

        /// Run `steps` in order on `ctx`, with no allocation. A rule that refuses is the result.
        /// A failed read and a false assertion stop the program, as the compiled source stops:
        /// `ok` of the binding stops on a read of another type or range, and `assert!` panics.
        pub fn run(ctx: &AllowitContext, steps: &[Step]) -> Result {
            for (at, step) in steps.iter().enumerate() {
                match step {
                    Step::Rule { rule, key } => {
                        // A rule answers from the request and its value alone, and no step
                        // changes either: a rule that an earlier step of the same rule and key
                        // passed passes again. It runs once, so that a plan that repeats a rule
                        // on a long list stays within the payment's compute budget.
                        let passed = |earlier: &Step| matches!(earlier, Step::Rule { rule: r, key: k } if r == rule && k == key);
                        if steps[..at].iter().any(passed) {
                            continue;
                        }
                        let value = &ctx.params[key.as_str()];
                        match rule {
                            0 => payment_limit(ctx, value).map(drop)?,
                            1 => lifetime_spending_limit(ctx, value).map(drop)?,
                            2 => daily_spending_limit(ctx, value).map(drop)?,
                            3 => daily_volume_limit(ctx, value).map(drop)?,
                            4 => call_limit(ctx, value).map(drop)?,
                            5 => destinations(ctx, value)?,
                            6 => tokens(ctx, value)?,
                            7 => expires_at(ctx, value).map(drop)?,
                            8 => operations(ctx, value)?,
                            _ => return Err(AllowitError::InvalidParam),
                        }
                    }
                    Step::Read { ty, key } => {
                        if let Err(error) = read(ctx, *ty, key) {
                            super::stop(error, key);
                        }
                    }
                    Step::Assert(cond) => match eval(ctx, cond) {
                        Ok(Seen::Truth(true)) => {}
                        Ok(_) => super::stop(AllowitError::Panicked, "assert"),
                        Err(error) => super::stop(error, "assert"),
                    },
                }
            }
            Ok(())
        }
    }
}

pub use solana::*;
