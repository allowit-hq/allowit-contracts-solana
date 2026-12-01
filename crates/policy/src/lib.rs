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

    /// Portable text with the traits of a native contract string: comparison, ordering, `clone`
    /// and `{:?}`. It has no `str` dereference, `Display`, `Default`, `AsRef` or `Add`, so
    /// authored code cannot use it as a key, compare it with a literal, format it with `{}` or
    /// extend it. Host integration builds one with `From` and reads it with `as_str`.
    #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
    pub struct String(alloc::string::String);

    impl String {
        /// The text, for the server.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl From<&str> for String {
        /// The portable text of `text`.
        fn from(text: &str) -> Self {
            Self(text.into())
        }
    }

    impl From<alloc::string::String> for String {
        /// The portable text of `text`.
        fn from(text: alloc::string::String) -> Self {
            Self(text)
        }
    }

    /// Exact account or contract identity, held as the text that its rail supplies. It compares
    /// only for equality. Rails own native address validation and ordering. Portable authored
    /// code cannot order addresses.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Address(alloc::string::String);

    impl Address {
        /// The address with this text. The rail supplies text that it has validated.
        pub fn new(text: impl Into<alloc::string::String>) -> Self {
            Self(text.into())
        }

        /// The text of this address.
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    /// Portable list. Iterating a borrowed list yields owned clones, including a list borrowed
    /// from `ctx.params[key]`. Authored code cannot dereference the list to a slice.
    /// Host integration can read a slice with `as_slice`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct Vec<T>(alloc::vec::Vec<T>);

    impl<T> Vec<T> {
        /// The items, for the server.
        pub fn as_slice(&self) -> &[T] {
            &self.0
        }
    }

    impl<T> From<alloc::vec::Vec<T>> for Vec<T> {
        /// The list of these items.
        fn from(items: alloc::vec::Vec<T>) -> Self {
            Self(items)
        }
    }

    impl<T> FromIterator<T> for Vec<T> {
        /// The list of the iterated items.
        fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
            Self(items.into_iter().collect())
        }
    }

    impl<T> IntoIterator for Vec<T> {
        /// An owned item.
        type Item = T;
        /// The items in order.
        type IntoIter = alloc::vec::IntoIter<T>;
        /// The items in order.
        fn into_iter(self) -> Self::IntoIter {
            self.0.into_iter()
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

    /// The text of an address, as its rail supplied it.
    fn address_text(address: &Address) -> String {
        String::from(address.as_str())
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
}

pub use solana::*;
