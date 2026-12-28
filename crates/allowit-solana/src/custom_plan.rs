//! The rules plan of a custom-policy wallet: the on-chain part of the owner's policy source as
//! an ordered list of canonical rules, each on the owner's param of its key, which the shared
//! rules program runs (`programs/check` with the feature `rules`).
//!
//! The plan is a pure function of the source bytes: Core derives the on-chain part
//! ([`crate::custom_build::onchain_part`]), and this module reads that part. So every client and
//! the server get the same plan from the same source, and the owner signs the plan that they
//! review. A source whose on-chain part a plan cannot express has no plan
//! ([`PlanRefusal`]): its wallet takes a check program of its own, or none.
//!
//! What a plan expresses, for the operations that a wallet of this rail executes (a transfer):
//!
//! - a statement `allowit::<rule>(ctx, &ctx.params[KEY])?;`, with or without `.ok()` after the
//!   read, as a step. `KEY` is a string literal, a constant of `allowit` that names a canonical
//!   param, or a constant of the source whose value is a string literal. The same call as the
//!   value of a `let` is a step as well;
//! - a `match` on the name that `allowit::operations` gave: the statements of its `"transfer"`
//!   arm, as if they stood in its place. The other arms never run on this rail, whose vault
//!   executes transfers only;
//! - `let NAME: T = ctx.params[KEY].ok();`, `let NAME: T = allowit::param(ctx, KEY);` and
//!   `let NAME = allowit::param::<T>(ctx, KEY);` with `T` one of `i128`, `u64` and `u32`, as a
//!   typed read, which stops where the compiled read stops;
//! - `assert!(CONDITION);` over such names, integer literals and the request's `amount`,
//!   `amount_in`, `min_out` and `spent_units` (each an `i128`): comparisons of two integers of
//!   one type, as Rust compiles them, joined by `&&` and `||`, in parentheses as needed;
//! - `if CONDITION {}` with such a condition, an empty body and no else, or an else of such
//!   branches or of an empty block: it runs nothing and adds no step. Core's derivation leaves
//!   it of a branch on a call that only the server runs, such as the owner's decision;
//! - the final `Ok(())`.
//!
//! Anything else has no plan: another statement, the policy's own state, arithmetic, a local
//! function, a `match` without a `"transfer"` arm, a branch on anything but the operation, a
//! name that a rule's result binds in a condition. The plan then never runs where the compiled source would have
//! allowed or refused otherwise: for a transfer, the steps are exactly the statements that the
//! compiled source runs, in its order, on the same values.
use crate::custom_build::onchain_part;
use allowit_core::vendor::error::{Error, Result};
use quote::ToTokens as _;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use syn::ext::IdentExt as _;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::visit_mut::VisitMut;
use syn::{
    BinOp, Block, Expr, ExprCall, ExprIndex, ExprMatch, Item, Lit, Pat, Stmt, Token,
    Type as SynType, UnOp, UseTree,
};

mod earlier;

/// The version of a plan's stored form.
pub const VERSION: u8 = 1;
/// The most steps of one plan, as the rules program reads them.
pub const MAX_STEPS: usize = 32;
/// The canonical rules that a plan runs, by their index in the stored form: the order of
/// `allowit::plan::RULES` of the rail's on-chain binding.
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
/// The canonical params that a source names by a constant of `allowit`, with their keys.
const CANONICAL_KEYS: [(&str, &str); 9] = [
    ("PAYMENT_LIMIT", "payment_limit"),
    ("LIFETIME_SPENDING_LIMIT", "lifetime_spending_limit"),
    ("DAILY_SPENDING_LIMIT", "daily_spending_limit"),
    ("DAILY_VOLUME_LIMIT", "daily_volume_limit"),
    ("CALL_LIMIT", "call_limit"),
    ("DESTINATIONS", "destinations"),
    ("TOKENS", "tokens"),
    ("EXPIRES_AT", "expires_at"),
    ("OPERATIONS", "operations"),
];
/// The one operation that a wallet of this rail executes.
const TRANSFER: &str = "transfer";
/// The integer fields of the request that a condition reads, by their index in the stored form.
pub const FIELDS: [&str; 4] = ["amount", "amount_in", "min_out", "spent_units"];
/// The comparisons of a condition, by their index in the stored form.
pub const COMPARISONS: [&str; 6] = ["<", "<=", ">", ">=", "==", "!="];
/// The most nested conditions of one assertion.
pub const MAX_DEPTH: u8 = 8;
/// The most conditions of one plan, all assertions together, as the rules program decodes
/// them: its heap holds them beside the owner's values.
pub const MAX_CONDS: usize = 64;
/// The most bytes of a plan's stored form: the check state holds the plan beside the owner's
/// values, within its 2,048 bytes.
pub const MAX_PLAN_BYTES: usize = 768;

/// The integer type of a param read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    I128,
    U64,
    U32,
}

/// The value that a param read of another type than an integer takes, as Core's `TryFrom`
/// reads it: a `bool`, a `String`, an `Address`, a `Vec<AllowitValue>` (a list of any values),
/// a `Vec<Address>` (a list of addresses only), or an `AllowitValue` (any value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Bool,
    Text,
    Address,
    List,
    Addresses,
    Any,
}

impl Shape {
    /// Whether a read of this shape takes `value`.
    pub fn takes(self, value: &allowit_core::AllowitValue) -> bool {
        use allowit_core::AllowitValue as V;
        match (self, value) {
            (Shape::Any, _)
            | (Shape::Bool, V::Bool(_))
            | (Shape::Text, V::Str(_))
            | (Shape::Address, V::Addr(_))
            | (Shape::List, V::List(_)) => true,
            (Shape::Addresses, V::List(items)) => items
                .as_slice()
                .iter()
                .all(|item| matches!(item, V::Addr(_))),
            _ => false,
        }
    }
}

/// A condition of an assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Int(i128),
    Param(Type, String),
    Field(&'static str),
    Compare(&'static str, Box<Cond>, Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

/// One step of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The canonical rule `rule` on the owner's param `key`.
    Rule { rule: &'static str, key: String },
    /// A read of the owner's param `key` as an integer of `ty`.
    Read { ty: Type, key: String },
    /// An assertion.
    Assert(Cond),
}

/// Why a source has no plan, in the owner's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRefusal(pub String);

/// The plan of `source`: `Ok(Ok(steps))` when the shared rules program can run its on-chain
/// part, `Ok(Err(why))` when it cannot, and an error for a source that no custom-policy wallet
/// of this rail holds.
pub fn plan(source: &str) -> Result<std::result::Result<Vec<Step>, PlanRefusal>> {
    let part = onchain_part(source)?;
    // A param whose key no owner's values can hold stops every payment that reads it, in the
    // shared program and in a program of the wallet's own alike: a source that reads one by a
    // text, anywhere in its on-chain part, or whose plan stops at one makes no wallet.
    let found = unreadable_text_key(&part)
        .map(NamedKey::Unreadable)
        .or_else(|| named_param_key(&part));
    match found {
        Some(NamedKey::Unreadable(key)) => {
            return Err(Error::usage(format!(
                "The policy reads {UNREADABLE_KEY}: {key:?}, which no values can hold"
            )));
        }
        Some(NamedKey::Unchecked) => {
            return Err(Error::usage(format!(
                "The policy reads a param by a key that the check of keys cannot follow to its text within {BUDGET} parts, such as an item of a long array or a chain of constants"
            )));
        }
        None => {}
    }
    match plan_of_part(&part) {
        Err(refusal) if refusal.0.starts_with(UNREADABLE_KEY) => Err(Error::usage(format!(
            "The policy reads {}, which no values can hold",
            refusal.0
        ))),
        planned => Ok(planned),
    }
}

/// Translate a source that the earlier shared rules deployment already admitted.
pub(crate) fn earlier_plan(source: &str) -> Result<std::result::Result<Vec<Step>, PlanRefusal>> {
    Ok(earlier::plan_of_part(&onchain_part(source)?))
}

/// The start of the refusal of a read whose key no values hold.
const UNREADABLE_KEY: &str = "a param key that is not 1 to 32 ASCII letters, digits or underscores";

/// Whether `key` is a key that the owner's values hold and the rules program reads: 1 to 32
/// ASCII letters, digits or underscores.
fn readable_key(key: &str) -> bool {
    (1..=32).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// The first key of a read by a text in `part` that is no readable key: `ctx.params["KEY"]`, or
/// any other value indexed by a text, such as `(ctx).params["KEY"]`, `{ &ctx.params }["KEY"]`
/// or a name that holds the params. Also catches `allowit::param`, `.index` and `Index::index`
/// calls with such a text, like `allowit::param(ctx, "KEY")` or `ctx.params.index("KEY")`.
/// Only a map is indexed by a text,
/// and no map of a policy holds such a key, so the read stops wherever it runs. The tokens are
/// read, not the syntax, so a read inside any macro counts, whatever the macro's own syntax.
/// Parentheses and a block around the text are taken away, as are borrows on a key passed to
/// `allowit::param`, whose argument coerces to `&str`. A text is the same key in every
/// scope. Named keys are checked against constants and local bindings separately.
fn unreadable_text_key(part: &str) -> Option<String> {
    use proc_macro2::{Delimiter, TokenStream, TokenTree};
    use syn::ext::IdentExt;
    /// The unreadable text among the arguments `args` of a call, if any.
    fn text_argument(args: TokenStream, param: bool) -> Option<String> {
        let args =
            syn::parse::Parser::parse2(Punctuated::<Expr, Token![,]>::parse_terminated, args)
                .ok()?;
        let text = |arg| match unparenthesized(arg) {
            Expr::Lit(syn::ExprLit {
                lit: Lit::Str(text),
                ..
            }) if !readable_key(&text.value()) => Some(text.value()),
            _ => None,
        };
        if param {
            text(unborrowed(args.get(1)?))
        } else {
            args.iter().find_map(text)
        }
    }
    /// Whether the statements `tokens` index a value by the text `key` where brackets follow
    /// a block: a block-like expression (`if`, `match`, a block) that starts a statement ends
    /// it, so the brackets after it are a list of a statement of their own; anywhere else they
    /// index it. `None` when `tokens` are no statements.
    fn indexes_after_block(tokens: &[TokenTree], key: &str) -> Option<bool> {
        struct Indexes<'a> {
            key: &'a str,
            found: bool,
        }
        impl<'ast> Visit<'ast> for Indexes<'_> {
            fn visit_expr_index(&mut self, index: &'ast ExprIndex) {
                if let Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) = unparenthesized(&index.index)
                    && text.value() == self.key
                {
                    self.found = true;
                }
                syn::visit::visit_expr_index(self, index);
            }
        }
        let stream: TokenStream = tokens.iter().cloned().collect();
        let statements = syn::parse::Parser::parse2(Block::parse_within, stream).ok()?;
        let mut indexes = Indexes { key, found: false };
        for statement in &statements {
            indexes.visit_stmt(statement);
        }
        Some(indexes.found)
    }
    /// The first unreadable key of a read in `stream`. `statements` tells that `stream` is
    /// the inside of a block, not of a macro: brackets after a block there are read as Rust
    /// parses statements ([`indexes_after_block`]).
    fn scan(stream: TokenStream, statements: bool) -> Option<String> {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        for (at, token) in tokens.iter().enumerate() {
            // A call of `allowit::param` or `index`, with or without a turbofish.
            let punct = |at: usize, sign: char| matches!(tokens.get(at), Some(TokenTree::Punct(punct)) if punct.as_char() == sign);
            let qualified_by = |name: &str| {
                at >= 3
                    && punct(at - 1, ':')
                    && punct(at - 2, ':')
                    && matches!(&tokens[at - 3], TokenTree::Ident(namespace) if namespace.unraw() == name)
            };
            if let TokenTree::Ident(ident) = token
                && ((ident.unraw() == "index"
                    && ((at >= 1 && punct(at - 1, '.')) || qualified_by("Index")))
                    || (ident.unraw() == "param" && qualified_by("allowit")))
            {
                let mut next = at + 1;
                if punct(next, ':') && punct(next + 1, ':') && punct(next + 2, '<') {
                    let mut depth = 0usize;
                    next += 2;
                    while next < tokens.len() {
                        if punct(next, '<') {
                            depth += 1;
                        } else if punct(next, '>') {
                            depth -= 1;
                            if depth == 0 {
                                next += 1;
                                break;
                            }
                        }
                        next += 1;
                    }
                }
                if let Some(TokenTree::Group(args)) = tokens.get(next)
                    && args.delimiter() == Delimiter::Parenthesis
                    && let Some(key) = text_argument(args.stream(), ident.unraw() == "param")
                {
                    return Some(key);
                }
            }
            let TokenTree::Group(group) = token else {
                continue;
            };
            let block = group.delimiter() == Delimiter::Brace && !(at >= 1 && punct(at - 1, '!'));
            if let Some(key) = scan(group.stream(), block) {
                return Some(key);
            }
            // An index: brackets after the end of an expression, which is a name, a group in
            // parentheses, brackets or braces (a block is an expression), or `?`. Brackets
            // after anything else, such as a keyword, an operator or a macro's `!`, are a list
            // of their own, and the brackets of an attribute hold no value.
            let punct = |at: usize, sign: char| matches!(&tokens[at], TokenTree::Punct(punct) if punct.as_char() == sign);
            let attribute = |at: usize| {
                (at >= 1 && punct(at - 1, '#'))
                    || (at >= 2 && punct(at - 1, '!') && punct(at - 2, '#'))
            };
            let read = group.delimiter() == Delimiter::Bracket
                && at >= 1
                && match &tokens[at - 1] {
                    TokenTree::Ident(ident) => {
                        !NOT_A_VALUE.contains(&ident.unraw().to_string().as_str())
                    }
                    TokenTree::Group(before) => match before.delimiter() {
                        Delimiter::Bracket => !attribute(at - 1),
                        Delimiter::Parenthesis | Delimiter::Brace | Delimiter::None => true,
                    },
                    TokenTree::Punct(_) => punct(at - 1, '?'),
                    TokenTree::Literal(_) => false,
                };
            if !read {
                continue;
            }
            let Ok(index) = syn::parse2::<Expr>(group.stream()) else {
                continue;
            };
            let index = unparenthesized(&index);
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Str(text),
                ..
            }) = index
                && !readable_key(&text.value())
            {
                let after_block = matches!(&tokens[at - 1], TokenTree::Group(before) if before.delimiter() == Delimiter::Brace);
                if after_block
                    && statements
                    && indexes_after_block(&tokens, &text.value()) == Some(false)
                {
                    continue;
                }
                return Some(text.value());
            }
        }
        None
    }
    /// The keywords that a list in brackets follows where a name would be indexed.
    const NOT_A_VALUE: [&str; 16] = [
        "as", "break", "const", "else", "if", "in", "let", "match", "move", "mut", "ref", "return",
        "static", "unsafe", "while", "yield",
    ];
    // A first line `#!` that no `[` follows is a shebang, which Rust and `syn` ignore.
    let tokens = match part.strip_prefix("#!") {
        Some(rest) if !rest.trim_start().starts_with('[') => {
            rest.split_once('\n').map_or("", |(_, after)| after)
        }
        _ => part,
    };
    scan(tokens.parse().ok()?, false)
}

/// The unreadable key that [`named_param_key`] finds, if any.
#[cfg(test)]
fn unreadable_named_param_key(part: &str) -> Option<String> {
    match named_param_key(part)? {
        NamedKey::Unreadable(key) => Some(key),
        NamedKey::Unchecked => None,
    }
}

/// How many shapes one resolution of a named key follows, which bounds a chain of constants. A
/// part past it is unchecked, and a read by it makes no wallet.
const BUDGET: u32 = 512;

/// What a check of named keys found that makes no wallet.
#[derive(Debug, PartialEq, Eq)]
enum NamedKey {
    /// A read by a key that no values can hold.
    Unreadable(String),
    /// A read by a key past the bound of one resolution ([`BUDGET`] parts), such as an item at
    /// the end of a long array that a loop binds: the check cannot tell that it is readable.
    Unchecked,
}

/// Check named keys in param calls and indexes. Items are visible throughout their block.
///
/// A key reaches a read through names: a constant, an immutable local binding, or a part of a
/// tuple, an array, a tuple struct or a struct that a pattern destructures (`let (key,) =
/// ("KEY",);`), that a field or a literal index takes (`("KEY",).0`), or that a `for` loop over
/// an array binds. Each is followed to its text where the source fixes it.
///
/// The result is the first read by a key that no values can hold, or by a key that the check
/// cannot follow to its end.
fn named_param_key(part: &str) -> Option<NamedKey> {
    /// What an expression or a name is known to hold: a text, a tuple or an array of parts, a
    /// call of a tuple struct or variant, a struct with named fields, or nothing known.
    #[derive(Clone, PartialEq)]
    enum Value {
        Text(String),
        List(Vec<Value>),
        Variant(String, Vec<Value>),
        Record(String, BTreeMap<String, Value>),
        /// An array of one value repeated, `[VALUE; N]`, with its length where the source
        /// fixes it by integer literals and arithmetic, and `None` for any other constant
        /// length (a constant, a call of a `const fn`), which Rust still fixes at compile
        /// time: a pattern or an index that compiles fits it.
        Repeat(Box<Value>, Option<u64>),
        /// A part past the bound of one resolution ([`BUDGET`]): it may hold any text, so a
        /// read by it is checked as a read by an unreadable key.
        Unchecked,
        /// Values of different shapes, such as two variants, that each hold an unreadable
        /// text: the value is any of them ([`merged`]).
        Any(Vec<Value>),
        Unknown,
    }
    /// An expression as far as a key can pass through it, without its scope: the parts that
    /// [`Value`] holds, and the names, fields and literal indexes still to be resolved.
    enum Shape {
        Text(String),
        List(Vec<Shape>),
        Variant(String, Vec<Shape>),
        Record(String, Vec<(String, Shape)>),
        Repeat(Box<Shape>, Option<u64>),
        Name(String),
        Field(Box<Shape>, Member),
        /// An index into an array: where literals and their arithmetic fix it, that item,
        /// else any item.
        Index(Box<Shape>, Option<u64>),
        /// A block, whose value is the expression that ends it.
        Block(Box<BlockShape>),
        /// The branches of an `if` with an `else`: the value is any of theirs.
        Either(Vec<Shape>),
        /// A `match` of a value: the value is any arm's, with the arm's pattern bound.
        Match(Box<Shape>, Vec<(Pattern, Shape)>),
        Unknown,
    }
    enum Member {
        At(usize),
        Named(String),
    }
    /// The most items of an array that a `for` loop's body is checked for, one by one, and the
    /// most checks of loop bodies in all, so that nested loops stay bounded.
    const LOOP_ITEMS: usize = 32;
    const LOOP_BODIES: usize = 1024;
    fn last_name(path: &syn::Path) -> Option<String> {
        path.segments
            .last()
            .map(|segment| segment.ident.unraw().to_string())
    }
    /// The names that a call may construct a value of: a tuple struct or a tuple variant. A
    /// call of a function holds what the function returns, not its arguments, so it fixes no
    /// part. A name declared in the source as a tuple struct or variant is a constructor, and
    /// one declared as a function is not; any other name is a constructor when it starts with
    /// an upper-case letter, as Rust names types and variants (`Some`), and a function else.
    #[derive(Default)]
    struct Calls {
        functions: BTreeSet<String>,
        constructors: BTreeSet<String>,
    }
    impl Calls {
        fn of(file: &syn::File) -> Self {
            let mut calls = Calls::default();
            calls.visit_file(file);
            calls
        }
        fn constructs(&self, name: &str) -> bool {
            self.constructors.contains(name)
                || (!self.functions.contains(name)
                    && name.starts_with(|first: char| first.is_ascii_uppercase()))
        }
    }
    impl<'ast> Visit<'ast> for Calls {
        fn visit_signature(&mut self, signature: &'ast syn::Signature) {
            self.functions.insert(signature.ident.unraw().to_string());
            syn::visit::visit_signature(self, signature);
        }
        fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
            if matches!(item.fields, syn::Fields::Unnamed(_)) {
                self.constructors.insert(item.ident.unraw().to_string());
            }
            syn::visit::visit_item_struct(self, item);
        }
        fn visit_variant(&mut self, variant: &'ast syn::Variant) {
            if matches!(variant.fields, syn::Fields::Unnamed(_)) {
                self.constructors.insert(variant.ident.unraw().to_string());
            }
            syn::visit::visit_variant(self, variant);
        }
    }
    fn shape(expr: &Expr, calls: &Calls) -> Shape {
        let list =
            |items: &mut dyn Iterator<Item = &Expr>| items.map(|item| shape(item, calls)).collect();
        // A borrow of a text, `&"KEY"`, coerces to the same key where it is read.
        match unborrowed(expr) {
            Expr::Lit(lit) => match &lit.lit {
                Lit::Str(text) => Shape::Text(text.value()),
                _ => Shape::Unknown,
            },
            Expr::Path(path) if path.qself.is_none() => match path.path.get_ident() {
                Some(name) => Shape::Name(name.unraw().to_string()),
                None => Shape::Unknown,
            },
            Expr::Tuple(tuple) => Shape::List(list(&mut tuple.elems.iter())),
            Expr::Array(array) => Shape::List(list(&mut array.elems.iter())),
            Expr::Call(call) => match unparenthesized(&call.func) {
                Expr::Path(path) if path.qself.is_none() => match last_name(&path.path) {
                    Some(name) if calls.constructs(&name) => {
                        Shape::Variant(name, list(&mut call.args.iter()))
                    }
                    _ => Shape::Unknown,
                },
                _ => Shape::Unknown,
            },
            Expr::Repeat(repeat) => Shape::Repeat(
                Box::new(shape(&repeat.expr, calls)),
                literal_length(&repeat.len),
            ),
            Expr::Struct(record) if record.qself.is_none() && record.rest.is_none() => {
                let Some(name) = last_name(&record.path) else {
                    return Shape::Unknown;
                };
                let fields = record
                    .fields
                    .iter()
                    .filter_map(|field| match &field.member {
                        syn::Member::Named(member) => {
                            Some((member.unraw().to_string(), shape(&field.expr, calls)))
                        }
                        syn::Member::Unnamed(_) => None,
                    })
                    .collect();
                Shape::Record(name, fields)
            }
            Expr::Field(field) => {
                let member = match &field.member {
                    syn::Member::Unnamed(index) => Member::At(index.index as usize),
                    syn::Member::Named(member) => Member::Named(member.unraw().to_string()),
                };
                Shape::Field(Box::new(shape(&field.base, calls)), member)
            }
            // An index that is not fixed by literals may be any item of the array, as a
            // constant expression or a computed index that compiles selects one of them.
            Expr::Index(index) => Shape::Index(
                Box::new(shape(&index.expr, calls)),
                literal_length(&index.index),
            ),
            // A label's `break` with a value is not followed: the value is the block's end.
            Expr::Block(block) => block_shape(&block.block, calls),
            Expr::Unsafe(block) => block_shape(&block.block, calls),
            Expr::Const(block) => block_shape(&block.block, calls),
            // The bindings of an `if let` are seen in the `then` block, but the condition is
            // outside it: the block's constants do not reach the condition's initializers.
            Expr::If(branches) => match &branches.else_branch {
                Some((_, otherwise)) => Shape::Either(vec![
                    Shape::Block(Box::new(BlockShape {
                        constants: Rc::default(),
                        lets: condition_lets(&branches.cond, calls),
                        assigns: Vec::new(),
                        tail: Some(block_shape(&branches.then_branch, calls)),
                    })),
                    shape(otherwise, calls),
                ]),
                None => Shape::Unknown,
            },
            Expr::Match(matched) => Shape::Match(
                Box::new(shape(&matched.expr, calls)),
                matched
                    .arms
                    .iter()
                    .map(|arm| (Pattern::of(&arm.pat), shape(&arm.body, calls)))
                    .collect(),
            ),
            _ => Shape::Unknown,
        }
    }
    /// The length of a repeat array that integer literals fix, with `+`, `-`, `*`, `/` and
    /// `%` in parentheses as needed; `None` for any other length. It is counted in 64 bits, as
    /// `usize` is where the policy compiles for the server: the browser's build has 32-bit `usize`.
    fn literal_length(len: &Expr) -> Option<u64> {
        match unparenthesized(len) {
            Expr::Lit(syn::ExprLit {
                lit: Lit::Int(len), ..
            }) => len.base10_parse::<u64>().ok(),
            Expr::Binary(binary) => {
                let (left, right) = (
                    literal_length(&binary.left)?,
                    literal_length(&binary.right)?,
                );
                match binary.op {
                    syn::BinOp::Add(_) => left.checked_add(right),
                    syn::BinOp::Sub(_) => left.checked_sub(right),
                    syn::BinOp::Mul(_) => left.checked_mul(right),
                    syn::BinOp::Div(_) => left.checked_div(right),
                    syn::BinOp::Rem(_) => left.checked_rem(right),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    type Constants = BTreeMap<String, Shape>;
    /// A pattern as far as a key can pass through it, without its source: what [`bind`]
    /// follows.
    enum PatShape {
        /// A name that is not `mut`, plain or `ref`, with its subpattern after `@`.
        Name(String, Option<Box<PatShape>>),
        Tuple(Vec<PatShape>),
        Slice(Vec<PatShape>),
        TupleStruct(String, Vec<PatShape>),
        Struct(String, Vec<(String, PatShape)>),
        /// The rest of a tuple or an array, `..`, with the name of `NAME @ ..` where it is not
        /// `mut`.
        Rest(Option<String>),
        /// Alternatives, `A | B`: a name holds the part of whichever alternative matched.
        Or(Vec<PatShape>),
        /// Any other pattern, which fixes no name to a known part.
        Other,
    }
    impl PatShape {
        fn of(pattern: &Pat) -> Self {
            let list = |items: &Punctuated<Pat, Token![,]>| items.iter().map(Self::of).collect();
            match pattern {
                Pat::Type(typed) => Self::of(&typed.pat),
                Pat::Paren(inner) => Self::of(&inner.pat),
                Pat::Reference(borrow) if borrow.mutability.is_none() => Self::of(&borrow.pat),
                Pat::Rest(_) => Self::Rest(None),
                Pat::Or(or) => Self::Or(or.cases.iter().map(Self::of).collect()),
                Pat::Ident(name) => {
                    let immutable = name.mutability.is_none();
                    match &name.subpat {
                        Some((_, subpattern)) if matches!(**subpattern, Pat::Rest(_)) => {
                            Self::Rest(immutable.then(|| name.ident.unraw().to_string()))
                        }
                        _ if !immutable => Self::Other,
                        subpattern => Self::Name(
                            name.ident.unraw().to_string(),
                            subpattern
                                .as_ref()
                                .map(|(_, subpattern)| Box::new(Self::of(subpattern))),
                        ),
                    }
                }
                Pat::Tuple(tuple) => Self::Tuple(list(&tuple.elems)),
                Pat::Slice(slice) => Self::Slice(list(&slice.elems)),
                Pat::TupleStruct(tuple) if tuple.qself.is_none() => match last_name(&tuple.path) {
                    Some(name) => Self::TupleStruct(name, list(&tuple.elems)),
                    None => Self::Other,
                },
                Pat::Struct(record) if record.qself.is_none() => match last_name(&record.path) {
                    Some(name) => Self::Struct(
                        name,
                        record
                            .fields
                            .iter()
                            .filter_map(|field| match &field.member {
                                syn::Member::Named(member) => {
                                    Some((member.unraw().to_string(), Self::of(&field.pat)))
                                }
                                syn::Member::Unnamed(_) => None,
                            })
                            .collect(),
                    ),
                    None => Self::Other,
                },
                _ => Self::Other,
            }
        }
        /// The pattern that the left side of an assignment, `(a, b) = ...`, destructures its
        /// value by, as Rust reads the expression as a pattern.
        fn assignee(expr: &Expr) -> Self {
            let list =
                |items: &Punctuated<Expr, Token![,]>| items.iter().map(Self::assignee).collect();
            match expr {
                Expr::Paren(inner) => Self::assignee(&inner.expr),
                Expr::Group(inner) => Self::assignee(&inner.expr),
                Expr::Path(path) if path.qself.is_none() => match path.path.get_ident() {
                    Some(name) => Self::Name(name.unraw().to_string(), None),
                    None => Self::Other,
                },
                Expr::Range(range) if range.start.is_none() && range.end.is_none() => {
                    Self::Rest(None)
                }
                Expr::Tuple(tuple) => Self::Tuple(list(&tuple.elems)),
                Expr::Array(array) => Self::Slice(list(&array.elems)),
                Expr::Call(call) => match unparenthesized(&call.func) {
                    Expr::Path(path) if path.qself.is_none() => match last_name(&path.path) {
                        Some(name) => Self::TupleStruct(name, list(&call.args)),
                        None => Self::Other,
                    },
                    _ => Self::Other,
                },
                Expr::Struct(record) if record.qself.is_none() => match last_name(&record.path) {
                    Some(name) => Self::Struct(
                        name,
                        record
                            .fields
                            .iter()
                            .filter_map(|field| match &field.member {
                                syn::Member::Named(member) => {
                                    Some((member.unraw().to_string(), Self::assignee(&field.expr)))
                                }
                                syn::Member::Unnamed(_) => None,
                            })
                            .collect(),
                    ),
                    None => Self::Other,
                },
                _ => Self::Other,
            }
        }
        /// The names that the pattern binds to an immutable part.
        fn names(&self, names: &mut Vec<String>) {
            match self {
                Self::Name(name, subpattern) => {
                    names.push(name.clone());
                    if let Some(subpattern) = subpattern {
                        subpattern.names(names);
                    }
                }
                Self::Tuple(patterns)
                | Self::Slice(patterns)
                | Self::TupleStruct(_, patterns)
                | Self::Or(patterns) => {
                    for pattern in patterns {
                        pattern.names(names);
                    }
                }
                Self::Struct(_, fields) => {
                    for (_, pattern) in fields {
                        pattern.names(names);
                    }
                }
                Self::Rest(Some(name)) => names.push(name.clone()),
                Self::Rest(None) | Self::Other => {}
            }
        }
    }
    /// A pattern of a binding inside an expression: its shape, and every name that it binds,
    /// each of which hides a name of an outer scope.
    struct Pattern {
        shape: PatShape,
        names: Vec<String>,
    }
    impl Pattern {
        fn of(pattern: &Pat) -> Self {
            struct Names(Vec<String>);
            impl<'ast> Visit<'ast> for Names {
                fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
                    self.0.push(pattern.ident.unraw().to_string());
                    syn::visit::visit_pat_ident(self, pattern);
                }
            }
            let mut names = Names(Vec::new());
            names.visit_pat(pattern);
            Pattern {
                shape: PatShape::of(pattern),
                names: names.0,
            }
        }
        /// Bind the pattern's names in `locals`: each hides an outer name, and holds the part
        /// of `value` that it binds where the value fixes it.
        fn bind(&self, value: Value, locals: &mut BTreeMap<String, Value>) {
            for name in &self.names {
                locals.insert(name.clone(), Value::Unknown);
            }
            bind(&self.shape, value, locals);
        }
    }
    /// Bind the names of `pattern` that hold an immutable part of `value`, as Rust matches it:
    /// a name, a `ref` name, either with a type, in parentheses or under borrow patterns, a
    /// name bound with `@` and the names of its subpattern, and the parts of tuples, arrays,
    /// tuple structs and structs. A `mut` name stays unknown, as does a part that the value
    /// does not fix.
    fn bind(pattern: &PatShape, value: Value, locals: &mut BTreeMap<String, Value>) {
        // Each alternative of a pattern, or of a value, may be the one that matches: a name
        // holds what any of them binds to it.
        if let PatShape::Or(cases) = pattern {
            bind_alternatives(cases.iter().map(|case| (case, value.clone())), locals);
            return;
        }
        if let Value::Any(values) = value {
            bind_alternatives(values.into_iter().map(|value| (pattern, value)), locals);
            return;
        }
        if value == Value::Unchecked {
            // A value past the bound may hold anything: so may each name that it binds.
            match pattern {
                PatShape::Name(name, subpattern) => {
                    if let Some(subpattern) = subpattern {
                        bind(subpattern, Value::Unchecked, locals);
                    }
                    locals.insert(name.clone(), Value::Unchecked);
                }
                PatShape::Tuple(patterns)
                | PatShape::Slice(patterns)
                | PatShape::TupleStruct(_, patterns) => {
                    for pattern in patterns {
                        bind(pattern, Value::Unchecked, locals);
                    }
                }
                PatShape::Struct(_, fields) => {
                    for (_, pattern) in fields {
                        bind(pattern, Value::Unchecked, locals);
                    }
                }
                PatShape::Rest(Some(name)) => {
                    locals.insert(name.clone(), Value::Unchecked);
                }
                PatShape::Rest(None) | PatShape::Or(_) | PatShape::Other => {}
            }
            return;
        }
        match pattern {
            PatShape::Name(name, subpattern) => {
                if let Some(subpattern) = subpattern {
                    bind(subpattern, value.clone(), locals);
                }
                locals.insert(name.clone(), value);
            }
            PatShape::Tuple(patterns) => {
                if let Value::List(items) = value {
                    bind_list(patterns, items, locals);
                }
            }
            PatShape::Slice(patterns) => match value {
                Value::List(items) => bind_list(patterns, items, locals),
                Value::Repeat(item, len) => bind_repeat(patterns, *item, len, locals),
                _ => {}
            },
            PatShape::TupleStruct(name, patterns) => {
                if let Value::Variant(variant, items) = value
                    && *name == variant
                {
                    bind_list(patterns, items, locals);
                }
            }
            PatShape::Struct(name, fields) => {
                if let Value::Record(record, mut parts) = value
                    && *name == record
                {
                    for (field, pattern) in fields {
                        if let Some(part) = parts.remove(field) {
                            bind(pattern, part, locals);
                        }
                    }
                }
            }
            PatShape::Rest(_) | PatShape::Or(_) | PatShape::Other => {}
        }
    }
    /// Bind each pattern to its value apart, and each name that any of them binds to what
    /// any binds it to, merged ([`merged`]).
    fn bind_alternatives<'a>(
        alternatives: impl Iterator<Item = (&'a PatShape, Value)>,
        locals: &mut BTreeMap<String, Value>,
    ) {
        let mut bound: BTreeMap<String, Value> = BTreeMap::new();
        for (pattern, value) in alternatives {
            let mut names = BTreeMap::new();
            bind(pattern, value, &mut names);
            for (name, value) in names {
                let value = match bound.remove(&name) {
                    Some(earlier) => merged(earlier, value),
                    None => value,
                };
                bound.insert(name, value);
            }
        }
        locals.extend(bound);
    }
    /// Bind the items of `[item; len]` to the patterns of an array, around one `..`: each
    /// pattern takes `item`, and a name of the rest the repeat of what it holds.
    /// A length that the source does not fix is the one that the patterns take, as Rust
    /// compiles them.
    fn bind_repeat(
        patterns: &[PatShape],
        item: Value,
        len: Option<u64>,
        locals: &mut BTreeMap<String, Value>,
    ) {
        let at = patterns
            .iter()
            .position(|pattern| matches!(pattern, PatShape::Rest(_)));
        let fixed = (patterns.len() - usize::from(at.is_some())) as u64;
        if let Some(len) = len
            && ((at.is_none() && fixed != len) || fixed > len)
        {
            return;
        }
        for (index, pattern) in patterns.iter().enumerate() {
            if Some(index) != at {
                bind(pattern, item.clone(), locals);
            } else if let PatShape::Rest(Some(name)) = pattern {
                let middle = Value::Repeat(Box::new(item.clone()), len.map(|len| len - fixed));
                locals.insert(name.clone(), middle);
            }
        }
    }
    /// Bind the parts `items` to the patterns of a tuple or an array, around one `..`.
    fn bind_list(patterns: &[PatShape], items: Vec<Value>, locals: &mut BTreeMap<String, Value>) {
        match patterns
            .iter()
            .position(|pattern| matches!(pattern, PatShape::Rest(_)))
        {
            None if patterns.len() == items.len() => {
                for (pattern, item) in patterns.iter().zip(items) {
                    bind(pattern, item, locals);
                }
            }
            Some(at) if patterns.len() - 1 <= items.len() => {
                let after = patterns.len() - 1 - at;
                let back = items.len() - after;
                for (pattern, item) in patterns[..at].iter().zip(&items[..at]) {
                    bind(pattern, item.clone(), locals);
                }
                for (pattern, item) in patterns[at + 1..].iter().zip(&items[back..]) {
                    bind(pattern, item.clone(), locals);
                }
                if let PatShape::Rest(Some(name)) = &patterns[at] {
                    let middle = Value::List(items[at..back].to_vec());
                    locals.insert(name.clone(), middle);
                }
            }
            _ => {}
        }
    }
    /// A block as far as a key can pass through it: its items' constants, its `let`
    /// statements in order, and the expression that ends it, which is its value. The
    /// conditions of an `if let` are such a block without constants around its `then` block.
    struct BlockShape {
        constants: Rc<Constants>,
        lets: Vec<(Pattern, Option<Shape>)>,
        /// The assignments in the block's statements that may initialize a name that a `let`
        /// of the block declared without a value.
        assigns: Vec<Assign>,
        tail: Option<Shape>,
    }
    /// An assignment `PATTERN = VALUE` in a statement of a block, which runs before the
    /// block's `let` number `at`. `hidden` holds the names that a scope inside the statement
    /// binds around the assignment: a name of them that the pattern assigns is not the
    /// block's. A value that names one of them is not followed (`None`): it is past the
    /// bound ([`Value::Unchecked`]).
    struct Assign {
        at: usize,
        pattern: PatShape,
        value: Option<Shape>,
        hidden: BTreeSet<String>,
    }
    /// The assignments in a statement, with the names that the scopes inside it bind around
    /// each. Items are skipped: their code cannot assign a local binding of the block.
    struct Assigns<'c> {
        calls: &'c Calls,
        at: usize,
        hidden: Vec<BTreeSet<String>>,
        found: Vec<Assign>,
    }
    impl Assigns<'_> {
        fn hide(&mut self, pattern: &Pat) {
            let names = Pattern::of(pattern).names;
            self.hidden
                .last_mut()
                .expect("a scope inside the statement")
                .extend(names);
        }
        fn scoped(&mut self, visit: impl FnOnce(&mut Self)) {
            self.hidden.push(BTreeSet::new());
            visit(self);
            self.hidden.pop();
        }
    }
    impl<'ast> Visit<'ast> for Assigns<'_> {
        fn visit_item(&mut self, _: &'ast Item) {}
        fn visit_block(&mut self, block: &'ast Block) {
            self.scoped(|assigns| {
                for stmt in &block.stmts {
                    if let Stmt::Item(Item::Const(item)) = stmt {
                        let name = item.ident.unraw().to_string();
                        assigns.hidden.last_mut().expect("a scope").insert(name);
                    }
                }
                syn::visit::visit_block(assigns, block);
            });
        }
        fn visit_local(&mut self, local: &'ast syn::Local) {
            if let Some(init) = &local.init {
                self.visit_expr(&init.expr);
                if let Some((_, otherwise)) = &init.diverge {
                    self.visit_expr(otherwise);
                }
            }
            self.hide(&local.pat);
        }
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            self.scoped(|assigns| {
                assigns.hide(&arm.pat);
                if let Some((_, guard)) = &arm.guard {
                    assigns.visit_expr(guard);
                }
                assigns.visit_expr(&arm.body);
            });
        }
        fn visit_expr_if(&mut self, expr: &'ast syn::ExprIf) {
            self.scoped(|assigns| {
                assigns.visit_expr(&expr.cond);
                assigns.visit_block(&expr.then_branch);
            });
            if let Some((_, otherwise)) = &expr.else_branch {
                self.visit_expr(otherwise);
            }
        }
        fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
            self.scoped(|assigns| {
                assigns.visit_expr(&expr.cond);
                assigns.visit_block(&expr.body);
            });
        }
        fn visit_expr_let(&mut self, expr: &'ast syn::ExprLet) {
            self.visit_expr(&expr.expr);
            self.hide(&expr.pat);
        }
        fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
            self.visit_expr(&expr.expr);
            self.scoped(|assigns| {
                assigns.hide(&expr.pat);
                assigns.visit_block(&expr.body);
            });
        }
        fn visit_expr_closure(&mut self, expr: &'ast syn::ExprClosure) {
            self.scoped(|assigns| {
                for input in &expr.inputs {
                    assigns.hide(input);
                }
                assigns.visit_expr(&expr.body);
            });
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if let Some((value, pattern, guard)) = matches_args(mac) {
                self.visit_expr(&value);
                if let Some(guard) = &guard {
                    self.scoped(|assigns| {
                        assigns.hide(&pattern);
                        assigns.visit_expr(guard);
                    });
                }
            } else if let Some(args) = assert_args(mac) {
                for arg in &args {
                    self.visit_expr(arg);
                }
            }
        }
        fn visit_expr_assign(&mut self, expr: &'ast syn::ExprAssign) {
            // The value runs before the assignment.
            self.visit_expr(&expr.right);
            let hidden: BTreeSet<String> = self.hidden.iter().flatten().cloned().collect();
            let value = shape(&expr.right, self.calls);
            let value = (!mentions(&value, &hidden)).then_some(value);
            self.found.push(Assign {
                at: self.at,
                pattern: PatShape::assignee(&expr.left),
                value,
                hidden,
            });
        }
    }
    /// Whether `shape` names one of `names` anywhere.
    fn mentions(shape: &Shape, names: &BTreeSet<String>) -> bool {
        let any = |shapes: &[Shape]| shapes.iter().any(|shape| mentions(shape, names));
        match shape {
            Shape::Name(name) => names.contains(name),
            Shape::Text(_) | Shape::Unknown => false,
            Shape::List(items) | Shape::Variant(_, items) | Shape::Either(items) => any(items),
            Shape::Record(_, fields) => fields.iter().any(|(_, part)| mentions(part, names)),
            Shape::Repeat(part, _) | Shape::Field(part, _) | Shape::Index(part, _) => {
                mentions(part, names)
            }
            Shape::Block(block) => {
                block.constants.values().any(|part| mentions(part, names))
                    || block
                        .lets
                        .iter()
                        .any(|(_, init)| init.as_ref().is_some_and(|init| mentions(init, names)))
                    || block.assigns.iter().any(|assign| {
                        assign
                            .value
                            .as_ref()
                            .is_some_and(|value| mentions(value, names))
                    })
                    || block
                        .tail
                        .as_ref()
                        .is_some_and(|tail| mentions(tail, names))
            }
            Shape::Match(matched, arms) => {
                mentions(matched, names) || arms.iter().any(|(_, body)| mentions(body, names))
            }
        }
    }
    fn block_shape(block: &Block, calls: &Calls) -> Shape {
        let constants = Rc::new(constants(
            block.stmts.iter().filter_map(|stmt| match stmt {
                Stmt::Item(item) => Some(item),
                _ => None,
            }),
            calls,
        ));
        let mut lets = Vec::new();
        let mut assigns = Assigns {
            calls,
            at: 0,
            hidden: vec![BTreeSet::new()],
            found: Vec::new(),
        };
        for stmt in &block.stmts {
            assigns.at = lets.len();
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        assigns.visit_expr(&init.expr);
                        if let Some((_, otherwise)) = &init.diverge {
                            assigns.visit_expr(otherwise);
                        }
                    }
                    lets.push((
                        Pattern::of(&local.pat),
                        local.init.as_ref().map(|init| shape(&init.expr, calls)),
                    ));
                }
                Stmt::Expr(expr, _) => assigns.visit_expr(expr),
                Stmt::Macro(mac) => assigns.visit_macro(&mac.mac),
                Stmt::Item(_) => {}
            }
        }
        let tail = match block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => Some(shape(tail, calls)),
            _ => None,
        };
        Shape::Block(Box::new(BlockShape {
            constants,
            lets,
            assigns: assigns.found,
            tail,
        }))
    }
    /// The bindings of the `let` conditions of an `if`, in order: `let PAT = EXPR` joined by
    /// `&&`.
    fn condition_lets(condition: &Expr, calls: &Calls) -> Vec<(Pattern, Option<Shape>)> {
        match condition {
            Expr::Let(binding) => {
                vec![(Pattern::of(&binding.pat), Some(shape(&binding.expr, calls)))]
            }
            Expr::Binary(binary) if matches!(binary.op, BinOp::And(_)) => {
                let mut lets = condition_lets(&binary.left, calls);
                lets.extend(condition_lets(&binary.right, calls));
                lets
            }
            _ => Vec::new(),
        }
    }
    fn constants<'a>(items: impl Iterator<Item = &'a Item>, calls: &Calls) -> Constants {
        items
            .filter_map(|item| {
                let Item::Const(item) = item else { return None };
                Some((item.ident.unraw().to_string(), shape(&item.expr, calls)))
            })
            .collect()
    }
    #[derive(Default)]
    struct Scope {
        constants: Rc<Constants>,
        // An unknown binding still shadows any text with the same name in an outer scope.
        locals: BTreeMap<String, Value>,
        /// The immutable names that a `let` without a value declared: an assignment
        /// initializes each, once on any path, so each holds what any assignment gives it.
        deferred: BTreeSet<String>,
    }
    impl Scope {
        /// Bind `pattern` of a `let`, which declares its immutable names without a value
        /// where `value` is `None`.
        fn declare(&mut self, pattern: &Pattern, value: Option<Value>) {
            for name in &pattern.names {
                self.deferred.remove(name);
            }
            if value.is_none() {
                let mut names = Vec::new();
                pattern.shape.names(&mut names);
                self.deferred.extend(names);
            }
            pattern.bind(value.unwrap_or(Value::Unknown), &mut self.locals);
        }
    }
    /// Assign `value` by `pattern`: each name that it binds holds the part of the value that
    /// it takes, and each name that a `let` declared without a value, in the nearest scope
    /// that binds the name, holds that part besides what it held ([`merged`]). `scopes` are
    /// from the innermost outward, as far as local bindings are seen.
    fn assign<'s>(
        scopes: impl Iterator<Item = &'s mut Scope>,
        pattern: &PatShape,
        value: Value,
        hidden: &BTreeSet<String>,
    ) {
        let mut parts = BTreeMap::new();
        bind(pattern, value, &mut parts);
        parts.retain(|name, _| !hidden.contains(name));
        for scope in scopes {
            if parts.is_empty() {
                break;
            }
            parts.retain(|name, part| {
                if !scope.locals.contains_key(name) {
                    return true;
                }
                if scope.deferred.contains(name) {
                    let earlier = scope.locals.remove(name).unwrap_or(Value::Unknown);
                    scope.locals.insert(
                        name.clone(),
                        merged(earlier, std::mem::replace(part, Value::Unknown)),
                    );
                }
                false
            });
        }
    }
    /// The value of `shape` where `scopes` are seen, and their local bindings from
    /// `first_local` on.
    fn value_in(scopes: &[&Scope], first_local: usize, shape: &Shape, budget: &mut u32) -> Value {
        if *budget == 0 {
            return Value::Unchecked;
        }
        *budget -= 1;
        let mut list = |items: &[Shape]| -> Vec<Value> {
            items
                .iter()
                .map(|item| value_in(scopes, first_local, item, budget))
                .collect()
        };
        match shape {
            Shape::Text(text) => Value::Text(text.clone()),
            Shape::List(items) => Value::List(list(items)),
            Shape::Variant(name, items) => Value::Variant(name.clone(), list(items)),
            Shape::Record(name, fields) => Value::Record(
                name.clone(),
                fields
                    .iter()
                    .map(|(field, part)| {
                        (field.clone(), value_in(scopes, first_local, part, budget))
                    })
                    .collect(),
            ),
            Shape::Repeat(item, len) => {
                Value::Repeat(Box::new(value_in(scopes, first_local, item, budget)), *len)
            }
            Shape::Name(name) => named_in(scopes, first_local, name, budget),
            Shape::Field(base, member) => each(
                value_in(scopes, first_local, base, budget),
                &|base| match (base, member) {
                    (Value::Unchecked, _) => Value::Unchecked,
                    (Value::List(items) | Value::Variant(_, items), Member::At(at)) => {
                        items.get(*at).cloned().unwrap_or(Value::Unknown)
                    }
                    (Value::Record(_, fields), Member::Named(member)) => {
                        fields.get(member).cloned().unwrap_or(Value::Unknown)
                    }
                    _ => Value::Unknown,
                },
            ),
            Shape::Index(base, at) => {
                each(
                    value_in(scopes, first_local, base, budget),
                    &|base| match (base, *at) {
                        (Value::Unchecked, _) => Value::Unchecked,
                        (Value::List(items), Some(at)) => {
                            let item = usize::try_from(at).ok().and_then(|at| items.get(at));
                            item.cloned().unwrap_or(Value::Unknown)
                        }
                        (Value::List(items), None) => {
                            items.into_iter().reduce(merged).unwrap_or(Value::Unknown)
                        }
                        (Value::Repeat(item, len), Some(at)) if len.is_none_or(|len| at < len) => {
                            *item
                        }
                        (Value::Repeat(item, _), None) => *item,
                        _ => Value::Unknown,
                    },
                )
            }
            Shape::Block(block) => {
                // The block's bindings are seen inside it, also where `scopes` see no local
                // binding (a constant's value).
                let visible = first_local.min(scopes.len());
                let mut scope = Scope {
                    constants: Rc::clone(&block.constants),
                    ..Scope::default()
                };
                let inside = |scope: &Scope, shape: &Shape, budget: &mut u32| {
                    let mut chain = scopes.to_vec();
                    chain.push(scope);
                    value_in(&chain, visible, shape, budget)
                };
                let mut assigns = block.assigns.iter().peekable();
                for at in 0..=block.lets.len() {
                    while let Some(found) = assigns.next_if(|found| found.at <= at) {
                        let value = match &found.value {
                            Some(value) => inside(&scope, value, budget),
                            None => Value::Unchecked,
                        };
                        assign(
                            std::iter::once(&mut scope),
                            &found.pattern,
                            value,
                            &found.hidden,
                        );
                    }
                    let Some((pattern, init)) = block.lets.get(at) else {
                        break;
                    };
                    let value = init.as_ref().map(|init| inside(&scope, init, budget));
                    scope.declare(pattern, value);
                }
                match &block.tail {
                    Some(tail) => inside(&scope, tail, budget),
                    None => Value::Unknown,
                }
            }
            Shape::Either(branches) => branches
                .iter()
                .map(|branch| value_in(scopes, first_local, branch, budget))
                .reduce(merged)
                .unwrap_or(Value::Unknown),
            Shape::Match(matched, arms) => {
                let value = value_in(scopes, first_local, matched, budget);
                let visible = first_local.min(scopes.len());
                arms.iter()
                    .map(|(pattern, body)| {
                        let mut scope = Scope::default();
                        pattern.bind(value.clone(), &mut scope.locals);
                        let mut chain = scopes.to_vec();
                        chain.push(&scope);
                        value_in(&chain, visible, body, budget)
                    })
                    .reduce(merged)
                    .unwrap_or(Value::Unknown)
            }
            Shape::Unknown => Value::Unknown,
        }
    }
    /// `part` of `value`, and of each of its alternatives where it is [`Value::Any`], merged.
    fn each(value: Value, part: &dyn Fn(Value) -> Value) -> Value {
        match value {
            Value::Any(values) => values
                .into_iter()
                .map(|value| each(value, part))
                .reduce(merged)
                .unwrap_or(Value::Unknown),
            value => part(value),
        }
    }
    /// What a read by `value` as a key finds that makes no wallet: an unreadable text or a
    /// part past the bound, in the value or in any of its alternatives.
    fn unreadable_key(value: &Value) -> Option<NamedKey> {
        match value {
            Value::Text(text) if !readable_key(text) => Some(NamedKey::Unreadable(text.clone())),
            Value::Unchecked => Some(NamedKey::Unchecked),
            Value::Any(values) => values.iter().find_map(unreadable_key),
            _ => None,
        }
    }
    fn named_in(scopes: &[&Scope], first_local: usize, key: &str, budget: &mut u32) -> Value {
        for (depth, scope) in scopes.iter().enumerate().rev() {
            if depth >= first_local
                && let Some(value) = scope.locals.get(key)
            {
                return value.clone();
            }
            if let Some(constant) = scope.constants.get(key) {
                // A constant sees items where it was declared, without local bindings.
                return value_in(&scopes[..=depth], usize::MAX, constant, budget);
            }
        }
        Value::Unknown
    }
    struct Reads {
        calls: Calls,
        scopes: Vec<Scope>,
        first_local_scope: usize,
        unreadable: Option<NamedKey>,
        loop_bodies: usize,
    }
    impl Reads {
        fn value(&self, expr: &Expr) -> Value {
            let mut budget = BUDGET;
            let scopes: Vec<&Scope> = self.scopes.iter().collect();
            value_in(
                &scopes,
                self.first_local_scope,
                &shape(expr, &self.calls),
                &mut budget,
            )
        }

        fn scoped(&mut self, scope: Scope, visit: impl FnOnce(&mut Self)) {
            self.scopes.push(scope);
            visit(self);
            self.scopes.pop();
        }

        fn bind_local(&mut self, name: String, value: Value) {
            self.scopes.last_mut().unwrap().locals.insert(name, value);
        }

        /// Bind the names of `pattern` that hold an immutable part of `value`, as Rust matches
        /// it ([`bind`]).
        fn bind(&mut self, pattern: &Pat, value: Value) {
            let locals = &mut self.scopes.last_mut().unwrap().locals;
            bind(&PatShape::of(pattern), value, locals);
        }

        fn check_key(&mut self, arg: &Expr) {
            if self.unreadable.is_none() {
                self.unreadable = unreadable_key(&self.value(arg));
            }
        }
    }
    /// `value` with each text replaced by one text that tells only whether it is a readable
    /// key: what a check of a read can tell apart.
    fn kind(value: &Value) -> Value {
        match value {
            Value::Text(text) if readable_key(text) => Value::Text("_".into()),
            Value::Text(_) => Value::Text(String::new()),
            Value::List(items) => Value::List(items.iter().map(kind).collect()),
            Value::Variant(name, items) => {
                Value::Variant(name.clone(), items.iter().map(kind).collect())
            }
            Value::Record(name, fields) => Value::Record(
                name.clone(),
                fields
                    .iter()
                    .map(|(field, part)| (field.clone(), kind(part)))
                    .collect(),
            ),
            Value::Repeat(item, len) => Value::Repeat(Box::new(kind(item)), *len),
            Value::Any(values) => Value::Any(values.iter().map(kind).collect()),
            Value::Unchecked => Value::Unchecked,
            Value::Unknown => Value::Unknown,
        }
    }
    /// Whether `value` holds a text that is no readable key.
    fn holds_unreadable(value: &Value) -> bool {
        match value {
            Value::Text(text) => !readable_key(text),
            Value::List(items) | Value::Variant(_, items) => items.iter().any(holds_unreadable),
            Value::Record(_, fields) => fields.values().any(holds_unreadable),
            Value::Repeat(item, _) => holds_unreadable(item),
            Value::Any(values) => values.iter().any(holds_unreadable),
            Value::Unchecked => true,
            Value::Unknown => false,
        }
    }
    /// Whether `first` and `second` have one shape that [`merged`] merges part by part.
    fn alike(first: &Value, second: &Value) -> bool {
        match (first, second) {
            (Value::Text(_), Value::Text(_)) | (Value::Repeat(..), Value::Repeat(..)) => true,
            (Value::List(first), Value::List(second)) => first.len() == second.len(),
            (Value::Variant(name, first), Value::Variant(other, second)) => {
                name == other && first.len() == second.len()
            }
            (Value::Record(name, _), Value::Record(other, _)) => name == other,
            _ => false,
        }
    }
    /// Two values as one value that holds, at each part, an unreadable text of either where
    /// one has it, and a known part over an unknown one. Of two parts of different shapes (two
    /// variants), one that holds no unreadable text is dropped, since no part of it makes a
    /// read refused; where both hold one, the value is either ([`Value::Any`]), each merged
    /// with an alternative of its shape. Past [`LOOP_ITEMS`] shapes the part is past the
    /// bound ([`Value::Unchecked`]).
    fn merged(first: Value, second: Value) -> Value {
        let parts = |first: Vec<Value>, second: Vec<Value>| -> Vec<Value> {
            first
                .into_iter()
                .zip(second)
                .map(|(a, b)| merged(a, b))
                .collect()
        };
        match (first, second) {
            (Value::Text(first), Value::Text(second)) => {
                Value::Text(if readable_key(&first) { second } else { first })
            }
            (Value::List(first), Value::List(second)) if first.len() == second.len() => {
                Value::List(parts(first, second))
            }
            (Value::Variant(name, first), Value::Variant(other, second))
                if name == other && first.len() == second.len() =>
            {
                Value::Variant(name, parts(first, second))
            }
            (Value::Record(name, mut first), Value::Record(other, second)) if name == other => {
                for (field, part) in second {
                    let part = match first.remove(&field) {
                        Some(earlier) => merged(earlier, part),
                        None => part,
                    };
                    first.insert(field, part);
                }
                Value::Record(name, first)
            }
            (Value::Repeat(first, len), Value::Repeat(second, other)) => Value::Repeat(
                Box::new(merged(*first, *second)),
                if len == other { len } else { None },
            ),
            (Value::Unchecked, _) | (_, Value::Unchecked) => Value::Unchecked,
            (Value::Unknown, known) | (known, Value::Unknown) => known,
            (first, second) => match (holds_unreadable(&first), holds_unreadable(&second)) {
                (true, true) => {
                    let mut alternatives: Vec<Value> = Vec::new();
                    for value in [first, second] {
                        let values = match value {
                            Value::Any(values) => values,
                            value => vec![value],
                        };
                        for value in values {
                            match alternatives.iter().position(|other| alike(other, &value)) {
                                Some(at) => {
                                    let other = alternatives.remove(at);
                                    alternatives.insert(at, merged(other, value));
                                }
                                None => alternatives.push(value),
                            }
                        }
                    }
                    if alternatives.len() > LOOP_ITEMS {
                        Value::Unchecked
                    } else {
                        Value::Any(alternatives)
                    }
                }
                (true, false) => first,
                (false, _) => second,
            },
        }
    }
    impl<'ast> Visit<'ast> for Reads {
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if mac.path.is_ident("matches") {
                if let Some((value, pattern, guard)) = matches_args(mac) {
                    self.visit_expr(&value);
                    if let Some(guard) = &guard {
                        // The guard sees the pattern bound to the matched value, as an arm
                        // of a `match` does.
                        let matched = self.value(&value);
                        self.scoped(Scope::default(), |reads| {
                            reads.visit_pat(&pattern);
                            reads.bind(&pattern, matched);
                            reads.visit_expr(guard);
                        });
                    }
                }
                return;
            }
            if let Some(args) = assert_args(mac) {
                for arg in &args {
                    self.visit_expr(arg);
                }
            }
        }

        fn visit_block(&mut self, block: &'ast Block) {
            let constants = constants(
                block.stmts.iter().filter_map(|stmt| match stmt {
                    Stmt::Item(item) => Some(item),
                    _ => None,
                }),
                &self.calls,
            );
            self.scoped(
                Scope {
                    constants: Rc::new(constants),
                    ..Scope::default()
                },
                |reads| {
                    syn::visit::visit_block(reads, block);
                },
            );
        }

        fn visit_local(&mut self, local: &'ast syn::Local) {
            let mut value = None;
            if let Some(init) = &local.init {
                self.visit_expr(&init.expr);
                if let Some((_, otherwise)) = &init.diverge {
                    self.visit_expr(otherwise);
                }
                value = Some(self.value(&init.expr));
            }
            self.visit_pat(&local.pat);
            self.scopes
                .last_mut()
                .unwrap()
                .declare(&Pattern::of(&local.pat), value);
        }

        fn visit_expr_assign(&mut self, expr: &'ast syn::ExprAssign) {
            syn::visit::visit_expr_assign(self, expr);
            let value = self.value(&expr.right);
            let first = self.first_local_scope;
            assign(
                self.scopes[first..].iter_mut().rev(),
                &PatShape::assignee(&expr.left),
                value,
                &BTreeSet::new(),
            );
        }

        fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
            self.bind_local(pattern.ident.unraw().to_string(), Value::Unknown);
            syn::visit::visit_pat_ident(self, pattern);
        }

        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            // An item function sees surrounding constants but cannot capture local bindings.
            let outside = self.first_local_scope;
            self.first_local_scope = self.scopes.len();
            self.scoped(Scope::default(), |reads| {
                syn::visit::visit_item_fn(reads, function)
            });
            self.first_local_scope = outside;
        }

        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            self.scoped(Scope::default(), |reads| syn::visit::visit_arm(reads, arm));
        }

        fn visit_expr_match(&mut self, expr: &'ast ExprMatch) {
            self.visit_expr(&expr.expr);
            let value = self.value(&expr.expr);
            for arm in &expr.arms {
                self.scoped(Scope::default(), |reads| {
                    reads.visit_pat(&arm.pat);
                    reads.bind(&arm.pat, value.clone());
                    if let Some((_, guard)) = &arm.guard {
                        reads.visit_expr(guard);
                    }
                    reads.visit_expr(&arm.body);
                });
            }
        }

        fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
            self.visit_expr(&expr.expr);
            // The body runs with each item of an array that the source fixes. A check asks
            // only whether a text is a readable key, so items alike in that ([`kind`]) are
            // checked once. Past `LOOP_ITEMS` kinds, or past the budget of bodies, the body is
            // checked once with all the items merged part by part ([`merged`]), which holds an
            // unreadable text wherever any item holds one.
            // Where the array is any of several values ([`Value::Any`]), the body runs with the
            // items of each.
            let value = match self.value(&expr.expr) {
                Value::Any(values) => {
                    let mut items = Vec::new();
                    for value in values {
                        match value {
                            Value::List(list) => items.extend(list),
                            Value::Repeat(item, len) if len != Some(0) => items.push(*item),
                            Value::Unchecked => items.push(Value::Unchecked),
                            _ => {}
                        }
                    }
                    Value::List(items)
                }
                value => value,
            };
            let items = match value {
                Value::List(items) if !items.is_empty() => {
                    let mut kinds = Vec::new();
                    let mut distinct = Vec::new();
                    for item in &items {
                        let kind = kind(item);
                        if !kinds.contains(&kind) {
                            if kinds.len() == LOOP_ITEMS {
                                distinct.clear();
                                break;
                            }
                            kinds.push(kind);
                            distinct.push(item.clone());
                        }
                    }
                    if distinct.is_empty() || self.loop_bodies + distinct.len() > LOOP_BODIES {
                        items.into_iter().reduce(merged).into_iter().collect()
                    } else {
                        distinct
                    }
                }
                // Every item of `[item; len]` is the same: one check of the body holds for all.
                Value::Repeat(item, len) if len != Some(0) => vec![*item],
                Value::Unchecked => vec![Value::Unchecked],
                _ => vec![Value::Unknown],
            };
            self.loop_bodies += items.len();
            for item in items {
                self.scoped(Scope::default(), |reads| {
                    reads.visit_pat(&expr.pat);
                    reads.bind(&expr.pat, item);
                    reads.visit_block(&expr.body);
                });
            }
        }

        fn visit_expr_if(&mut self, expr: &'ast syn::ExprIf) {
            self.scoped(Scope::default(), |reads| {
                reads.visit_expr(&expr.cond);
                reads.visit_block(&expr.then_branch);
            });
            if let Some((_, otherwise)) = &expr.else_branch {
                self.visit_expr(otherwise);
            }
        }

        fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
            self.scoped(Scope::default(), |reads| {
                syn::visit::visit_expr_while(reads, expr)
            });
        }

        fn visit_expr_let(&mut self, expr: &'ast syn::ExprLet) {
            self.visit_expr(&expr.expr);
            let value = self.value(&expr.expr);
            self.visit_pat(&expr.pat);
            self.bind(&expr.pat, value);
        }

        fn visit_expr_call(&mut self, call: &'ast ExprCall) {
            if let Expr::Path(function) = unparenthesized(&call.func)
                && function.qself.is_none()
                && function.path.segments.len() == 2
                && function.path.segments[0].ident.unraw() == "allowit"
                && function.path.segments[1].ident.unraw() == "param"
                && let Some(arg) = call.args.get(1)
            {
                self.check_key(unborrowed(arg));
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_index(&mut self, index: &'ast ExprIndex) {
            self.check_key(unborrowed(&index.index));
            syn::visit::visit_expr_index(self, index);
        }
    }
    let file = syn::parse_file(part).ok()?;
    let calls = Calls::of(&file);
    let constants = constants(file.items.iter(), &calls);
    let mut reads = Reads {
        calls,
        scopes: vec![Scope {
            constants: Rc::new(constants),
            ..Scope::default()
        }],
        first_local_scope: 0,
        unreadable: None,
        loop_bodies: 0,
    };
    reads.visit_file(&file);
    reads.unreadable
}

/// The value, the pattern and the guard of a `matches!`.
fn matches_args(mac: &syn::Macro) -> Option<(Expr, Pat, Option<Expr>)> {
    use syn::parse::{ParseStream, Parser};
    if !mac.path.is_ident("matches") {
        return None;
    }
    let args = |input: ParseStream<'_>| -> syn::Result<_> {
        let value = input.parse::<Expr>()?;
        input.parse::<Token![,]>()?;
        let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
        let guard = if input.peek(Token![if]) {
            input.parse::<Token![if]>()?;
            Some(input.parse::<Expr>()?)
        } else {
            None
        };
        input.parse::<Option<Token![,]>>()?;
        Ok((value, pattern, guard))
    };
    args.parse2(mac.tokens.clone()).ok()
}

/// The arguments of an assertion macro.
fn assert_args(mac: &syn::Macro) -> Option<Punctuated<Expr, Token![,]>> {
    use syn::parse::Parser;
    let name = mac.path.get_ident()?.unraw().to_string();
    if !matches!(
        name.as_str(),
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
    ) {
        return None;
    }
    Punctuated::<Expr, Token![,]>::parse_terminated
        .parse2(mac.tokens.clone())
        .ok()
}

/// An expression without parentheses or a block containing only that expression.
fn unparenthesized(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(inner) => unparenthesized(&inner.expr),
        Expr::Group(inner) => unparenthesized(&inner.expr),
        Expr::Block(block) if block.label.is_none() && block.attrs.is_empty() => {
            match block.block.stmts.as_slice() {
                [Stmt::Expr(inner, None)] => unparenthesized(inner),
                _ => expr,
            }
        }
        other => other,
    }
}

/// A key passed to a `&str` argument may be borrowed more than once, and a borrowed key may
/// be dereferenced again: each names the same text.
fn unborrowed(mut expr: &Expr) -> &Expr {
    loop {
        match unparenthesized(expr) {
            Expr::Reference(reference) => expr = &reference.expr,
            Expr::Unary(syn::ExprUnary {
                op: syn::UnOp::Deref(_),
                expr: inner,
                ..
            }) => expr = inner,
            key => return key,
        }
    }
}

/// `expr` without the parentheses around it, and without a block that holds it alone.
fn bare(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(inner) => bare(&inner.expr),
        Expr::Group(inner) => bare(&inner.expr),
        Expr::Block(block)
            if block.label.is_none()
                && block.attrs.is_empty()
                && matches!(block.block.stmts.as_slice(), [Stmt::Expr(_, None)]) =>
        {
            match block.block.stmts.as_slice() {
                [Stmt::Expr(inner, None)] => bare(inner),
                _ => unreachable!("one expression"),
            }
        }
        other => other,
    }
}

/// Whether `source` has a plan: a custom-policy wallet of it calls the shared rules program.
pub fn has_plan(source: &str) -> bool {
    matches!(plan(source), Ok(Ok(_)))
}

/// The plan of `part`, the on-chain part that Core derived from a source.
pub fn plan_of_part(part: &str) -> std::result::Result<Vec<Step>, PlanRefusal> {
    let refuse = |why: &str| PlanRefusal(why.to_owned());
    let file = syn::parse_file(part).map_err(|_| refuse("the on-chain part does not parse"))?;
    // An attribute can change what the code means, such as one that allows an overflowing
    // literal: a plan reads plain code only. Doc comments are attributes too, and change nothing.
    struct Attributes(bool);
    impl<'ast> Visit<'ast> for Attributes {
        fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
            if !attribute.path().is_ident("doc") {
                self.0 = true;
            }
        }
    }
    let mut attributes = Attributes(false);
    attributes.visit_file(&file);
    if attributes.0 {
        return Err(refuse("the on-chain part has an attribute"));
    }
    // Rust refuses a suffix on a text, a byte, a character or a byte text (`"cap"u32`), which
    // syn parses and whose value drops it: a plan stands only for source that compiles, so a
    // part with such a literal has none, also inside the tokens of a macro.
    struct Suffixes(bool);
    impl Suffixes {
        fn tokens(&mut self, tokens: proc_macro2::TokenStream) {
            for token in tokens {
                match token {
                    proc_macro2::TokenTree::Literal(literal) => self.lit(&Lit::new(literal)),
                    proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                    _ => {}
                }
            }
        }
        fn lit(&mut self, lit: &Lit) {
            if !matches!(lit, Lit::Int(_) | Lit::Float(_)) && !lit.suffix().is_empty() {
                self.0 = true;
            }
        }
    }
    impl<'ast> Visit<'ast> for Suffixes {
        fn visit_lit(&mut self, lit: &'ast Lit) {
            self.lit(lit);
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            self.tokens(mac.tokens.clone());
        }
    }
    let mut suffixes = Suffixes(false);
    suffixes.visit_file(&file);
    if suffixes.0 {
        return Err(refuse("the on-chain part has a suffixed literal"));
    }
    let mut constants = BTreeMap::new();
    let mut imported_constants = BTreeSet::new();
    let mut imported_errors = BTreeSet::new();
    let mut imported_addresses = BTreeSet::new();
    let mut execute = None;
    // Two items or imports that bind one name in one namespace do not compile (E0252, E0255,
    // E0428): a plan stands only for source that Rust takes, so such a part has none. A type
    // and a value of one name compile, such as an imported `AllowitContext` and a constant of
    // that name. A glob import binds no name of its own, and an import as `_` binds none.
    let mut bound = BTreeSet::new();
    let mut names = Vec::new();
    for item in &file.items {
        names.clear();
        match item {
            Item::Use(item) => use_names(&item.tree, &[], &mut names),
            Item::Const(item) => names.push((item.ident.unraw().to_string(), Namespaces::VALUE)),
            Item::Fn(function) => {
                names.push((function.sig.ident.unraw().to_string(), Namespaces::VALUE))
            }
            _ => {}
        }
        // An import of a value that the binding does not declare as a constant or a function
        // may be a constant, which Rust resolves as a pattern where a `let` names it.
        if matches!(item, Item::Use(_)) {
            imported_constants.extend(
                names
                    .iter()
                    .filter(|(_, namespaces)| *namespaces == Namespaces::BOTH)
                    .map(|(name, _)| name.clone()),
            );
        }
        if names.drain(..).any(|(name, namespaces)| {
            [Namespaces::TYPE, Namespaces::VALUE]
                .into_iter()
                .filter(|namespace| namespaces.0 & namespace.0 != 0)
                .any(|namespace| !bound.insert((name.clone(), namespace.0)))
        }) {
            return Err(refuse(
                "a name of the on-chain part is declared or imported more than once",
            ));
        }
    }
    // The parameter `ctx` of `execute` is a pattern: where a constant or an imported value of
    // that name is in scope, Rust resolves it as that value, a pattern of another type than the
    // context, and the source does not compile.
    if bound.contains(&("ctx".to_owned(), Namespaces::VALUE.0)) {
        return Err(refuse(
            "a constant or an import of the on-chain part is named `ctx`, the policy context",
        ));
    }
    for item in &file.items {
        match item {
            Item::Use(item) => {
                if let UseTree::Path(path) = &item.tree
                    && path.ident.unraw() == "allowit"
                {
                    collect_allowit_imports(
                        &path.tree,
                        false,
                        &mut imported_constants,
                        &mut imported_errors,
                        &mut imported_addresses,
                    );
                }
            }
            Item::Const(item) => {
                fn bare(ty: &SynType) -> &SynType {
                    match ty {
                        SynType::Paren(ty) => bare(&ty.elem),
                        SynType::Group(ty) => bare(&ty.elem),
                        _ => ty,
                    }
                }
                if !matches!(bare(&item.ty), SynType::Reference(ty)
                    if ty.mutability.is_none()
                        && ty.lifetime.as_ref().is_none_or(|life| life.ident == "static" || life.ident == "_")
                        && matches!(bare(&ty.elem), SynType::Path(path)
                            if path.qself.is_none() && path.path.get_ident().is_some_and(|name| name.unraw() == "str")))
                {
                    return Err(refuse("a constant of the source is not declared as `&str`"));
                }
                let Expr::Lit(lit) = &*item.expr else {
                    return Err(refuse("a constant of the source is not a text"));
                };
                let Lit::Str(text) = &lit.lit else {
                    return Err(refuse("a constant of the source is not a text"));
                };
                if constants
                    .insert(item.ident.unraw().to_string(), text.value())
                    .is_some()
                {
                    return Err(refuse(
                        "a constant of the source is declared more than once",
                    ));
                }
            }
            Item::Fn(function) if function.sig.ident == "execute" => {
                if !policy_signature(&function.sig, &binding_types(&file)) {
                    return Err(refuse(
                        "`execute` is not declared as `fn execute(ctx: &AllowitContext) -> allowit::Result`",
                    ));
                }
                execute = Some(&function.block);
            }
            _ => return Err(refuse("the on-chain part has an item other than constants")),
        }
    }
    let execute = execute.ok_or_else(|| refuse("the on-chain part has no `execute`"))?;
    // An item inside `execute`, such as a constant, holds in its whole block, before its own
    // statement too: a key read before it would be read by the file's constant of that name.
    // A plan has no such item, and its reads are resolved only without one.
    struct Items(bool);
    impl<'ast> Visit<'ast> for Items {
        fn visit_item(&mut self, _: &'ast Item) {
            self.0 = true;
        }
    }
    let mut items = Items(false);
    items.visit_block(execute);
    if items.0 {
        return Err(refuse("`execute` has an item of its own"));
    }
    let mut reader = Reader {
        constants,
        imported_constants,
        imported_errors,
        imported_addresses,
        operation: None,
        reads: BTreeMap::new(),
        rule_amounts: BTreeMap::new(),
        addresses: Default::default(),
        bindings: Default::default(),
        moved: Default::default(),
        discarded: false,
        steps: Vec::new(),
    };
    reader.block(execute, true)?;
    if reader.steps.len() > MAX_STEPS {
        return Err(refuse("the on-chain part has more rules than a plan holds"));
    }
    fn conds(cond: &Cond) -> usize {
        1 + match cond {
            Cond::Compare(_, left, right) | Cond::And(left, right) | Cond::Or(left, right) => {
                conds(left) + conds(right)
            }
            Cond::Int(_) | Cond::Param(..) | Cond::Field(_) => 0,
        }
    }
    let all: usize = reader
        .steps
        .iter()
        .map(|step| match step {
            Step::Assert(cond) => conds(cond),
            _ => 0,
        })
        .sum();
    if all > MAX_CONDS {
        return Err(refuse(
            "the on-chain part has more conditions than a plan holds",
        ));
    }
    // The plan leaves room for the owner's values in the check state.
    if encode(&reader.steps).map_or(true, |stored| stored.len() > MAX_PLAN_BYTES) {
        return Err(refuse(
            "the on-chain part needs more bytes than a plan holds",
        ));
    }
    Ok(reader.steps)
}

/// The namespaces of Rust that a name binds in: types (and modules), values, or both.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Namespaces(u8);
impl Namespaces {
    const TYPE: Self = Self(1);
    const VALUE: Self = Self(2);
    const BOTH: Self = Self(3);
}

/// The items of the on-chain binding `allowit` that are values only: its constants and
/// functions. A constant, a function and a `use` of one of them share the value namespace.
const ALLOWIT_VALUES: [&str; 47] = [
    "DAY",
    "PAYMENT_LIMIT",
    "LIFETIME_SPENDING_LIMIT",
    "DAILY_SPENDING_LIMIT",
    "DAILY_VOLUME_LIMIT",
    "CALL_LIMIT",
    "DESTINATIONS",
    "TOKENS",
    "EXPIRES_AT",
    "OPERATIONS",
    "MAX_PARAMS",
    "MAX_ARGS",
    "MAX_STATE_KEYS",
    "MAX_ITEMS",
    "MAX_TEXT",
    "KEY_BYTES",
    "VALUE_BYTES",
    "MAX_PARAM_BYTES",
    "MAX_ARG_BYTES",
    "MAX_STATE_BYTES",
    "SPENT",
    "DAY_SPENT",
    "DAY_TOTAL",
    "CALLS",
    "DAY_KEY",
    "UNPRICED",
    "DAY_UNPRICED",
    "RULES",
    "check_value",
    "check_params",
    "check_args",
    "daily_window_open",
    "daily_window_end",
    "payment_limit",
    "lifetime_spending_limit",
    "daily_spending_limit",
    "daily_volume_limit",
    "call_limit",
    "destinations",
    "tokens",
    "expires_at",
    "operations",
    "param",
    "arg",
    "get_state",
    "set_state",
    "evaluate",
];

/// The items of the on-chain binding `allowit` that are types or modules only: its structs
/// with braces or private fields, its enums, type aliases and modules. Such a struct has no
/// constructor that a source can name, so it binds no value outside the binding.
const ALLOWIT_TYPES: [&str; 20] = [
    "Address",
    "AllowitArgs",
    "AllowitContext",
    "AllowitEnv",
    "AllowitError",
    "AllowitMap",
    "AllowitOperation",
    "AllowitParams",
    "AllowitRequest",
    "AllowitRule",
    "AllowitStandardState",
    "AllowitTier",
    "AllowitValue",
    "Result",
    "String",
    "Vec",
    "prelude",
    "values",
    "plan",
    "solana",
];

/// The names that the import `tree` binds under the path `parents`, each with its namespaces:
/// a name, a rename other than `_`, and `self` in a group, which binds the parent's name. A
/// crate or a module is a type; an item of the binding binds where it is declared; any other
/// item may bind both a type and a value.
fn use_names<'a>(
    tree: &'a UseTree,
    parents: &[&'a syn::Ident],
    names: &mut Vec<(String, Namespaces)>,
) {
    let namespaces = |item: &syn::Ident| {
        let item = item.unraw().to_string();
        match parents.first() {
            None => Namespaces::TYPE,
            Some(root) if root.unraw() == "allowit" => {
                if ALLOWIT_VALUES.contains(&item.as_str()) {
                    Namespaces::VALUE
                } else if ALLOWIT_TYPES.contains(&item.as_str()) {
                    Namespaces::TYPE
                } else {
                    Namespaces::BOTH
                }
            }
            Some(_) => Namespaces::BOTH,
        }
    };
    match tree {
        UseTree::Path(path) => {
            let mut parents = parents.to_vec();
            parents.push(&path.ident);
            use_names(&path.tree, &parents, names)
        }
        UseTree::Name(name) if name.ident == "self" => {
            if let Some(parent) = parents.last() {
                names.push((parent.unraw().to_string(), Namespaces::TYPE));
            }
        }
        UseTree::Name(name) => {
            names.push((name.ident.unraw().to_string(), namespaces(&name.ident)))
        }
        UseTree::Rename(rename) if rename.rename == "_" => {}
        UseTree::Rename(rename) => {
            names.push((rename.rename.unraw().to_string(), namespaces(&rename.ident)))
        }
        UseTree::Glob(_) => {}
        UseTree::Group(group) => {
            for item in &group.items {
                use_names(item, parents, names);
            }
        }
    }
}

/// The names under which the part's imports bring the binding's `AllowitContext` and `Result`
/// into scope: `(contexts, results)`. An import of the binding names the item, under its name or
/// a rename, and a glob of `allowit` or `allowit::prelude` brings both under their own names,
/// unless an import names that name otherwise, or a glob of another path may bring it too.
fn binding_types(file: &syn::File) -> (BTreeSet<String>, BTreeSet<String>) {
    fn walk(
        tree: &UseTree,
        depth: usize,
        prelude: bool,
        named: &mut BTreeMap<String, Option<&'static str>>,
        globs: &mut (bool, bool),
    ) {
        // Only `allowit::NAME` and `allowit::prelude::NAME` are the two items; a deeper path
        // names something else of the binding, or nothing that it has.
        let item = |ident: &syn::Ident| -> Option<&'static str> {
            let ident = ident.unraw().to_string();
            ["AllowitContext", "Result"]
                .into_iter()
                .find(|item| depth == 0 && *item == ident)
        };
        match tree {
            UseTree::Name(name) if name.ident != "self" => {
                named.insert(name.ident.unraw().to_string(), item(&name.ident));
            }
            UseTree::Rename(rename) if rename.rename != "_" => {
                let source = if rename.ident == "self" {
                    None
                } else {
                    item(&rename.ident)
                };
                named.insert(rename.rename.unraw().to_string(), source);
            }
            UseTree::Glob(_) if depth == 0 => globs.0 = true,
            UseTree::Glob(_) => globs.1 = true,
            UseTree::Group(group) => {
                for tree in &group.items {
                    walk(tree, depth, prelude, named, globs);
                }
            }
            UseTree::Path(path) if depth == 0 && path.ident.unraw() == "prelude" && !prelude => {
                walk(&path.tree, 0, true, named, globs)
            }
            UseTree::Path(path) => walk(&path.tree, depth + 1, prelude, named, globs),
            UseTree::Name(_) | UseTree::Rename(_) => {}
        }
    }
    // The names that the binding's imports bind, each with the item it is, if one of the two.
    let mut binding = BTreeMap::new();
    let mut binding_glob = false;
    // The type names that other imports bind, and whether one of them is a glob.
    let mut other = Vec::new();
    let mut other_glob = false;
    for item in &file.items {
        let Item::Use(item) = item else { continue };
        match &item.tree {
            UseTree::Path(path) if path.ident.unraw() == "allowit" => {
                let mut named = BTreeMap::new();
                // A glob of `allowit` or its prelude brings both items; a glob of another
                // path of the binding may bring other items of the same names.
                let mut globs = (false, false);
                walk(&path.tree, 0, false, &mut named, &mut globs);
                binding_glob |= globs.0;
                other_glob |= globs.1;
                binding.extend(named);
            }
            tree => {
                use_names(tree, &[], &mut other);
                other_glob |= has_glob(tree);
            }
        }
    }
    let mut contexts = BTreeSet::new();
    let mut results = BTreeSet::new();
    for (name, source) in &binding {
        match source {
            Some("AllowitContext") => contexts.insert(name.clone()),
            Some(_) => results.insert(name.clone()),
            None => false,
        };
    }
    if binding_glob && !other_glob {
        for (item, set) in [("AllowitContext", &mut contexts), ("Result", &mut results)] {
            if !binding.contains_key(item) && !other.iter().any(|(name, _)| name == item) {
                set.insert(item.to_owned());
            }
        }
    }
    (contexts, results)
}

/// Whether the import `tree` holds a glob.
fn has_glob(tree: &UseTree) -> bool {
    match tree {
        UseTree::Glob(_) => true,
        UseTree::Path(path) => has_glob(&path.tree),
        UseTree::Group(group) => group.items.iter().any(has_glob),
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

/// Whether `signature` is the policy's, as Rust resolves it in the part: `fn execute(ctx:
/// &AllowitContext) -> allowit::Result`, with the binding's context and result types under a
/// name that `types` (from [`binding_types`]) holds or by their path in the binding, and
/// `Result` as is or as `Result<()>`. A plan stands only for source that compiles, and a type
/// that no import brings into scope does not.
fn policy_signature(
    signature: &syn::Signature,
    (contexts, results): &(BTreeSet<String>, BTreeSet<String>),
) -> bool {
    fn bare(ty: &SynType) -> &SynType {
        match ty {
            SynType::Paren(ty) => bare(&ty.elem),
            SynType::Group(ty) => bare(&ty.elem),
            _ => ty,
        }
    }
    /// The binding's item `item` by `ty`, with the arguments of its last segment, if any.
    fn names<'a>(
        ty: &'a SynType,
        item: &str,
        imported: &BTreeSet<String>,
    ) -> Option<&'a syn::PathArguments> {
        let SynType::Path(path) = bare(ty) else {
            return None;
        };
        if path.qself.is_some() {
            return None;
        }
        let segments: Vec<_> = path.path.segments.iter().collect();
        let (last, before) = segments.split_last()?;
        if before
            .iter()
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let before: Vec<String> = before
            .iter()
            .map(|segment| segment.ident.unraw().to_string())
            .collect();
        let last_name = last.ident.unraw().to_string();
        let resolved = match before.as_slice() {
            [] => path.path.leading_colon.is_none() && imported.contains(&last_name),
            [binding] => binding == "allowit" && last_name == item,
            [binding, prelude] => binding == "allowit" && prelude == "prelude" && last_name == item,
            _ => false,
        };
        resolved.then_some(&last.arguments)
    }
    if signature.constness.is_some()
        || signature.asyncness.is_some()
        || signature.unsafety.is_some()
        || signature.abi.is_some()
        || signature.variadic.is_some()
        || !signature.generics.params.is_empty()
        || signature.generics.where_clause.is_some()
        || signature.inputs.len() != 1
    {
        return false;
    }
    let Some(syn::FnArg::Typed(input)) = signature.inputs.first() else {
        return false;
    };
    let context = matches!(&*input.pat, Pat::Ident(name)
        if name.by_ref.is_none() && name.subpat.is_none() && name.ident == "ctx")
        && matches!(bare(&input.ty), SynType::Reference(reference)
            if reference.mutability.is_none()
                && matches!(names(&reference.elem, "AllowitContext", contexts), Some(syn::PathArguments::None)));
    let syn::ReturnType::Type(_, output) = &signature.output else {
        return false;
    };
    let result = match names(output, "Result", results) {
        Some(syn::PathArguments::None) => true,
        Some(syn::PathArguments::AngleBracketed(arguments)) => {
            arguments.colon2_token.is_none()
                && arguments.args.len() == 1
                && matches!(&arguments.args[0], syn::GenericArgument::Type(ty)
                    if matches!(bare(ty), SynType::Tuple(unit) if unit.elems.is_empty()))
        }
        _ => false,
    };
    context && result
}

/// Resolve the binding's constants in `let` patterns and its error and address types in
/// discarded arms.
fn collect_allowit_imports(
    tree: &UseTree,
    prelude: bool,
    constants: &mut BTreeSet<String>,
    errors: &mut BTreeSet<String>,
    addresses: &mut BTreeSet<String>,
) {
    let mut remember = |source: &syn::Ident, name: &syn::Ident| {
        let source = source.unraw().to_string();
        if source == "AllowitError" {
            errors.insert(name.unraw().to_string());
        } else if source == "Address" {
            addresses.insert(name.unraw().to_string());
        } else if !prelude
            && (source == "DAY" || CANONICAL_KEYS.iter().any(|(key, _)| *key == source))
        {
            constants.insert(name.unraw().to_string());
        }
    };
    match tree {
        UseTree::Name(name) => remember(&name.ident, &name.ident),
        UseTree::Rename(rename) => remember(&rename.ident, &rename.rename),
        UseTree::Group(group) => {
            for item in &group.items {
                collect_allowit_imports(item, prelude, constants, errors, addresses);
            }
        }
        UseTree::Glob(_) => {
            errors.insert("AllowitError".to_owned());
            addresses.insert("Address".to_owned());
            if !prelude {
                constants.insert("DAY".to_owned());
                constants.extend(CANONICAL_KEYS.iter().map(|(name, _)| (*name).to_owned()));
            }
        }
        UseTree::Path(path) if !prelude && path.ident.unraw() == "prelude" => {
            collect_allowit_imports(&path.tree, true, constants, errors, addresses);
        }
        _ => {}
    }
}

/// The variants that Rust's prelude brings into scope as values.
const PRELUDE_VARIANTS: [&str; 4] = ["None", "Some", "Ok", "Err"];

#[derive(Clone)]
struct Reader {
    constants: BTreeMap<String, String>,
    imported_constants: BTreeSet<String>,
    imported_errors: BTreeSet<String>,
    /// The names under which the source imported the binding's `Address`.
    imported_addresses: BTreeSet<String>,
    /// The name that `allowit::operations` gave.
    operation: Option<String>,
    /// The names that a typed read of a param bound, with the read.
    reads: BTreeMap<String, (Type, String)>,
    /// Canonical rule results usable for type-checking an unprojected arm's comparisons.
    rule_amounts: BTreeMap<String, Type>,
    /// Address reads used only while checking a discarded arm: each name with the binding its
    /// latest `let` made.
    addresses: BTreeMap<String, u64>,
    /// The count of address bindings made so far, shared by every clone of the reader, so each
    /// `let` of an address is a binding of its own.
    bindings: std::rc::Rc<std::cell::Cell<u64>>,
    /// The address bindings that a discarded arm's `Some(name)` moved: `Address` is not `Copy`,
    /// so a later use of the binding does not compile. A move is kept by binding, not by name:
    /// an inner arm's `let` of the same name neither erases the move of an outer binding nor
    /// lends its own move to it.
    moved: std::cell::RefCell<BTreeSet<u64>>,
    discarded: bool,
    steps: Vec<Step>,
}

impl Reader {
    /// The statements of `block`. `last` is whether the block is `execute`'s own, which ends
    /// with `Ok(())`.
    fn block(&mut self, block: &Block, last: bool) -> std::result::Result<(), PlanRefusal> {
        let refuse = |why: &str| Err(PlanRefusal(why.to_owned()));
        let count = block.stmts.len();
        // `execute` returns its last expression: a body that ends with a statement, even a
        // rule's `?;`, returns `()` and does not compile.
        if last && !matches!(block.stmts.last(), Some(Stmt::Expr(expr, None)) if is_ok_unit(expr)) {
            return refuse("`execute` does not end with `Ok(())`");
        }
        for (at, stmt) in block.stmts.iter().enumerate() {
            let end = at + 1 == count;
            match stmt {
                Stmt::Expr(expr, None) if end && last => {
                    if !is_ok_unit(expr) {
                        return refuse("`execute` does not end with `Ok(())`");
                    }
                }
                Stmt::Expr(Expr::Try(tried), Some(_)) => {
                    let step = self.rule(&tried.expr)?;
                    self.steps.push(step);
                }
                Stmt::Macro(mac) if mac.mac.path.is_ident("assert") => {
                    let args = mac
                        .mac
                        .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                        .map_err(|_| PlanRefusal("an assertion that does not parse".to_owned()))?;
                    let Some(condition) = args.first() else {
                        return refuse("an assertion without a condition");
                    };
                    // A message after the condition is the text of the stop, which a plan does
                    // not keep.
                    if args.len() > 2
                        || args.iter().skip(1).any(|arg| {
                            !matches!(arg, Expr::Lit(lit) if matches!(&lit.lit,
                                Lit::Str(text) if !text.value().contains(['{', '}'])))
                        })
                    {
                        return refuse("an assertion with a formatted message");
                    }
                    let cond = self.truth(condition, 0)?;
                    self.steps.push(Step::Assert(cond));
                }
                Stmt::Expr(Expr::Match(matched), _) => self.operation_match(matched)?,
                Stmt::Expr(expr, _)
                    if self.discarded && fixed_unit_or_return(expr, &self.imported_errors) => {}
                // What Core's derivation leaves of a branch on a call that only the server runs,
                // such as the owner's decision: an empty branch, which runs nothing.
                Stmt::Expr(Expr::If(branch), _) => self.empty_branch(branch)?,
                Stmt::Local(local) => {
                    let Some(init) = &local.init else {
                        return refuse("a `let` without a value");
                    };
                    if init.diverge.is_some() {
                        return refuse("a `let ... else`");
                    }
                    let pattern = match &local.pat {
                        Pat::Type(typed) => &*typed.pat,
                        pattern => pattern,
                    };
                    let Some(bound) = plain_name(pattern) else {
                        return refuse("a `let` that does not bind a plain name");
                    };
                    if bound == "ctx" {
                        return refuse("a `let` shadows the policy context");
                    }
                    // Rust resolves the prelude's variants as patterns: `None` is a pattern of
                    // an `Option`, and a `let` of a tuple variant's name does not compile.
                    if PRELUDE_VARIANTS.contains(&bound.as_str()) {
                        return refuse("a `let` uses a variant of the prelude as a pattern");
                    }
                    // Rust resolves a plain identifier that names a constant as a pattern.
                    if self.constants.contains_key(&bound)
                        || self.imported_constants.contains(&bound)
                    {
                        return refuse("a `let` uses a constant as a pattern");
                    }
                    // A typed read names its type on the binding, in the turbofish of
                    // `allowit::param::<T>`, or in both alike.
                    let annotated = match &local.pat {
                        Pat::Type(typed) => Some(&*typed.ty),
                        _ => None,
                    };
                    let turbofish = param_turbofish(&init.expr);
                    if annotated.is_some() || turbofish.is_some() {
                        let (key, named) = self.typed_read(&init.expr)?;
                        let ty = match (annotated, named) {
                            (Some(annotated), Some(named))
                                if annotated.to_token_stream().to_string()
                                    != named.to_token_stream().to_string() =>
                            {
                                return refuse("a param read that names two types");
                            }
                            (Some(ty), _) | (None, Some(ty)) => ty,
                            (None, None) => {
                                return refuse("a param read that names no type");
                            }
                        };
                        self.rule_amounts.remove(&bound);
                        self.addresses.remove(&bound);
                        self.reads.remove(&bound);
                        if self.operation.as_deref() == Some(bound.as_str()) {
                            self.operation = None;
                        }
                        if self.discarded && self.is_address_type(ty) {
                            let binding = self.bindings.get() + 1;
                            self.bindings.set(binding);
                            self.addresses.insert(bound, binding);
                            continue;
                        }
                        let ty = integer_type(ty).ok_or_else(|| {
                            PlanRefusal("a param read of another type than an integer".to_owned())
                        })?;
                        self.reads.insert(bound, (ty, key.clone()));
                        self.steps.push(Step::Read { ty, key });
                        continue;
                    }
                    let Expr::Try(tried) = &*init.expr else {
                        return refuse("a `let` that is not the result of a canonical rule");
                    };
                    let step = self.rule(&tried.expr)?;
                    // The name now holds the rule's result: no earlier read or operation of the
                    // same name is read through it.
                    self.reads.remove(&bound);
                    self.addresses.remove(&bound);
                    self.rule_amounts.remove(&bound);
                    if matches!(
                        step,
                        Step::Rule {
                            rule: "operations",
                            ..
                        }
                    ) {
                        self.operation = Some(bound.clone());
                    } else if self.operation.as_deref() == Some(bound.as_str()) {
                        self.operation = None;
                    }
                    if let Step::Rule { rule, .. } = step
                        && let Some(ty) = match rule {
                            "payment_limit"
                            | "lifetime_spending_limit"
                            | "daily_spending_limit"
                            | "daily_volume_limit" => Some(Type::I128),
                            "call_limit" => Some(Type::U64),
                            _ => None,
                        }
                    {
                        self.rule_amounts.insert(bound, ty);
                    }
                    self.steps.push(step);
                }
                _ => return refuse("a statement other than a canonical rule"),
            }
        }
        if last && count == 0 {
            return refuse("`execute` does not end with `Ok(())`");
        }
        Ok(())
    }

    /// A call `allowit::<rule>(ctx, &ctx.params[KEY])`, with or without `.ok()` after the read.
    fn rule(&self, expr: &Expr) -> std::result::Result<Step, PlanRefusal> {
        let refuse = |why: &str| PlanRefusal(why.to_owned());
        let Expr::Call(ExprCall { func, args, .. }) = expr else {
            return Err(refuse("a call other than a canonical rule"));
        };
        let Expr::Path(path) = &**func else {
            return Err(refuse("a call other than a canonical rule"));
        };
        let segments: Vec<String> = path
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.unraw().to_string())
            .collect();
        let generic = path
            .path
            .segments
            .iter()
            .any(|segment| !segment.arguments.is_none());
        let rule = match segments.as_slice() {
            [namespace, name] if namespace == "allowit" && !generic => RULES
                .iter()
                .find(|rule| *rule == name)
                .copied()
                .ok_or_else(|| refuse("a call of `allowit` that is not a canonical rule"))?,
            _ => return Err(refuse("a call other than a canonical rule")),
        };
        let [ctx, value] = [args.first(), args.get(1)];
        if args.len() != 2 || !is_name(ctx.expect("two args"), "ctx") {
            return Err(refuse("a canonical rule called on other arguments"));
        }
        let Some(Expr::Reference(reference)) = value else {
            return Err(refuse("a canonical rule on another value than a param"));
        };
        if reference.mutability.is_some() {
            return Err(refuse("a canonical rule on another value than a param"));
        }
        let read = match &*reference.expr {
            Expr::MethodCall(call)
                if call.method == "ok" && call.args.is_empty() && call.turbofish.is_none() =>
            {
                &*call.receiver
            }
            other => other,
        };
        let Expr::Index(ExprIndex {
            expr: of, index, ..
        }) = read
        else {
            return Err(refuse("a canonical rule on another value than a param"));
        };
        let Expr::Field(field) = &**of else {
            return Err(refuse("a canonical rule on another value than a param"));
        };
        if !is_name(&field.base, "ctx")
            || !matches!(&field.member, syn::Member::Named(name) if name == "params")
        {
            return Err(refuse("a canonical rule on another value than a param"));
        }
        Ok(Step::Rule {
            rule,
            key: self.key(index)?,
        })
    }

    /// `if COND {}`, with no attribute and no else, or an else of such branches or of an empty
    /// block: it runs nothing and adds no step. Its conditions are ones that an assertion takes
    /// ([`Self::truth`]), which read and compare and never stop the program.
    fn empty_branch(&self, branch: &syn::ExprIf) -> std::result::Result<(), PlanRefusal> {
        let refuse = || Err(PlanRefusal("a branch that runs statements".to_owned()));
        if !branch.attrs.is_empty() || !branch.then_branch.stmts.is_empty() {
            return refuse();
        }
        self.truth(&branch.cond, 0)?;
        let Some((_, otherwise)) = &branch.else_branch else {
            return Ok(());
        };
        match &**otherwise {
            Expr::If(next) => self.empty_branch(next),
            Expr::Block(block)
                if block.attrs.is_empty()
                    && block.label.is_none()
                    && block.block.stmts.is_empty() =>
            {
                Ok(())
            }
            _ => refuse(),
        }
    }

    /// The key of `ctx.params[KEY].ok()` or of `allowit::param(ctx, KEY)`, with the type that
    /// the turbofish of `allowit::param::<T>` names. Both stop the program on a failed read.
    fn typed_read<'e>(
        &self,
        expr: &'e Expr,
    ) -> std::result::Result<(String, Option<&'e SynType>), PlanRefusal> {
        let refuse = || PlanRefusal("a `let` that reads something other than a param".to_owned());
        if let Expr::Call(call) = expr {
            let turbofish = param_turbofish(expr);
            // `allowit::param` without generics, or with the one type of a turbofish.
            let is_param = param_path(&call.func)
                .is_some_and(|arguments| arguments.is_none() || turbofish.is_some());
            let key = match call.args.iter().collect::<Vec<_>>().as_slice() {
                [ctx, key] if is_param && is_name(ctx, "ctx") => match key {
                    Expr::Reference(reference) if reference.mutability.is_none() => {
                        &*reference.expr
                    }
                    key => key,
                },
                _ => return Err(refuse()),
            };
            return Ok((self.key(key)?, turbofish));
        }
        let Expr::MethodCall(call) = expr else {
            return Err(refuse());
        };
        if call.method != "ok" || !call.args.is_empty() || call.turbofish.is_some() {
            return Err(refuse());
        }
        let Expr::Index(ExprIndex {
            expr: of, index, ..
        }) = &*call.receiver
        else {
            return Err(refuse());
        };
        match &**of {
            Expr::Field(field)
                if is_name(&field.base, "ctx")
                    && matches!(&field.member, syn::Member::Named(name) if name == "params") =>
            {
                Ok((self.key(index)?, None))
            }
            _ => Err(refuse()),
        }
    }

    /// A condition that is a truth value.
    fn truth(&self, expr: &Expr, depth: u8) -> std::result::Result<Cond, PlanRefusal> {
        let refuse = |why: &str| Err(PlanRefusal(why.to_owned()));
        if depth >= MAX_DEPTH {
            return refuse("an assertion nested too deep");
        }
        match expr {
            Expr::Paren(inner) => self.truth(&inner.expr, depth),
            Expr::Binary(binary) => {
                let (left, right) = (&*binary.left, &*binary.right);
                match &binary.op {
                    BinOp::And(_) => Ok(Cond::And(
                        Box::new(self.truth(left, depth + 1)?),
                        Box::new(self.truth(right, depth + 1)?),
                    )),
                    BinOp::Or(_) => Ok(Cond::Or(
                        Box::new(self.truth(left, depth + 1)?),
                        Box::new(self.truth(right, depth + 1)?),
                    )),
                    op => {
                        let op = match op {
                            BinOp::Lt(_) => "<",
                            BinOp::Le(_) => "<=",
                            BinOp::Gt(_) => ">",
                            BinOp::Ge(_) => ">=",
                            BinOp::Eq(_) => "==",
                            BinOp::Ne(_) => "!=",
                            _ => return refuse("an assertion with arithmetic"),
                        };
                        if self.discarded
                            && matches!(op, "==" | "!=")
                            && self
                                .address_type(left)
                                .is_some_and(|ty| self.address_type(right) == Some(ty))
                        {
                            // `Some(name)` moves the name's address, left side first: a name
                            // moved twice, or used after its move, does not compile.
                            for side in [left, right] {
                                if let Some(name) = moved_address(side)
                                    && let Some(&binding) = self.addresses.get(&name)
                                    && !self.moved.borrow_mut().insert(binding)
                                {
                                    return refuse("an address used after it was moved");
                                }
                            }
                            // This comparison is checked for its type only. Its arm emits no plan.
                            return Ok(Cond::Int(0));
                        }
                        let (left_expr, right_expr) = (left, right);
                        let (left, right) = (
                            self.integer(left, depth + 1)?,
                            self.integer(right, depth + 1)?,
                        );
                        // An integer literal takes the type of the other side, as Rust infers it:
                        // it must fit that type, and two literals are no comparison of the wallet.
                        let fits = |value: i128, other: &Cond| match other {
                            Cond::Param(Type::U32, _) => u32::try_from(value).is_ok(),
                            Cond::Param(Type::U64, _) => u64::try_from(value).is_ok(),
                            _ => true,
                        };
                        // Rust rejects unsigned negation even when the literal's value is zero.
                        let unsigned_negation = |expr: &Expr, other: &Cond| {
                            matches!(other, Cond::Param(Type::U32 | Type::U64, _))
                                && matches!(unparenthesized(expr), Expr::Unary(unary) if matches!(unary.op, UnOp::Neg(_)))
                        };
                        if unsigned_negation(left_expr, &right)
                            || unsigned_negation(right_expr, &left)
                        {
                            return refuse("a negated literal compared with an unsigned integer");
                        }
                        // Rust compares two integers of one type only: a request's field is an
                        // `i128`, a read has the type it names, and a literal takes the other's.
                        let typed = |cond: &Cond| match cond {
                            Cond::Param(ty, _) => Some(*ty),
                            Cond::Field(_) => Some(Type::I128),
                            _ => None,
                        };
                        if let (Some(left), Some(right)) = (typed(&left), typed(&right))
                            && left != right
                        {
                            return refuse("a comparison of integers of two types");
                        }
                        match (&left, &right) {
                            (Cond::Int(_), Cond::Int(_)) => {
                                return refuse("a comparison of two literals");
                            }
                            (Cond::Int(value), other) | (other, Cond::Int(value))
                                if !fits(*value, other) =>
                            {
                                return refuse(
                                    "an integer that does not fit the type it is compared with",
                                );
                            }
                            _ => {}
                        }
                        Ok(Cond::Compare(op, Box::new(left), Box::new(right)))
                    }
                }
            }
            _ => refuse("an assertion that is not a comparison"),
        }
    }

    /// Whether `ty` names the binding's `Address` as the source can spell it: a name that its
    /// imports bring into scope, or the path `allowit::Address` or `allowit::prelude::Address`.
    fn is_address_type(&self, ty: &SynType) -> bool {
        let SynType::Path(ty) = ty else {
            return false;
        };
        if ty.qself.is_some()
            || ty
                .path
                .segments
                .iter()
                .any(|segment| !segment.arguments.is_none())
        {
            return false;
        }
        let names: Vec<String> = ty
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.unraw().to_string())
            .collect();
        match names.as_slice() {
            [name] => ty.path.leading_colon.is_none() && self.imported_addresses.contains(name),
            [binding, name] => binding == "allowit" && name == "Address",
            [binding, prelude, name] => {
                binding == "allowit" && prelude == "prelude" && name == "Address"
            }
            _ => false,
        }
    }

    /// The type of an address expression in a discarded arm, true for Option<Address>.
    fn address_type(&self, expr: &Expr) -> Option<bool> {
        match unparenthesized(expr) {
            Expr::Path(path) if path.qself.is_none() => {
                let name = path.path.get_ident()?.unraw().to_string();
                let binding = self.addresses.get(&name)?;
                (!self.moved.borrow().contains(binding)).then_some(false)
            }
            Expr::Field(field) => {
                let Expr::Field(request) = &*field.base else {
                    return None;
                };
                if !is_name(&request.base, "ctx")
                    || !matches!(&request.member, syn::Member::Named(name) if name == "request")
                {
                    return None;
                }
                match &field.member {
                    syn::Member::Named(name) if name == "token_out" => Some(true),
                    syn::Member::Named(name) if name == "token_in" || name == "asset" => {
                        Some(false)
                    }
                    _ => None,
                }
            }
            // `Some` takes its address by value: a field of the borrowed request cannot move
            // into it, a local name can.
            Expr::Call(call) if is_name(&call.func, "Some") && call.args.len() == 1 => {
                (moved_address(expr).is_some() && self.address_type(&call.args[0]) == Some(false))
                    .then_some(true)
            }
            _ => None,
        }
    }

    /// A condition that is an integer: a literal, a name of a typed read, or a field of the
    /// request.
    fn integer(&self, expr: &Expr, depth: u8) -> std::result::Result<Cond, PlanRefusal> {
        let refuse = |why: &str| Err(PlanRefusal(why.to_owned()));
        if depth >= MAX_DEPTH {
            return refuse("an assertion nested too deep");
        }
        match expr {
            Expr::Paren(inner) => self.integer(&inner.expr, depth),
            Expr::Lit(lit) => match &lit.lit {
                Lit::Int(int) if int.suffix().is_empty() => int
                    .base10_parse::<i128>()
                    .map(Cond::Int)
                    .or_else(|_| refuse("an integer out of range")),
                _ => refuse("a literal that is not an integer"),
            },
            Expr::Unary(unary) if matches!(unary.op, UnOp::Neg(_)) => match &*unary.expr {
                Expr::Lit(lit) => match &lit.lit {
                    // The magnitude of `i128::MIN` fits no `i128`: the sign applies to the
                    // magnitude as Rust applies it to the literal.
                    Lit::Int(int) if int.suffix().is_empty() => int
                        .base10_parse::<u128>()
                        .ok()
                        .and_then(|magnitude| 0i128.checked_sub_unsigned(magnitude))
                        .map(Cond::Int)
                        .ok_or_else(|| PlanRefusal("an integer out of range".to_owned())),
                    _ => refuse("a literal that is not an integer"),
                },
                _ => refuse("an assertion with arithmetic"),
            },
            Expr::Path(path) if path.qself.is_none() && path.path.get_ident().is_some() => {
                let name = path.path.get_ident().expect("an ident").unraw().to_string();
                self.reads
                    .get(&name)
                    .map(|(ty, key)| Cond::Param(*ty, key.clone()))
                    .or_else(|| {
                        self.discarded
                            .then(|| self.rule_amounts.get(&name).copied())
                            .flatten()
                            .map(|ty| Cond::Param(ty, name))
                    })
                    .ok_or_else(|| {
                        PlanRefusal("a condition on a name that is not a param read".to_owned())
                    })
            }
            Expr::Field(field) => {
                let Expr::Field(request) = &*field.base else {
                    return refuse("a condition on another value than the request's amounts");
                };
                let named = |member: &syn::Member, name: &str| matches!(member, syn::Member::Named(ident) if ident == name);
                if !is_name(&request.base, "ctx") || !named(&request.member, "request") {
                    return refuse("a condition on another value than the request's amounts");
                }
                FIELDS
                    .iter()
                    .find(|field_name| named(&field.member, field_name))
                    .map(|field_name| Cond::Field(field_name))
                    .ok_or_else(|| {
                        PlanRefusal("a condition on another field of the request".to_owned())
                    })
            }
            _ => refuse("a condition on another value than a param, an integer or the request"),
        }
    }

    /// The key of a param read: a text, a constant of the source, or a canonical constant of
    /// `allowit`.
    fn key(&self, index: &Expr) -> std::result::Result<String, PlanRefusal> {
        let refuse = || PlanRefusal("a param read by a key that is not a fixed text".to_owned());
        let key = match unparenthesized(index) {
            Expr::Lit(lit) => match &lit.lit {
                Lit::Str(text) => Ok(text.value()),
                _ => Err(refuse()),
            },
            Expr::Path(path)
                if path.qself.is_none()
                    && path.path.leading_colon.is_none()
                    && path
                        .path
                        .segments
                        .iter()
                        .all(|part| part.arguments.is_none()) =>
            {
                let segments: Vec<String> = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.unraw().to_string())
                    .collect();
                match segments.as_slice() {
                    [name] => self.constants.get(name).cloned().ok_or_else(refuse),
                    [namespace, name] if namespace == "allowit" => CANONICAL_KEYS
                        .iter()
                        .find(|(constant, _)| constant == name)
                        .map(|(_, key)| (*key).to_owned())
                        .ok_or_else(refuse),
                    _ => Err(refuse()),
                }
            }
            _ => Err(refuse()),
        }?;
        // The rules program reads a key of 1 to 32 ASCII letters, digits or underscores, as
        // Core's params hold them: a plan with another key could not be installed.
        if !readable_key(&key) {
            return Err(PlanRefusal(format!("{UNREADABLE_KEY}: {key:?}")));
        }
        Ok(key)
    }

    /// A `match` on the operation: the statements of its `"transfer"` arm.
    fn operation_match(&mut self, matched: &ExprMatch) -> std::result::Result<(), PlanRefusal> {
        let refuse = |why: &str| Err(PlanRefusal(why.to_owned()));
        let Some(operation) = &self.operation else {
            return refuse("a `match` before the operation is known");
        };
        if !matched.attrs.is_empty() {
            return refuse("the operation's `match` has attributes");
        }
        if !is_name(&matched.expr, operation) {
            return refuse("a `match` on another value than the operation");
        }
        let mut exhaustive = false;
        let mut transfer = None;
        let mut moved = BTreeSet::new();
        for arm in &matched.arms {
            if !arm.attrs.is_empty() {
                return refuse("an arm of the operation's `match` has attributes");
            }
            if arm.guard.is_some() {
                return refuse("an arm of the operation's `match` has a guard");
            }
            let takes_transfer = match &arm.pat {
                Pat::Wild(_) => {
                    exhaustive = true;
                    false
                }
                pattern => {
                    let Some(names) = pattern_texts(pattern) else {
                        return refuse("an arm of the operation's `match` is not texts or `_`");
                    };
                    !exhaustive && transfer.is_none() && names.iter().any(|name| name == TRANSFER)
                }
            };
            if takes_transfer {
                transfer = Some(&*arm.body);
            } else {
                let mut discarded = self.clone();
                discarded.discarded = true;
                match &*arm.body {
                    Expr::Block(block) if block.label.is_none() => {
                        discarded.block(&block.block, false)?
                    }
                    expr if fixed_unit_or_return(expr, &self.imported_errors) => {}
                    _ => {
                        return refuse("an arm of the operation's `match` has an unsupported body");
                    }
                }
                // A binding that any arm moved may be moved after the `match`, unless the arm
                // returns from `execute` on every path: Rust lets a binding that only such an
                // arm moved be used after the `match`.
                if !diverges(&arm.body) {
                    moved.extend(discarded.moved.into_inner());
                }
            }
        }
        if !exhaustive {
            return refuse("the operation's `match` has no arm `_`, so it does not compile");
        }
        let Some(body) = transfer else {
            return refuse("the policy has no rules for a transfer");
        };
        let Expr::Block(block) = body else {
            return refuse("the transfer arm is not a block");
        };
        let mut arm = self.clone();
        arm.steps.clear();
        arm.block(&block.block, false)?;
        self.steps.extend(arm.steps);
        if !diverges(body) {
            moved.extend(arm.moved.into_inner());
        }
        // Only the bindings this reader holds outlive the `match`: an arm's own bindings end
        // with the arm.
        let held: BTreeSet<u64> = self.addresses.values().copied().collect();
        self.moved
            .get_mut()
            .extend(moved.into_iter().filter(|binding| held.contains(binding)));
        Ok(())
    }
}

/// Whether `expr`, a statement or an arm's body, returns from `execute` on every path: a
/// `return`, a block with such a statement, or a `match` whose every arm does.
fn diverges(expr: &Expr) -> bool {
    match unparenthesized(expr) {
        Expr::Return(_) => true,
        Expr::Block(block) if block.label.is_none() => block
            .block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, Stmt::Expr(expr, _) if diverges(expr))),
        Expr::Match(matched) => {
            !matched.arms.is_empty() && matched.arms.iter().all(|arm| diverges(&arm.body))
        }
        _ => false,
    }
}

/// The local name that `Some(name)` moves.
fn moved_address(expr: &Expr) -> Option<String> {
    let Expr::Call(call) = unparenthesized(expr) else {
        return None;
    };
    if !is_name(&call.func, "Some") || call.args.len() != 1 {
        return None;
    }
    match unparenthesized(&call.args[0]) {
        Expr::Path(path) if path.qself.is_none() => {
            Some(path.path.get_ident()?.unraw().to_string())
        }
        _ => None,
    }
}

/// A unit expression or a return of the policy's result type in a discarded arm.
fn fixed_unit_or_return(expr: &Expr, imported_errors: &BTreeSet<String>) -> bool {
    match unparenthesized(expr) {
        Expr::Tuple(tuple) => tuple.elems.is_empty(),
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .is_some_and(|result| fixed_operation_result(result, imported_errors)),
        _ => false,
    }
}

/// The fixed results recognized in operation arms that return from the policy.
fn fixed_operation_result(result: &Expr, imported_errors: &BTreeSet<String>) -> bool {
    if is_ok_unit(result) {
        return true;
    }
    let Expr::Call(call) = result else {
        return false;
    };
    if !is_name(&call.func, "Err") || call.args.len() != 1 {
        return false;
    }
    let Expr::Path(error) = &call.args[0] else {
        return false;
    };
    let path = &error.path;
    let names: Vec<_> = path
        .segments
        .iter()
        .map(|segment| segment.ident.unraw().to_string())
        .collect();
    let (variant, type_path) = names.split_last().expect("a path has a segment");
    let resolves_error = match type_path {
        [name] => path.leading_colon.is_none() && imported_errors.contains(name),
        [binding, name] => binding == "allowit" && name == "AllowitError",
        [binding, prelude, name] => {
            binding == "allowit" && prelude == "prelude" && name == "AllowitError"
        }
        _ => false,
    };
    error.qself.is_none()
        && resolves_error
        // A discarded arm may return any unit variant of the policy binding's AllowitError.
        && matches!(
            variant.as_str(),
            "MissingParam"
                | "PaymentLimitExceeded"
                | "LifetimeSpendingLimitExceeded"
                | "DailySpendingLimitExceeded"
                | "DailyVolumeLimitExceeded"
                | "CallLimitExceeded"
                | "DestinationNotAllowed"
                | "TokenNotAllowed"
                | "Expired"
                | "Unpriced"
                | "InvalidParam"
                | "InvalidState"
                | "Overflow"
                | "Unsupported"
                | "OperationNotAllowed"
                | "Panicked"
        )
        && path.segments.iter().all(|part| part.arguments.is_none())
}

/// The native source for a part with a shared plan. The program executes only transfers.
pub(crate) fn transfer_source(part: &str) -> Result<String> {
    struct Transfers(bool);
    impl VisitMut for Transfers {
        fn visit_expr_match_mut(&mut self, matched: &mut ExprMatch) {
            if let Ok(index) = transfer_arm(matched) {
                self.0 = true;
                let mut arm = matched.arms.remove(index);
                arm.pat = syn::parse_quote!("transfer");
                self.visit_expr_mut(&mut arm.body);
                matched.arms = vec![
                    arm,
                    syn::parse_quote!(_ => return Err(AllowitError::OperationNotAllowed),),
                ];
            }
        }
    }

    let mut file = syn::parse_file(part).map_err(|error| {
        Error::usage(format!("Cannot read the on-chain policy source: {error}"))
    })?;
    let mut transfers = Transfers(false);
    transfers.visit_file_mut(&mut file);
    Ok(if transfers.0 {
        file.into_token_stream().to_string()
    } else {
        part.to_owned()
    })
}

// Rust takes the first matching arm. Each preceding pattern must be a list of text literals,
// and no arm up to and including the transfer may have a guard.
fn transfer_arm(matched: &ExprMatch) -> std::result::Result<usize, PlanRefusal> {
    for (index, arm) in matched.arms.iter().enumerate() {
        if arm.guard.is_some() {
            return Err(PlanRefusal(
                "an arm of the operation's `match` has a guard".into(),
            ));
        }
        let names = pattern_texts(&arm.pat).ok_or_else(|| {
            PlanRefusal("an arm of the operation's `match` is not a list of texts".into())
        })?;
        if names.iter().any(|name| name == TRANSFER) {
            return Ok(index);
        }
    }
    Err(PlanRefusal("the policy has no rules for a transfer".into()))
}

/// The path `allowit::param` or `allowit::param::<T>` that `func` calls, with its arguments.
fn param_path(func: &Expr) -> Option<&syn::PathArguments> {
    let Expr::Path(path) = func else {
        return None;
    };
    let segments: Vec<&syn::PathSegment> = path.path.segments.iter().collect();
    match segments.as_slice() {
        [namespace, name]
            if path.qself.is_none()
                && path.path.leading_colon.is_none()
                && namespace.ident.unraw() == "allowit"
                && namespace.arguments.is_none()
                && name.ident.unraw() == "param" =>
        {
            Some(&name.arguments)
        }
        _ => None,
    }
}

/// The one type that the turbofish of a call `allowit::param::<T>(..)` names.
fn param_turbofish(expr: &Expr) -> Option<&SynType> {
    let Expr::Call(call) = expr else {
        return None;
    };
    match param_path(&call.func)? {
        syn::PathArguments::AngleBracketed(arguments) => {
            match arguments.args.iter().collect::<Vec<_>>().as_slice() {
                [syn::GenericArgument::Type(ty)] => Some(ty),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The integer type that a typed read names.
fn integer_type(ty: &SynType) -> Option<Type> {
    let path = match ty {
        SynType::Paren(inner) => return integer_type(&inner.elem),
        SynType::Group(inner) => return integer_type(&inner.elem),
        SynType::Path(path) if path.qself.is_none() => &path.path,
        _ => return None,
    };
    match path.get_ident()?.to_string().as_str() {
        "i128" => Some(Type::I128),
        "u64" => Some(Type::U64),
        "u32" => Some(Type::U32),
        _ => None,
    }
}

/// The texts of `pattern` when it is a text literal or alternatives of text literals, and
/// `None` for any other pattern.
fn pattern_texts(pattern: &Pat) -> Option<Vec<String>> {
    match pattern {
        Pat::Lit(lit) => match &lit.lit {
            Lit::Str(text) => Some(vec![text.value()]),
            _ => None,
        },
        Pat::Or(or) => {
            let mut texts = Vec::new();
            for case in &or.cases {
                texts.extend(pattern_texts(case)?);
            }
            Some(texts)
        }
        _ => None,
    }
}

/// The integer reads of the owner's params in the on-chain part of `source`, each with the
/// type that it names: the reads of its plan where it has one, and otherwise every
/// `let NAME: T = ctx.params[KEY].ok();` and every `ctx.params[KEY].ok::<T>()` with `T` one of
/// `i128`, `u64` and `u32` anywhere in the part, and the same reads by `allowit::param(ctx, KEY)`
/// and `allowit::param::<T>(ctx, KEY)`, whose `KEY` is a text, a constant of `allowit`
/// that names a canonical param, a constant of a text, or a local name in scope that holds a text
/// or the texts of another such name (each text it may hold). A program of the wallet's
/// own compiles these reads: a value that its type cannot hold stops every payment that runs
/// the read. A source without a plan that reads a param by a key that it does not name so
/// (a function's parameter, a pattern's name, a name given another value), or in another form
/// (the params kept or taken out of the context, `allowit::param` under another name), is
/// refused, as is one that does not parse: no check could hold such a read's value to its type.
pub fn typed_reads(source: &str) -> Result<Vec<(Type, String)>> {
    reads_of(source).map(|reads| reads.typed)
}

/// The reads of the owner's params in the on-chain part of `source` whose type is another than
/// an integer, each with the value that its type takes ([`Shape`]): the reads of [`typed_reads`]
/// with a type argument or a binding of `bool`, `String`, `Address`, `Vec<AllowitValue>`,
/// `Vec<Address>` or `AllowitValue`. A program of the wallet's own compiles these reads: a value
/// of another type, or a list with an item that is no address for a `Vec<Address>`, stops every
/// payment that runs the read. A source with a plan has none: its plan reads integers only.
pub fn shaped_reads(source: &str) -> Result<Vec<(Shape, String)>> {
    reads_of(source).map(|reads| reads.shaped)
}

/// The keys of the reads `ctx.params[KEY].ok()` and `allowit::param(ctx, KEY)` in the on-chain
/// part of `source` whose type the source does not name, with `KEY` as for [`typed_reads`]: Rust infers it, from a later
/// use or a function that takes the result. The one read whose type the source names without
/// a binding is the argument `&ctx.params[KEY].ok()` of a canonical rule `allowit::<rule>`,
/// which takes the value itself. Rust may infer any of `i128`, `u64` and `u32` for the others,
/// so an integer value of such a read must fit all three: from 0 to `u32::MAX`. A source with a
/// plan has none: its plan names the type of each read.
pub fn unnamed_reads(source: &str) -> Result<Vec<String>> {
    reads_of(source).map(|reads| reads.unnamed)
}

/// The canonical rules of the on-chain part of `source`, each with the key of the param that
/// it takes: `allowit::<rule>(ctx, &ctx.params[KEY])`, with or without `.ok()` after the read,
/// with `KEY` as for [`typed_reads`]; for a source with a plan, the rules of its plan. Core's
/// rule decodes its value before anything else: a value of another type or range than the
/// rule takes ([`rule_takes`]) stops every payment that runs the rule.
pub fn rule_reads(source: &str) -> Result<Vec<(&'static str, String)>> {
    reads_of(source).map(|reads| reads.ruled)
}

/// Whether the canonical rule `rule` decodes `value`, as Core's rule does before it checks
/// the request: a limit a whole number from 0, `call_limit` and `expires_at` one of a `u64`,
/// `destinations` and `tokens` a list of addresses only, and `operations` `*` or a list of
/// operation names.
pub fn rule_takes(rule: &str, value: &allowit_core::AllowitValue) -> bool {
    let mut canonical = allowit_core::AllowitMap::new();
    canonical.insert(rule.into(), value.clone());
    RULES.contains(&rule)
        && allowit_core::check_params(&canonical, allowit_core::AllowitTier::Standard).is_ok()
}

/// The value that `ty` takes where it names a type other than an integer that
/// `AllowitValue::ok` reads, or `None`.
fn shape_of(ty: &SynType) -> Option<Shape> {
    match ty {
        SynType::Paren(inner) => shape_of(&inner.elem),
        SynType::Group(inner) => shape_of(&inner.elem),
        SynType::Path(path) if path.qself.is_none() => {
            let segments: Vec<&syn::PathSegment> = path.path.segments.iter().collect();
            let names: Vec<String> = segments
                .iter()
                .map(|segment| segment.ident.unraw().to_string())
                .collect();
            let plain = segments[..segments.len().saturating_sub(1)]
                .iter()
                .all(|segment| segment.arguments.is_none());
            let last = segments.last()?;
            if !plain {
                return None;
            }
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            match names.as_slice() {
                ["bool"] if last.arguments.is_none() => Some(Shape::Bool),
                ["String"] | ["allowit", "String"] if last.arguments.is_none() => Some(Shape::Text),
                ["Address"] | ["allowit", "Address"] if last.arguments.is_none() => {
                    Some(Shape::Address)
                }
                ["AllowitValue"] | ["allowit", "AllowitValue"] if last.arguments.is_none() => {
                    Some(Shape::Any)
                }
                ["Vec"] => {
                    let syn::PathArguments::AngleBracketed(arguments) = &last.arguments else {
                        return None;
                    };
                    match arguments.args.iter().collect::<Vec<_>>().as_slice() {
                        [syn::GenericArgument::Type(item)] => match shape_of(item)? {
                            Shape::Address => Some(Shape::Addresses),
                            Shape::Any => Some(Shape::List),
                            _ => None,
                        },
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The reads of a source ([`typed_reads`], [`shaped_reads`], [`unnamed_reads`]).
#[derive(Default)]
struct ReadLists {
    typed: Vec<(Type, String)>,
    shaped: Vec<(Shape, String)>,
    unnamed: Vec<String>,
    ruled: Vec<(&'static str, String)>,
}

fn reads_of(source: &str) -> Result<ReadLists> {
    let part = onchain_part(source)?;
    if let Ok(steps) = plan_of_part(&part) {
        let mut lists = ReadLists::default();
        for step in steps {
            match step {
                Step::Read { ty, key } => lists.typed.push((ty, key)),
                Step::Rule { rule, key } => lists.ruled.push((rule, key)),
                Step::Assert(_) => {}
            }
        }
        return Ok(lists);
    }
    // A part that does not parse may hold reads that no check sees: refuse it.
    let file = syn::parse_file(&part).map_err(|err| {
        Error::usage(format!(
            "The policy's on-chain part does not parse, so its param reads cannot be checked: {err}"
        ))
    })?;
    let constants = constant_texts(&file);
    /// The key of a read: its texts, or a local binding, whose texts the whole source gives.
    #[derive(Clone)]
    enum KeyRef {
        Texts(Vec<String>),
        Binding(usize),
    }
    /// The kind of a read: an integer of a type, a value of another shape, a type that the
    /// source does not name, or the value that a canonical rule takes, whose key must resolve
    /// and which adds no read.
    #[derive(Clone, Copy)]
    enum Kind {
        Typed(Type),
        Shaped(Shape),
        Unnamed,
        Rule(&'static str),
    }
    /// A local binding: its name, the texts that it is given, the bindings whose texts it
    /// copies, and whether it may hold a value that the source does not name as a key (a
    /// function's parameter, a pattern's name, a value of another expression, a binding lent
    /// as `&mut`).
    #[derive(Default)]
    struct Binding {
        name: String,
        texts: Vec<String>,
        from: Vec<usize>,
        opaque: bool,
    }
    struct Reads<'c> {
        constants: &'c BTreeMap<String, Vec<String>>,
        /// The local names in scope, innermost last, each with its binding.
        scopes: Vec<Vec<(String, usize)>>,
        bindings: Vec<Binding>,
        /// The reads in the order of the source, each with its key.
        pending: Vec<(Kind, KeyRef)>,
        /// The reads of params whose key the source does not name, and the reads of another
        /// form than those the check knows: the check refuses a source with any.
        unresolved: Vec<String>,
    }
    impl Reads<'_> {
        /// The key of `ctx.params[KEY]`, or `None` for another value.
        fn key(&self, expr: &Expr) -> Option<KeyRef> {
            let Expr::Index(ExprIndex {
                expr: of, index, ..
            }) = bare(expr)
            else {
                return None;
            };
            let Expr::Field(field) = bare(of) else {
                return None;
            };
            if !is_name(bare(&field.base), "ctx")
                || !matches!(&field.member, syn::Member::Named(name) if name == "params")
            {
                return None;
            }
            self.key_text(index)
        }

        /// The key that `index` names: a text, a local name in scope (each text that it may
        /// hold, as [`Self::name_ref`] reads it), a constant that names a text, or a constant
        /// of `allowit` that names a canonical param.
        fn key_text(&self, index: &Expr) -> Option<KeyRef> {
            match bare(index) {
                Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) => Some(KeyRef::Texts(vec![text.value()])),
                Expr::Path(path) if path.qself.is_none() => {
                    let segments: Vec<String> = path
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.unraw().to_string())
                        .collect();
                    match segments.as_slice() {
                        [name] => self.name_ref(name),
                        [namespace, name] if namespace == "allowit" => CANONICAL_KEYS
                            .iter()
                            .find(|(constant, _)| constant == name)
                            .map(|(_, key)| KeyRef::Texts(vec![(*key).to_owned()])),
                        _ => None,
                    }
                }
                _ => None,
            }
        }

        /// What the plain name `name` refers to here: the innermost local binding of it in
        /// scope, or else a constant that names a text.
        fn name_ref(&self, name: &str) -> Option<KeyRef> {
            for scope in self.scopes.iter().rev() {
                if let Some((_, id)) = scope.iter().rev().find(|(bound, _)| bound == name) {
                    return Some(KeyRef::Binding(*id));
                }
            }
            self.constants.get(name).cloned().map(KeyRef::Texts)
        }

        /// A new local binding of `name` with no text, not yet in scope.
        fn new_binding(&mut self, name: &str) -> usize {
            self.bindings.push(Binding {
                name: name.to_owned(),
                ..Binding::default()
            });
            self.bindings.len() - 1
        }

        /// Note a read that the check cannot hold to a key: `expr` in the source.
        fn unresolved(&mut self, expr: &impl quote::ToTokens) {
            let text = expr.to_token_stream().to_string();
            if !self.unresolved.contains(&text) {
                self.unresolved.push(text);
            }
        }

        /// Mark each local binding that a plain name in `expr` refers to as one that may hold
        /// a value that the source does not name as a key.
        fn make_opaque(&mut self, expr: &Expr) {
            struct Names(Vec<String>);
            impl<'ast> Visit<'ast> for Names {
                fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
                    if path.qself.is_none()
                        && let Some(name) = path.path.get_ident()
                    {
                        self.0.push(name.unraw().to_string());
                    }
                }
            }
            let mut names = Names(Vec::new());
            names.visit_expr(expr);
            for name in names.0 {
                if let Some(KeyRef::Binding(id)) = self.name_ref(&name) {
                    self.bindings[id].opaque = true;
                }
            }
        }

        /// Put the binding `id` of `name` in scope, after the bindings in scope.
        fn enter(&mut self, name: String, id: usize) {
            match self.scopes.last_mut() {
                Some(scope) => scope.push((name, id)),
                None => self.scopes.push(vec![(name, id)]),
            }
        }

        /// Give the binding `id` what `expr` holds where it names a key as a read takes it
        /// ([`Self::key_text`]): a text, a name of one here, or a constant of `allowit` that
        /// names a canonical param.
        fn give(&mut self, id: usize, expr: &Expr) {
            let given = self.key_text(expr);
            let binding = &mut self.bindings[id];
            match given {
                Some(KeyRef::Texts(texts)) => {
                    for text in texts {
                        if !binding.texts.contains(&text) {
                            binding.texts.push(text);
                        }
                    }
                }
                Some(KeyRef::Binding(from)) => {
                    if from != id && !binding.from.contains(&from) {
                        binding.from.push(from);
                    }
                }
                // A value of another expression may be any key.
                None => binding.opaque = true,
            }
        }

        /// Put in scope each name that `pattern` binds, as a binding of no text that may hold
        /// any value.
        fn bind_names(&mut self, pattern: &Pat) {
            struct Names(Vec<String>);
            impl<'ast> Visit<'ast> for Names {
                fn visit_pat_ident(&mut self, ident: &'ast syn::PatIdent) {
                    self.0.push(ident.ident.unraw().to_string());
                    syn::visit::visit_pat_ident(self, ident);
                }
            }
            let mut names = Names(Vec::new());
            names.visit_pat(pattern);
            for name in names.0 {
                let id = self.new_binding(&name);
                self.bindings[id].opaque = true;
                self.enter(name, id);
            }
        }

        /// Run `run` in a scope of its own.
        fn scoped(&mut self, run: impl FnOnce(&mut Self)) {
            self.scopes.push(Vec::new());
            run(self);
            self.scopes.pop();
        }

        /// The texts that the binding `id` may hold: its own and those of each binding whose
        /// texts it copies. `None` when it may hold another value too, or holds no text.
        fn texts_of(&self, id: usize) -> Option<Vec<String>> {
            let (mut seen, mut walk, mut texts) = (vec![id], vec![id], Vec::<String>::new());
            while let Some(at) = walk.pop() {
                if self.bindings[at].opaque {
                    return None;
                }
                for text in &self.bindings[at].texts {
                    if !texts.contains(text) {
                        texts.push(text.clone());
                    }
                }
                for &from in &self.bindings[at].from {
                    if !seen.contains(&from) {
                        seen.push(from);
                        walk.push(from);
                    }
                }
            }
            (!texts.is_empty()).then_some(texts)
        }

        /// The call `allowit::param(ctx, KEY)` or `allowit::param::<T>(ctx, KEY)`: its key,
        /// and the type argument when it has one. `None` for another expression.
        fn param_call<'e>(&self, expr: &'e Expr) -> Option<(KeyRef, Option<&'e SynType>)> {
            match bare(expr) {
                Expr::Call(call) => self.param_of(call),
                _ => None,
            }
        }

        /// [`Self::param_call`] of the call `call`.
        fn param_of<'e>(&self, call: &'e ExprCall) -> Option<(KeyRef, Option<&'e SynType>)> {
            let Expr::Path(path) = bare(&call.func) else {
                return None;
            };
            let segments: Vec<&syn::PathSegment> = path.path.segments.iter().collect();
            let [namespace, name] = segments.as_slice() else {
                return None;
            };
            if path.qself.is_some()
                || namespace.ident.unraw() != "allowit"
                || !namespace.arguments.is_none()
                || name.ident.unraw() != "param"
                || call.args.len() != 2
            {
                return None;
            }
            let named = match &name.arguments {
                syn::PathArguments::None => None,
                syn::PathArguments::AngleBracketed(arguments) => {
                    match arguments.args.iter().collect::<Vec<_>>().as_slice() {
                        [syn::GenericArgument::Type(ty)] => Some(ty),
                        _ => return None,
                    }
                }
                syn::PathArguments::Parenthesized(_) => return None,
            };
            Some((self.key_text(&call.args[1])?, named))
        }

        /// The key of `ctx.params[KEY].ok()`, or of `allowit::param(ctx, KEY)`, without a type
        /// argument, or `None`.
        fn plain_read(&self, expr: &Expr) -> Option<KeyRef> {
            if let Some((key, None)) = self.param_call(expr) {
                return Some(key);
            }
            match bare(expr) {
                Expr::MethodCall(call)
                    if call.method == "ok" && call.args.is_empty() && call.turbofish.is_none() =>
                {
                    self.key(&call.receiver)
                }
                _ => None,
            }
        }

        /// Record the read of the method call `call` on a param, if it is one, and say whether
        /// it is.
        fn method_read(&mut self, call: &syn::ExprMethodCall) -> bool {
            if call.method != "ok" || !call.args.is_empty() {
                return false;
            }
            let Some(key) = self.key(&call.receiver) else {
                return false;
            };
            let named = call.turbofish.as_ref().and_then(|turbofish| {
                match turbofish.args.iter().collect::<Vec<_>>().as_slice() {
                    [syn::GenericArgument::Type(ty)] => Some(ty),
                    _ => None,
                }
            });
            self.record(key, named);
            true
        }

        /// Record a read of `key` whose type argument is `named`: an integer read of that type,
        /// no integer read, or an unnamed read when no type is named or it is `_`.
        fn record(&mut self, key: KeyRef, named: Option<&SynType>) {
            let kind = match named.map(|ty| (integer_type(ty), shape_of(ty))) {
                Some((Some(ty), _)) => Kind::Typed(ty),
                Some((None, Some(shape))) => Kind::Shaped(shape),
                _ => Kind::Unnamed,
            };
            self.pending.push((kind, key));
        }
    }
    // Rust resolves a name to the innermost binding of it in scope: a block, a function's
    // parameters, a closure's, a match arm, a `for` pattern and an `if let` or `while let`
    // open their own scope, and a `let` binding is in scope from the next statement on.
    impl<'ast> Visit<'ast> for Reads<'_> {
        fn visit_block(&mut self, block: &'ast syn::Block) {
            self.scoped(|reads| syn::visit::visit_block(reads, block));
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            // A function sees no local binding of the code around it.
            let outer = std::mem::take(&mut self.scopes);
            self.scoped(|reads| {
                for input in &item.sig.inputs {
                    if let syn::FnArg::Typed(arg) = input {
                        reads.bind_names(&arg.pat);
                    }
                }
                reads.visit_block(&item.block);
            });
            self.scopes = outer;
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let outer = std::mem::take(&mut self.scopes);
            self.scoped(|reads| {
                for input in &item.sig.inputs {
                    if let syn::FnArg::Typed(arg) = input {
                        reads.bind_names(&arg.pat);
                    }
                }
                reads.visit_block(&item.block);
            });
            self.scopes = outer;
        }

        fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
            let outer = std::mem::take(&mut self.scopes);
            self.scoped(|reads| {
                for input in &item.sig.inputs {
                    if let syn::FnArg::Typed(arg) = input {
                        reads.bind_names(&arg.pat);
                    }
                }
                if let Some(block) = &item.default {
                    reads.visit_block(block);
                }
            });
            self.scopes = outer;
        }

        fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
            self.scoped(|reads| {
                for input in &closure.inputs {
                    reads.bind_names(input);
                }
                reads.visit_expr(&closure.body);
            });
        }

        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            self.scoped(|reads| {
                reads.bind_names(&arm.pat);
                if let Some((_, guard)) = &arm.guard {
                    reads.visit_expr(guard);
                }
                reads.visit_expr(&arm.body);
            });
        }

        fn visit_expr_for_loop(&mut self, the_loop: &'ast syn::ExprForLoop) {
            self.visit_expr(&the_loop.expr);
            self.scoped(|reads| {
                reads.bind_names(&the_loop.pat);
                reads.visit_block(&the_loop.body);
            });
        }

        fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
            // The names of an `if let` are in scope in its first branch only.
            self.scoped(|reads| {
                reads.visit_expr(&branch.cond);
                reads.visit_block(&branch.then_branch);
            });
            if let Some((_, other)) = &branch.else_branch {
                self.visit_expr(other);
            }
        }

        fn visit_expr_while(&mut self, the_loop: &'ast syn::ExprWhile) {
            self.scoped(|reads| {
                reads.visit_expr(&the_loop.cond);
                reads.visit_block(&the_loop.body);
            });
        }

        fn visit_expr_let(&mut self, test: &'ast syn::ExprLet) {
            self.visit_expr(&test.expr);
            self.bind_names(&test.pat);
        }

        // `key = "other";` gives the binding of `key` in scope another text, and `key = other;`
        // the texts of `other`: a read by `key` may take each of them.
        fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
            syn::visit::visit_expr_assign(self, assign);
            if let Expr::Path(path) = bare(&assign.left)
                && path.qself.is_none()
                && let Some(name) = path.path.get_ident()
            {
                if let Some(KeyRef::Binding(id)) = self.name_ref(&name.unraw().to_string()) {
                    self.give(id, &assign.right);
                }
            } else {
                // `(key, _) = (..)` or `*key = ..` may give a name any value.
                self.make_opaque(&assign.left);
            }
        }

        // `&mut key` lends `key` to code that may give it any value.
        fn visit_expr_reference(&mut self, reference: &'ast syn::ExprReference) {
            if reference.mutability.is_some() {
                self.make_opaque(&reference.expr);
            }
            syn::visit::visit_expr_reference(self, reference);
        }

        // A field `params` that no read above takes, as `ctx.params.get(..)`, `c.params[..]`
        // or `&ctx.params[KEY]` kept for later, may be read by any key and type.
        fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
            if matches!(&field.member, syn::Member::Named(name) if name == "params") {
                self.unresolved(field);
            }
            syn::visit::visit_expr_field(self, field);
        }

        // `let AllowitContext { params, .. } = ctx;` takes the params out of the context.
        fn visit_field_pat(&mut self, field: &'ast syn::FieldPat) {
            if matches!(&field.member, syn::Member::Named(name) if name == "params") {
                self.unresolved(field);
            }
            syn::visit::visit_field_pat(self, field);
        }

        // A path to `allowit::param` that no read above takes, as a call whose key the source
        // does not name or a function value, reads by any key.
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.unraw().to_string())
                .collect();
            if segments.len() > 1
                && segments.first().is_some_and(|first| first == "allowit")
                && segments.last().is_some_and(|last| last == "param")
            {
                self.unresolved(path);
            }
            syn::visit::visit_expr_path(self, path);
        }

        // `use allowit::param;`, `use allowit::*;` or `use allowit as name;` names
        // `allowit::param` otherwise than by its path.
        fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
            fn names_param(tree: &syn::UseTree, under: bool, root: bool) -> bool {
                match tree {
                    syn::UseTree::Path(path) => {
                        let at = path.ident.unraw() == "allowit";
                        names_param(&path.tree, under || at, at && !under)
                    }
                    syn::UseTree::Name(name) => under && name.ident.unraw() == "param",
                    syn::UseTree::Rename(rename) => {
                        rename.ident.unraw() == "allowit"
                            || (under && (rename.ident == "param" || rename.ident == "self"))
                    }
                    syn::UseTree::Glob(_) => root,
                    syn::UseTree::Group(group) => group
                        .items
                        .iter()
                        .any(|tree| names_param(tree, under, root)),
                }
            }
            if names_param(&item.tree, false, false) {
                self.unresolved(item);
            }
            syn::visit::visit_item_use(self, item);
        }

        // `extern crate allowit as name;` names `allowit::param` otherwise than by its path.
        fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
            if item.ident.unraw() == "allowit" && item.rename.is_some() {
                self.unresolved(item);
            }
            syn::visit::visit_item_extern_crate(self, item);
        }

        fn visit_local(&mut self, local: &'ast syn::Local) {
            // The value comes first: the binding is in scope from the next statement on.
            if let Some(init) = &local.init {
                if let Pat::Type(typed) = &local.pat
                    && let Some(key) = self.plain_read(&init.expr)
                {
                    // The binding names the type of the read.
                    self.record(key, Some(&typed.ty));
                } else {
                    self.visit_expr(&init.expr);
                }
                if let Some((_, diverge)) = &init.diverge {
                    self.visit_expr(diverge);
                }
            }
            // `let key = "retries";` and `let alias = key;` bind a name to texts.
            let pattern = match &local.pat {
                Pat::Type(typed) => &*typed.pat,
                pattern => pattern,
            };
            match (pattern, &local.init) {
                (Pat::Ident(name), Some(init))
                    if name.by_ref.is_none() && name.subpat.is_none() =>
                {
                    let named = name.ident.unraw().to_string();
                    let id = self.new_binding(&named);
                    self.give(id, &init.expr);
                    self.enter(named, id);
                }
                // `let key;` takes its texts from the assignments that follow.
                (Pat::Ident(name), None) if name.by_ref.is_none() && name.subpat.is_none() => {
                    let named = name.ident.unraw().to_string();
                    let id = self.new_binding(&named);
                    self.enter(named, id);
                }
                _ => self.bind_names(&local.pat),
            }
        }

        fn visit_expr_call(&mut self, call: &'ast ExprCall) {
            // `allowit::<rule>(ctx, &ctx.params[KEY].ok())` reads the value itself, and
            // `allowit::<rule>(ctx, &ctx.params[KEY])` takes the value as it is.
            if let Expr::Path(path) = bare(&call.func)
                && path.qself.is_none()
                && let [namespace, rule] = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.unraw().to_string())
                    .collect::<Vec<_>>()
                    .as_slice()
                && namespace == "allowit"
                && let Some(rule) = RULES.iter().copied().find(|known| *known == rule.as_str())
                && call.args.len() == 2
                && let Expr::Reference(reference) = bare(&call.args[1])
                && let Some(key) = self
                    .plain_read(&reference.expr)
                    .or_else(|| self.key(&reference.expr))
            {
                self.pending.push((Kind::Rule(rule), key));
                self.visit_expr(&call.args[0]);
                return;
            }
            // `allowit::param(ctx, KEY)` reads the param as the type of its binding or of its
            // type argument, as `ctx.params[KEY].ok()` does: a value out of that type's range
            // stops the run. Without either, Rust infers the type.
            if let Some((key, named)) = self.param_of(call) {
                self.record(key, named);
                for arg in &call.args {
                    self.visit_expr(arg);
                }
                return;
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            // A read takes its `ctx.params[KEY]`; another call on a param is a read of another
            // form ([`Self::visit_expr_field`]).
            if self.method_read(call) {
                return;
            }
            // `ctx.params.contains(KEY)` tells whether a key is set and reads no value.
            if call.method == "contains"
                && let Expr::Field(field) = bare(&call.receiver)
                && is_name(bare(&field.base), "ctx")
                && matches!(&field.member, syn::Member::Named(name) if name == "params")
            {
                for arg in &call.args {
                    self.visit_expr(arg);
                }
                return;
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        // A macro of expressions, as `assert!`, compiles the reads among them. A macro of
        // another body that names params may read them in a form that no check sees.
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            fn names_params(tokens: proc_macro2::TokenStream) -> bool {
                tokens.into_iter().any(|token| match token {
                    proc_macro2::TokenTree::Ident(ident) => {
                        let name = ident.unraw().to_string();
                        name == "params" || name == "param"
                    }
                    proc_macro2::TokenTree::Group(group) => names_params(group.stream()),
                    _ => false,
                })
            }
            match mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
                Ok(args) => {
                    for arg in &args {
                        self.visit_expr(arg);
                    }
                }
                Err(_) if names_params(mac.tokens.clone()) => self.unresolved(mac),
                Err(_) => {}
            }
        }
    }
    let mut reads = Reads {
        constants: &constants,
        scopes: Vec::new(),
        bindings: Vec::new(),
        pending: Vec::new(),
        unresolved: Vec::new(),
    };
    reads.visit_file(&file);
    let mut lists = ReadLists::default();
    let mut unresolved = std::mem::take(&mut reads.unresolved);
    for (kind, key) in &reads.pending {
        let keys = match key {
            KeyRef::Texts(texts) => texts.clone(),
            KeyRef::Binding(id) => match reads.texts_of(*id) {
                Some(texts) => texts,
                None => {
                    let name = reads.bindings[*id].name.clone();
                    if !unresolved.contains(&name) {
                        unresolved.push(name);
                    }
                    continue;
                }
            },
        };
        for key in keys {
            match *kind {
                Kind::Typed(ty) => lists.typed.push((ty, key)),
                Kind::Shaped(shape) => lists.shaped.push((shape, key)),
                Kind::Unnamed => lists.unnamed.push(key),
                Kind::Rule(rule) => lists.ruled.push((rule, key)),
            }
        }
    }
    // A read whose key or form the check does not know may take a value that its type
    // cannot hold, which would stop every payment that runs it: refuse the source.
    if !unresolved.is_empty() {
        return Err(Error::usage(format!(
            "The policy reads params by a key that the check cannot tell, or in a form that it does not know: {}. Read each param as `ctx.params[KEY].ok()` or `allowit::param(ctx, KEY)` with `KEY` a text, a constant of a text, a constant of allowit that names a canonical param, or a local name given only such keys",
            unresolved.join(", ")
        )));
    }
    Ok(lists)
}

/// The constants of `file` that name a text, as `const KEY: &str = "retries";` or a constant
/// of `allowit` that names a canonical param (`const KEY: &str = allowit::PAYMENT_LIMIT;`),
/// anywhere in the source, each with every text that it names: a name of more than one
/// constant keeps each text, so a read by that name counts as a read of each.
fn constant_texts(file: &syn::File) -> BTreeMap<String, Vec<String>> {
    struct Texts(BTreeMap<String, Vec<String>>);
    impl<'ast> Visit<'ast> for Texts {
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            let text = match bare(&item.expr) {
                Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) => Some(text.value()),
                Expr::Path(path) if path.qself.is_none() => {
                    let segments: Vec<String> = path
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.ident.unraw().to_string())
                        .collect();
                    match segments.as_slice() {
                        [namespace, name] if namespace == "allowit" => CANONICAL_KEYS
                            .iter()
                            .find(|(constant, _)| constant == name)
                            .map(|(_, key)| (*key).to_owned()),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(text) = text {
                let texts = self.0.entry(item.ident.unraw().to_string()).or_default();
                if !texts.contains(&text) {
                    texts.push(text);
                }
            }
            syn::visit::visit_item_const(self, item);
        }
    }
    let mut texts = Texts(BTreeMap::new());
    texts.visit_file(file);
    texts.0
}

/// Whether `expr` is the plain name `name`, raw or not.
fn is_name(expr: &Expr, name: &str) -> bool {
    matches!(expr, Expr::Path(path) if path.qself.is_none()
        && path.path.get_ident().is_some_and(|ident| ident.unraw() == name))
}

/// The name that `pattern` binds when it is a plain name: no `mut`, no `ref`, no subpattern. A
/// raw name is its plain spelling, as Rust reads it.
fn plain_name(pattern: &Pat) -> Option<String> {
    match pattern {
        Pat::Ident(name)
            if name.by_ref.is_none() && name.mutability.is_none() && name.subpat.is_none() =>
        {
            Some(name.ident.unraw().to_string())
        }
        _ => None,
    }
}

/// Whether `expr` is `Ok(())`.
fn is_ok_unit(expr: &Expr) -> bool {
    let Expr::Call(call) = expr else {
        return false;
    };
    is_name(&call.func, "Ok")
        && call.args.len() == 1
        && matches!(&call.args[0], Expr::Tuple(tuple) if tuple.elems.is_empty())
}

/// The stored form of `steps`, as the rules program reads it (`allowit::plan` of the rail's
/// on-chain binding): `VERSION: u8`, `count: u8`, then each step as a tag and its body.
pub fn encode(steps: &[Step]) -> Result<Vec<u8>> {
    if steps.len() > MAX_STEPS {
        return Err(Error::usage("The rules plan has too many steps"));
    }
    let mut out = vec![VERSION, steps.len() as u8];
    for step in steps {
        match step {
            Step::Rule { rule, key } => {
                let rule = RULES
                    .iter()
                    .position(|known| known == rule)
                    .ok_or_else(|| Error::usage("The rules plan names an unknown rule"))?;
                out.extend_from_slice(&[0, rule as u8]);
                put_key(&mut out, key)?;
            }
            Step::Read { ty, key } => {
                out.extend_from_slice(&[1, type_code(*ty)]);
                put_key(&mut out, key)?;
            }
            Step::Assert(cond) => {
                out.push(2);
                put_cond(&mut out, cond, 0)?;
            }
        }
    }
    Ok(out)
}

fn type_code(ty: Type) -> u8 {
    match ty {
        Type::I128 => 0,
        Type::U64 => 1,
        Type::U32 => 2,
    }
}

fn put_key(out: &mut Vec<u8>, key: &str) -> Result<()> {
    let len =
        u8::try_from(key.len()).map_err(|_| Error::usage("A key of the rules plan is too long"))?;
    out.push(len);
    out.extend_from_slice(key.as_bytes());
    Ok(())
}

fn put_cond(out: &mut Vec<u8>, cond: &Cond, depth: u8) -> Result<()> {
    if depth >= MAX_DEPTH {
        return Err(Error::usage(
            "An assertion of the rules plan is nested too deep",
        ));
    }
    let index = |list: &[&str], name: &str| {
        list.iter()
            .position(|known| *known == name)
            .map(|at| at as u8)
    };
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
            let at =
                index(&FIELDS, field).ok_or_else(|| Error::usage("An unknown request field"))?;
            out.extend_from_slice(&[2, at]);
        }
        Cond::Compare(op, left, right) => {
            let at =
                index(&COMPARISONS, op).ok_or_else(|| Error::usage("An unknown comparison"))?;
            out.extend_from_slice(&[3, at]);
            put_cond(out, left, depth + 1)?;
            put_cond(out, right, depth + 1)?;
        }
        Cond::And(left, right) | Cond::Or(left, right) => {
            out.push(if matches!(cond, Cond::And(..)) { 4 } else { 5 });
            put_cond(out, left, depth + 1)?;
            put_cond(out, right, depth + 1)?;
        }
    }
    Ok(())
}

/// The values blob that the owner writes to the check state of a wallet of the shared rules
/// program: `plan length: u16`, the plan's stored form, then the stored values
/// ([`crate::vault::check_values`]).
pub fn values_blob(steps: &[Step], values: &[u8]) -> Result<Vec<u8>> {
    let plan = encode(steps)?;
    let len = u16::try_from(plan.len()).expect("a plan of at most 32 short steps");
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&plan);
    out.extend_from_slice(values);
    Ok(out)
}

/// The Custom values that follow a shared plan.
pub(crate) fn stored_values(blob: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(blob.get(..2)?.try_into().ok()?));
    (1..=MAX_PLAN_BYTES).contains(&len).then_some(())?;
    blob.get(2 + len..)
}

/// The plan's stored form at the head of a values blob of a wallet of the shared rules program.
pub(crate) fn stored_plan(blob: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(blob.get(..2)?.try_into().ok()?));
    (1..=MAX_PLAN_BYTES).contains(&len).then_some(())?;
    blob.get(2..2 + len)
}

/// The steps of the stored form `bytes` ([`encode`]), or `None` for bytes of another form, as
/// the rules program refuses them.
pub(crate) fn decode(bytes: &[u8]) -> Option<Vec<Step>> {
    fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = rest.split_at_checked(len)?;
        *rest = tail;
        Some(head)
    }
    fn byte(rest: &mut &[u8]) -> Option<u8> {
        take(rest, 1).map(|head| head[0])
    }
    fn ty(rest: &mut &[u8]) -> Option<Type> {
        match byte(rest)? {
            0 => Some(Type::I128),
            1 => Some(Type::U64),
            2 => Some(Type::U32),
            _ => None,
        }
    }
    fn key(rest: &mut &[u8]) -> Option<String> {
        let len = usize::from(byte(rest)?);
        let key = std::str::from_utf8(take(rest, len)?).ok()?;
        readable_key(key).then(|| key.to_owned())
    }
    fn cond(rest: &mut &[u8], depth: u8, conds: &mut usize) -> Option<Cond> {
        if depth >= MAX_DEPTH || *conds == 0 {
            return None;
        }
        *conds -= 1;
        Some(match byte(rest)? {
            0 => Cond::Int(i128::from_le_bytes(take(rest, 16)?.try_into().ok()?)),
            1 => Cond::Param(ty(rest)?, key(rest)?),
            2 => Cond::Field(FIELDS.get(usize::from(byte(rest)?))?),
            3 => Cond::Compare(
                COMPARISONS.get(usize::from(byte(rest)?))?,
                Box::new(cond(rest, depth + 1, conds)?),
                Box::new(cond(rest, depth + 1, conds)?),
            ),
            4 => Cond::And(
                Box::new(cond(rest, depth + 1, conds)?),
                Box::new(cond(rest, depth + 1, conds)?),
            ),
            5 => Cond::Or(
                Box::new(cond(rest, depth + 1, conds)?),
                Box::new(cond(rest, depth + 1, conds)?),
            ),
            _ => return None,
        })
    }
    let mut rest = bytes;
    if byte(&mut rest)? != VERSION {
        return None;
    }
    let count = usize::from(byte(&mut rest)?);
    if count > MAX_STEPS {
        return None;
    }
    let mut conds = MAX_CONDS;
    let mut steps = Vec::with_capacity(count);
    for _ in 0..count {
        steps.push(match byte(&mut rest)? {
            0 => {
                let rule = *RULES.get(usize::from(byte(&mut rest)?))?;
                Step::Rule {
                    rule,
                    key: key(&mut rest)?,
                }
            }
            1 => Step::Read {
                ty: ty(&mut rest)?,
                key: key(&mut rest)?,
            },
            2 => Step::Assert(cond(&mut rest, 0, &mut conds)?),
            _ => return None,
        });
    }
    rest.is_empty().then_some(steps)
}

/// The keys of the owner's params that `steps` read, which the values must hold: a step whose
/// key the values lack stops every payment.
pub fn missing_keys<'a>(steps: &'a [Step], keys: &[&str]) -> Vec<&'a str> {
    fn cond_keys<'a>(cond: &'a Cond, out: &mut Vec<&'a str>) {
        match cond {
            Cond::Param(_, key) => out.push(key),
            Cond::Compare(_, left, right) | Cond::And(left, right) | Cond::Or(left, right) => {
                cond_keys(left, out);
                cond_keys(right, out);
            }
            Cond::Int(_) | Cond::Field(_) => {}
        }
    }
    let mut read = Vec::new();
    for step in steps {
        match step {
            Step::Rule { key, .. } | Step::Read { key, .. } => read.push(key.as_str()),
            Step::Assert(cond) => cond_keys(cond, &mut read),
        }
    }
    let mut missing = Vec::new();
    for key in read {
        if !keys.contains(&key) && !missing.contains(&key) {
            missing.push(key);
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAPER: &str = include_str!("../tests/fixtures/sample-mandate.rs");
    const STATEFUL: &str = include_str!("../../../programs/check/policy/policy.rs");

    fn rule(rule: &'static str, key: &str) -> Step {
        Step::Rule {
            rule,
            key: key.to_owned(),
        }
    }
    fn param(ty: Type, key: &str) -> Box<Cond> {
        Box::new(Cond::Param(ty, key.to_owned()))
    }

    /// The white paper's sample: the on-chain part branches on the operation, and a transfer
    /// runs the shared checks and the rules of its own arm, on keys of the source's constants;
    /// then the reads and the assertion on the owner's decision thresholds.
    #[test]
    fn the_papers_sample_has_a_plan_of_its_transfer_checks() {
        let steps = plan(PAPER).unwrap().unwrap();
        assert_eq!(
            steps,
            [
                rule("operations", "operations"),
                rule("tokens", "tokens"),
                rule("expires_at", "expires_at"),
                rule("lifetime_spending_limit", "lifetime_spending_limit"),
                rule("daily_spending_limit", "daily_spending_limit"),
                rule("daily_volume_limit", "daily_volume_limit"),
                rule("destinations", "evidence_sellers"),
                rule("payment_limit", "report_limit"),
                Step::Read {
                    ty: Type::U32,
                    key: "deny_below".into()
                },
                Step::Read {
                    ty: Type::U32,
                    key: "allow_above".into()
                },
                Step::Assert(Cond::And(
                    Box::new(Cond::Compare(
                        "<=",
                        param(Type::U32, "deny_below"),
                        param(Type::U32, "allow_above")
                    )),
                    Box::new(Cond::Compare(
                        "<=",
                        param(Type::U32, "allow_above"),
                        Box::new(Cond::Int(10_000))
                    )),
                )),
            ]
        );
    }

    /// The Custom draft of the second live run on Devnet: the canonical checks, the owner's
    /// threshold read by `allowit::param`, and a branch on it that asks the owner. Core's
    /// derivation leaves an empty branch of the decision, which runs nothing on chain: the plan
    /// is the checks and the read, which stops as the compiled read stops.
    #[test]
    fn a_policy_that_asks_its_owner_has_a_plan_of_its_checks_and_its_read() {
        const OWNER_DECISION: &str = include_str!("../tests/fixtures/owner-decision.rs");
        assert!(
            onchain_part(OWNER_DECISION)
                .unwrap()
                .contains("    if ctx.request.amount > threshold {}\n")
        );
        assert_eq!(
            plan(OWNER_DECISION).unwrap().unwrap(),
            [
                rule("operations", "operations"),
                rule("tokens", "tokens"),
                rule("payment_limit", "payment_limit"),
                rule("daily_spending_limit", "daily_spending_limit"),
                rule("destinations", "destinations"),
                Step::Read {
                    ty: Type::I128,
                    key: "approval_threshold".into()
                },
            ]
        );
    }

    /// `body` as the statements of `execute`, before its `Ok(())`.
    fn executing(body: &str) -> String {
        format!(
            "use allowit::prelude::*;\nconst KEY: &str = \"limit\";\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n{body}\n    Ok(())\n}}\n"
        )
    }

    fn has_plan(source: &str) -> bool {
        matches!(plan(source), Ok(Ok(_)))
    }

    #[test]
    fn a_param_read_by_allowit_param_is_a_typed_read() {
        let read = |ty, key: &str| Step::Read {
            ty,
            key: key.into(),
        };
        for (body, step) in [
            (
                "    let t: i128 = allowit::param(ctx, \"t\");",
                read(Type::I128, "t"),
            ),
            (
                "    let t: u64 = allowit::param(ctx, &\"t\");",
                read(Type::U64, "t"),
            ),
            (
                "    let t = allowit::param::<u32>(ctx, KEY);",
                read(Type::U32, "limit"),
            ),
            (
                "    let t: i128 = allowit::param::<i128>(ctx, allowit::PAYMENT_LIMIT);",
                read(Type::I128, "payment_limit"),
            ),
        ] {
            assert_eq!(plan(&executing(body)).unwrap().unwrap(), [step], "{body}");
        }
        for body in [
            // No type, two types, a type that no plan reads, generics that are no one type.
            "    let t = allowit::param(ctx, \"t\");",
            "    let t: i128 = allowit::param::<u64>(ctx, \"t\");",
            "    let t: bool = allowit::param(ctx, \"t\");",
            "    let t: i128 = allowit::param::<i128, u8>(ctx, \"t\");",
            // A key that is no fixed text.
            "    let k = \"t\";\n    let t: i128 = allowit::param(ctx, k);",
            // Another function of `allowit`.
            "    let t: i128 = allowit::arg(ctx, \"t\");",
        ] {
            assert!(!has_plan(&executing(body)), "{body}");
        }
    }

    #[test]
    fn an_empty_branch_adds_no_step_and_any_other_branch_has_no_plan() {
        let read = "    let t: i128 = allowit::param(ctx, \"t\");\n";
        let only_read = [Step::Read {
            ty: Type::I128,
            key: "t".into(),
        }];
        for branch in [
            "    if ctx.request.amount > t {}",
            "    if ctx.request.amount > t {};",
            "    if (ctx.request.amount > t) && t >= 0 {} else if t < 5 {} else {}",
        ] {
            assert_eq!(
                plan(&executing(&format!("{read}{branch}")))
                    .unwrap()
                    .unwrap(),
                only_read,
                "{branch}"
            );
        }
        for branch in [
            // A body or an else that runs statements.
            "    if ctx.request.amount > t {\n        assert!(t > 0);\n    }",
            "    if ctx.request.amount > t {} else {\n        assert!(t > 0);\n    }",
            "    if ctx.request.amount > t {} else if t > 0 {\n        assert!(t > 1);\n    }",
            // A condition with arithmetic, a call, or a pattern.
            "    if ctx.request.amount + 1 > t {}",
            "    if ctx.request.amount > t.abs() {}",
            "    if let Some(x) = Some(t) {}",
        ] {
            assert!(
                !has_plan(&executing(&format!("{read}{branch}"))),
                "{branch}"
            );
        }
    }

    #[test]
    fn discarded_operation_arms_still_have_to_type_check() {
        let source = |other: &str| {
            format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op {{ \"transfer\" => {{}}, _ => {other} }}
    Ok(())
}}"
            )
        };
        for invalid in [
            "{ let bad: i128 = \"text\"; }",
            "{ missing(); () }",
            "{ return Ok(()); let bad: i128 = \"text\"; }",
            "{ let bad: u64 = ctx.params[\"count\"].ok(); assert!(bad < ctx.request.amount); }",
            "return Err(AllowitError::UnknownError)",
        ] {
            assert!(plan_of_part(&source(invalid)).is_err(), "{invalid}");
        }
        let steps = plan_of_part(&source("()")).unwrap();
        assert_eq!(steps, [rule("operations", "operations")]);
    }

    #[test]
    fn rejects_unimported_error_in_operation_arm() {
        let source = r#"
use allowit::AllowitContext;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { "transfer" => {}, _ => return Err(AllowitError::OperationNotAllowed) }
    Ok(())
}
"#;
        for source in [
            source.to_owned(),
            source.replace(
                "return Err(AllowitError::OperationNotAllowed)",
                "{ return Err(AllowitError::OperationNotAllowed); }",
            ),
        ] {
            assert!(plan(&source).unwrap().is_err());
            assert_eq!(
                plan(&source.replace(
                    "use allowit::AllowitContext;",
                    "use allowit::{AllowitContext, AllowitError};"
                ))
                .unwrap()
                .unwrap(),
                [rule("operations", "operations")]
            );
        }
    }

    #[test]
    fn rejects_unimported_address_in_operation_arm() {
        let source = r#"
use allowit::AllowitContext;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { "transfer" => {}, _ => { let payee: Address = ctx.params["payee"].ok(); } }
    Ok(())
}
"#;
        assert!(plan(source).unwrap().is_err());
        for imported in [
            source.replace(
                "use allowit::AllowitContext;",
                "use allowit::{AllowitContext, Address};",
            ),
            source.replace("use allowit::AllowitContext;", "use allowit::prelude::*;"),
            source.replace("payee: Address", "payee: allowit::Address"),
        ] {
            assert_eq!(
                plan(&imported).unwrap().unwrap(),
                [rule("operations", "operations")],
                "{imported}"
            );
        }
        // The source gate takes neither a path from the crate root nor a renamed import; the
        // translator follows both all the same.
        assert!(plan_of_part(&source.replace("payee: Address", "payee: ::Address")).is_err());
        let renamed = source
            .replace(
                "use allowit::AllowitContext;",
                "use allowit::AllowitContext;\nuse allowit::prelude::Address as Payee;",
            )
            .replace("payee: Address", "payee: Payee");
        assert_eq!(
            plan_of_part(&renamed).unwrap(),
            [rule("operations", "operations")]
        );
        assert!(plan_of_part(&renamed.replace("payee: Payee", "payee: Address")).is_err());
    }

    #[test]
    fn rejects_constant_used_as_integer_binding() {
        let source = r#"
use allowit::prelude::*;
const CAP: &str = "cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[CAP].ok())?;
    let CAP: i128 = ctx.params["ceiling"].ok();
    Ok(())
}
"#;
        for name in ["CAP", "r#CAP"] {
            let source = source.replace("let CAP:", &format!("let {name}:"));
            assert!(matches!(plan(&source), Ok(Err(_))), "{name}");
        }
        assert!(matches!(
            plan(&source.replace("let CAP:", "let ceiling:")),
            Ok(Ok(_))
        ));
    }

    #[test]
    fn rejects_imported_constant_as_integer_binding() {
        let source = r#"
use allowit::prelude::*;
use allowit::PAYMENT_LIMIT;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let PAYMENT_LIMIT: i128 = ctx.params["cap"].ok();
    assert!(ctx.request.amount <= PAYMENT_LIMIT);
    Ok(())
}
"#;
        for import in [
            "use allowit::PAYMENT_LIMIT;",
            "use allowit::{PAYMENT_LIMIT};",
        ] {
            let imported = source.replace("use allowit::PAYMENT_LIMIT;", import);
            assert!(matches!(plan(&imported), Ok(Err(_))), "{import}");
        }
        let unimported = source.replace("use allowit::PAYMENT_LIMIT;", "");
        assert!(matches!(plan(&unimported), Ok(Ok(_))));
    }

    #[test]
    fn rejects_constant_as_execute_context_pattern() {
        let source = r#"
use allowit::prelude::*;
const ctx: &str = "cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params["cap"])?;
    Ok(())
}
"#;
        assert!(matches!(plan(source), Ok(Err(_))));
        for import in [
            "use allowit::PAYMENT_LIMIT as ctx;",
            "use allowit::{DAY as ctx};",
            "use other::ctx;",
            "use other::Value as ctx;",
        ] {
            let imported = source.replace("const ctx: &str = \"cap\";", import);
            // Core's gate takes no such import; the translator refuses it too.
            assert!(plan_of_part(&imported).is_err(), "{import}");
        }
        let other = source.replace("const ctx:", "const CAP:");
        assert!(matches!(plan(&other), Ok(Ok(_))));
    }

    #[test]
    fn rejects_let_of_value_imported_from_outside_binding() {
        let source = r#"
use allowit::prelude::*;
use other::LIMIT;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let LIMIT: i128 = ctx.params["cap"].ok();
    assert!(ctx.request.amount <= LIMIT);
    Ok(())
}
"#;
        // Core's gate takes no import from outside the binding; the translator refuses this
        // one too.
        assert!(plan(source).is_err());
        assert!(plan_of_part(source).is_err());
        let renamed = source.replace("use other::LIMIT;", "use other::Ceiling as LIMIT;");
        assert!(plan_of_part(&renamed).is_err());
        let unimported = source.replace("use other::LIMIT;\n", "");
        assert!(plan_of_part(&unimported).is_ok());
    }

    #[test]
    fn refuses_unreadable_key_returned_by_block() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = { let inner = "a-cap"; inner };
    let cap: i128 = ctx.params[key].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        let refused = |source: &str| matches!(plan(source), Err(error) if error.message.contains("\"a-cap\""));
        assert!(refused(source));
        for block in [
            "{ const INNER: &str = \"a-cap\"; INNER }",
            "{ let (inner, _) = (\"a-cap\", 1); inner }",
            "{ let inner = { let deeper = \"a-cap\"; deeper }; inner }",
            "const { let inner = \"a-cap\"; inner }",
            "{ let inner = \"cap\"; let inner = \"a-cap\"; inner }",
            "if ctx.request.amount > 1 { \"cap\" } else { let inner = \"a-cap\"; inner }",
            "if ctx.request.amount > 1 { \"a-cap\" } else { \"cap\" }",
            "if let Some(inner) = Some(\"a-cap\") { inner } else { \"cap\" }",
            "match ctx.request.amount { 0 => \"cap\", _ => { let inner = \"a-cap\"; inner } }",
            "match (\"a-cap\",) { (inner,) => inner }",
        ] {
            let source = source.replace("{ let inner = \"a-cap\"; inner }", block);
            assert!(refused(&source), "{block}");
        }
        let constant = source
            .replace(
                "let key = { let inner = \"a-cap\"; inner };",
                "let key = KEY;",
            )
            .replace(
                "pub fn execute",
                "const KEY: &str = { let inner = \"a-cap\"; inner };\npub fn execute",
            );
        assert!(refused(&constant));
        // A binding inside the block hides the outer one, and a block of readable keys is no
        // refusal.
        for block in [
            "{ let inner = \"a-cap\"; let inner = \"cap\"; inner }",
            "{ let inner = \"a-cap\"; let mut inner = \"cap\"; inner }",
            "if ctx.request.amount > 1 { \"cap\" } else { \"limit\" }",
            "match (\"a-cap\",) { (_,) => \"cap\" }",
        ] {
            let source = source.replace("{ let inner = \"a-cap\"; inner }", block);
            assert!(
                !matches!(plan(&source), Err(error) if error.message.contains("\"a-cap\"")),
                "{block}"
            );
        }
    }

    #[test]
    fn refuses_unreadable_key_bound_by_let() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = "a-cap";
    let cap: i128 = ctx.params[key].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        let alias = source
            .replace("ctx.params[key]", "ctx.params[alias]")
            .replace("    let cap:", "    let alias: &str = key;\n    let cap:");
        assert!(plan(&alias).unwrap_err().message.contains("\"a-cap\""));
        let shadowed = source.replace("    let cap:", "    let key = \"cap\";\n    let cap:");
        assert!(matches!(plan(&shadowed), Ok(Err(_))));
        let inner = source.replace("ctx.params[key]", "{ let key = \"cap\"; ctx.params[key] }");
        assert!(matches!(plan(&inner), Ok(Err(_))));
    }

    #[test]
    fn refuses_unreadable_constant_index_in_assert_eq() {
        let source = r#"
use allowit::prelude::*;
const CAP: &str = "a-cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert_eq!(ctx.params[CAP], AllowitValue::Int(1));
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
    }

    #[test]
    fn refuses_unreadable_parameter_key_through_constant_alias() {
        let source = r#"
use allowit::prelude::*;
const CAP: &str = "a-cap";
const KEY: &str = CAP;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let cap: i128 = ctx.params[KEY].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
        let shadowed = source
            .replace(
                "const KEY: &str = CAP;",
                "const KEY: &str = NEXT;\nconst NEXT: &str = CAP;",
            )
            .replace(
                "    let cap:",
                "    const CAP: &str = \"local\";\n    let cap:",
            );
        assert!(plan(&shadowed).unwrap_err().message.contains("\"a-cap\""));
        let cycle = source.replace("const CAP: &str = \"a-cap\";", "const CAP: &str = KEY;");
        // A cycle of constants does not compile, and its key cannot be followed to a text.
        assert!(plan(&cycle).unwrap_err().message.contains("cannot follow"));
    }

    #[test]
    fn rejects_duplicate_parameter_key_constants() {
        let source = r#"
use allowit::prelude::*;
const CAP: &str = "cap";
const CAP: &str = "backup_cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[CAP])?;
    Ok(())
}
"#;
        for name in ["CAP", "r#CAP"] {
            let source = source.replace(
                "const CAP: &str = \"backup_cap\"",
                &format!("const {name}: &str = \"backup_cap\""),
            );
            assert!(plan(&source).unwrap().is_err(), "{name}");
        }
    }

    #[test]
    fn a_grouped_constant_key_is_checked_before_fallback() {
        for key in ["(CAP)", "{ (CAP) }"] {
            let source = format!(
                "use allowit::prelude::*;
const CAP: &str = \"a-cap\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {{
    let cap: i128 = ctx.params[{key}].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}}"
            );
            assert!(plan(&source).unwrap_err().message.contains("\"a-cap\""));
            assert!(plan(&source.replace("a-cap", "cap")).unwrap().is_ok());
        }
    }

    #[test]
    fn refuses_unreadable_constant_passed_to_param() {
        let source = r#"
use allowit::prelude::*;
const CAP: &str = "a-cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let cap: i128 = allowit::param(ctx, CAP);
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().to_string().contains("\"a-cap\""));
        let local = source.replace(
            "    let cap:",
            "    const CAP: &str = \"cap\";\n    let cap:",
        );
        assert!(plan(&local).unwrap().is_err());
    }

    #[test]
    fn refuses_borrowed_unreadable_param_key() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let cap: i128 = allowit::param(ctx, &"a-cap");
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        // A readable key borrowed the same way is a typed read: `&&str` derefs to the key.
        assert!(plan(&source.replace("a-cap", "cap")).unwrap().is_ok());
    }

    #[test]
    fn refuses_borrowed_key_bound_by_let() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = &"a-cap";
    let cap: i128 = allowit::param(ctx, key);
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        for variant in [
            source.replace("allowit::param(ctx, key)", "allowit::param(ctx, *key)"),
            source.replace("allowit::param(ctx, key)", "ctx.params[*key].ok()"),
            source.replace("let key = &\"a-cap\";", "let key = &&\"a-cap\";"),
            source.replace(
                "    let key = &\"a-cap\";",
                "    let inner = \"a-cap\";\n    let key = &inner;",
            ),
        ] {
            assert!(
                plan(&variant).unwrap_err().message.contains("\"a-cap\""),
                "{variant}"
            );
        }
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
    }

    #[test]
    fn refuses_unreadable_key_bound_by_ref() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let ref key = \"a-cap\";\n    let cap: i128 = allowit::param(ctx, key);\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        for variant in [
            source.replace("let ref key", "let ref key: &str"),
            source.replace("let ref key", "let (ref key)"),
            source.replace("let ref key = \"a-cap\";", "let &key = &\"a-cap\";"),
            source.replace("let ref key = \"a-cap\";", "let &ref key = &&\"a-cap\";"),
        ] {
            assert!(
                plan(&variant).unwrap_err().message.contains("\"a-cap\""),
                "{variant}"
            );
        }
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
    }

    #[test]
    fn refuses_unreadable_key_bound_by_at_pattern() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let key @ _ = \"a-cap\";\n    let cap: i128 = allowit::param(ctx, key);\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        for variant in [
            source.replace("let key @ _", "let key @ _: &str"),
            source.replace("let key @ _", "let ref key @ _"),
            source.replace("let key @ _", "let (key @ (_))"),
            source.replace("let key @ _ = \"a-cap\";", "let other @ key = \"a-cap\";"),
            source.replace("let key @ _ = \"a-cap\";", "let &key @ _ = &\"a-cap\";"),
        ] {
            assert!(
                plan(&variant).unwrap_err().message.contains("\"a-cap\""),
                "{variant}"
            );
        }
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
    }

    #[test]
    fn refuses_unreadable_key_bound_by_tuple() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let (key,) = (\"a-cap\",);\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        let bound = "let (key,) = (\"a-cap\",);";
        for variant in [
            "let [key] = [\"a-cap\"];",
            "let (_, key) = (\"cap\", \"a-cap\");",
            "let (key, ..) = (\"a-cap\", \"cap\", \"other\");",
            "let [.., key] = [\"cap\", \"a-cap\"];",
            "let [_, rest @ ..] = [\"cap\", \"a-cap\"]; let [key] = rest;",
            "let ((key, _),) = ((&\"a-cap\", 1),);",
            "let &(key,) = &(\"a-cap\",);",
            "let key = (\"a-cap\",).0;",
            "let pair = (\"cap\", \"a-cap\"); let key = pair.1;",
            "const PAIR: (&str, &str) = (\"cap\", \"a-cap\"); let (_, key) = PAIR;",
            "let Some(key) = Some(\"a-cap\") else { return Ok(()) };",
        ] {
            let variant = source.replace(bound, variant);
            let refusal = plan(&variant).unwrap_err().message;
            assert!(refusal.contains("\"a-cap\""), "{variant}: {refusal}");
        }
        // Reads inside `if let`, `match` and `for` over an array bind the same way.
        for read in [
            "if let (key,) = (\"a-cap\",) { let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); }",
            "match (\"a-cap\",) { (key,) => { let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); } }",
            "for key in [\"cap\", \"a-cap\"] { let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); }",
        ] {
            let variant = source.replace(
                "    let (key,) = (\"a-cap\",);\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n",
                &format!("    {read}\n"),
            );
            assert!(
                plan(&variant).unwrap_err().message.contains("\"a-cap\""),
                "{variant}"
            );
        }
        // A readable key beside an unreadable text that is never read makes a wallet.
        for readable in [
            "let (key,) = (\"cap\",);",
            "let (key, _) = (\"cap\", \"a-cap\");",
            "let [key, ..] = [\"cap\", \"a-cap\"];",
            "let key = (\"cap\", \"a-cap\").0;",
        ] {
            let variant = source.replace(bound, readable);
            assert!(plan(&variant).is_ok(), "{variant}");
        }
    }

    #[test]
    fn allows_type_import_and_value_constant_with_same_name() {
        let source = "use allowit::AllowitContext;\nconst AllowitContext: &str = \"cap\";\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[AllowitContext])?;\n    Ok(())\n}\n";
        assert_eq!(
            plan(source).unwrap().unwrap(),
            [rule("payment_limit", "cap")]
        );
        // A renamed type import and a module import share no namespace with a constant either.
        for types in [
            "use allowit::{AllowitContext, Address as Cap};\nconst Cap: &str = \"cap\";",
            "use allowit::{AllowitContext, prelude::{self}};\nconst prelude: &str = \"cap\";",
        ] {
            let variant = source.replace(
                "use allowit::AllowitContext;\nconst AllowitContext: &str = \"cap\";",
                types,
            );
            let variant = variant.replace(
                "ctx.params[AllowitContext]",
                if types.contains("Cap") {
                    "ctx.params[Cap]"
                } else {
                    "ctx.params[prelude]"
                },
            );
            // Core's source gate takes no renamed import: the translator's own check is shown.
            assert_eq!(
                plan_of_part(&variant).unwrap(),
                [rule("payment_limit", "cap")],
                "{variant}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_context_imports() {
        let source = "use allowit::AllowitContext;\nuse allowit::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;\n    Ok(())\n}\n";
        assert!(plan_of_part(source).is_err());
        assert!(plan(source).unwrap().is_err());
        for duplicate in [
            "use allowit::{AllowitContext, AllowitContext};",
            "use allowit::{AllowitContext, prelude::AllowitContext};",
            "use allowit::AllowitContext;\nuse allowit::prelude::Address as AllowitContext;",
            "use allowit::AllowitContext;\nuse allowit::{self};\nuse allowit;",
            "use allowit::PAYMENT_LIMIT as Cap;\nconst Cap: &str = \"cap\";",
            "use allowit::AllowitContext;\nuse allowit::prelude::Result as AllowitContext;",
            "use allowit::AllowitContext;\nuse allowit::payment_limit as execute;",
        ] {
            let source = source.replace(
                "use allowit::AllowitContext;\nuse allowit::AllowitContext;",
                duplicate,
            );
            assert!(plan_of_part(&source).is_err(), "{source}");
        }
        // One import of each name, a glob beside it and imports as `_` compile.
        for single in [
            "use allowit::AllowitContext;",
            "use allowit::AllowitContext;\nuse allowit::prelude::*;",
            "use allowit::{AllowitContext, Address as _, AllowitError as _};",
        ] {
            let source = source.replace(
                "use allowit::AllowitContext;\nuse allowit::AllowitContext;",
                single,
            );
            assert_eq!(
                plan_of_part(&source).unwrap(),
                [rule("payment_limit", "cap")],
                "{source}"
            );
        }
    }

    #[test]
    fn rejects_unsigned_negation_of_zero() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let cap: u32 = ctx.params["cap"].ok();
    assert!(cap >= -0);
    Ok(())
}
"#;
        assert!(plan(source).unwrap().is_err());
        assert!(plan(&source.replace("u32", "i128")).unwrap().is_ok());
    }

    #[test]
    fn local_param_helper_can_take_hyphenated_text() {
        let source = r#"
use allowit::prelude::*;
fn param(label: &str) -> bool { label == "a-cap" }
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let _ = ctx;
    assert!(param("a-cap"));
    Ok(())
}
"#;
        assert!(plan(source).unwrap().is_err());
    }

    /// A source that keeps state of its own, or computes, has no plan.
    #[test]
    fn a_source_with_its_own_state_or_arithmetic_has_no_plan() {
        let refused = plan(STATEFUL).unwrap().unwrap_err();
        assert!(!refused.0.is_empty());
        let compare = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let cap: i128 = ctx.params[\"cap\"].ok();\n    if ctx.request.amount > cap {\n        return Err(AllowitError::PaymentLimitExceeded);\n    }\n    Ok(())\n}\n";
        assert!(plan_of_part(compare).is_err());
    }

    /// A source whose plan reads a param by a key that no values hold makes no wallet: neither
    /// a plan nor a program of its own.
    #[test]
    fn a_source_that_reads_an_unreadable_key_makes_no_wallet() {
        for key in ["a-cap", "\u{feff}cap", ""] {
            let source = format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    allowit::payment_limit(ctx, &ctx.params[{key:?}].ok())?;\n    Ok(())\n}}\n"
            );
            assert!(plan(&source).is_err(), "{key:?}");
            let named = format!(
                "use allowit::prelude::*;\nconst CAP: &str = {key:?};\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    let cap: i128 = ctx.params[CAP].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}}\n"
            );
            assert!(plan(&named).is_err(), "{key:?}");
        }
        let fine = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"].ok())?;\n    Ok(())\n}\n";
        assert!(matches!(plan(fine), Ok(Ok(_))));
        // A read that the plan does not reach is the compiled program's, as before: a constant
        // of `execute` that shadows the file's has no plan and is no error.
        let shadowed = "use allowit::prelude::*;\nconst CAP: &str = \"a-cap\";\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    const CAP: &str = \"cap\";\n    let cap: i128 = ctx.params[CAP].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(matches!(plan(shadowed), Ok(Err(_))));
        // The constant of `execute` holds before its statement too.
        let later = "use allowit::prelude::*;\nconst CAP: &str = \"a-cap\";\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let cap: i128 = ctx.params[CAP].ok();\n    const CAP: &str = \"cap\";\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(matches!(plan(later), Ok(Err(_))));
        // A read by a text is the same key in every scope: an item of `execute` or a macro
        // around it leaves it an error.
        let itemized = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let cap: i128 = ctx.params[\"a-cap\"].ok();\n    const LIMIT: &str = \"limit\";\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(
            plan(itemized)
                .unwrap_err()
                .to_string()
                .contains("\"a-cap\""),
            "{:?}",
            plan(itemized)
        );
        let in_macro = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    assert_eq!(ctx.params[\"a-cap\"], AllowitValue::Int(1));\n    Ok(())\n}\n";
        assert!(
            plan(in_macro)
                .unwrap_err()
                .to_string()
                .contains("\"a-cap\""),
            "{:?}",
            plan(in_macro)
        );
        // A shebang is no code.
        assert_eq!(
            unreadable_text_key("#! ctx.params[\"a-cap\"];\npub fn execute() {}\n"),
            None
        );
        assert_eq!(
            unreadable_text_key("#![doc = \"\"]\nfn f() { ctx.params[\"a-cap\"]; }\n"),
            Some("a-cap".to_owned())
        );
        // A text indexes a map, whatever names the map: the params behind another name, in
        // parentheses, after a call, and a text in a block of its own.
        for read in [
            "let held = &ctx.params; held[\"a-cap\"].ok()",
            "(&ctx.params)[\"a-cap\"].ok()",
            "params(ctx)[\"a-cap\"].ok()",
            "ctx.params[{ \"a-cap\" }].ok()",
            "ctx.params[{ (\"a-cap\") }].ok()",
            "list[0][\"a-cap\"]",
            "held()?[\"a-cap\"]",
            // A block is an expression where it is a value (at the start of a statement it ends
            // the statement), and a read by `param` or `index` takes the key as well.
            "_ = { &ctx.params }[\"a-cap\"].ok()",
            "let cap: i128 = { &ctx.params }[\"a-cap\"].ok()",
            "let cap: i128 = allowit::param(ctx, \"a-cap\")",
            "let cap = allowit::param::<i128>(ctx, (\"a-cap\"))",
            "let cap = allowit::param::<Vec<Address>>(ctx, \"a-cap\")",
            "ctx.params.index(\"a-cap\")",
            "Index::index(&ctx.params, \"a-cap\")",
        ] {
            assert_eq!(
                unreadable_text_key(&format!("fn f() {{ {read}; }}\n")),
                Some("a-cap".to_owned()),
                "{read}"
            );
        }
        // Brackets that index nothing are a list of texts, which is no key.
        for list in [
            "for name in [\"a-cap\"] {}",
            "let names = [\"a-cap\"];",
            "let names = vec![\"a-cap\"];",
            "if names == [\"a-cap\"] {}",
            "call(ctx, [\"a-cap\"]);",
            "return [\"a-cap\"];",
            "match [\"a-cap\"] { _ => {} }",
            "let cap = ctx.params[\"cap\"].ok();",
            "#[allow(unused)] [\"a-cap\"];",
            "#![allow(unused)] [\"a-cap\"];",
        ] {
            assert_eq!(
                unreadable_text_key(&format!("fn f() {{ {list} }}\n")),
                None,
                "{list}"
            );
        }
        for body in [
            "    let cap: i128 = (ctx).params[\"a-cap\"].ok();\n    assert!(ctx.request.amount <= cap);",
            "    assert!(matches!(ctx.params[\"a-cap\"], AllowitValue::Int(1) if true));",
            "    let cap: i128 = ctx.params[(\"a-cap\")].ok();\n    assert!(ctx.request.amount <= cap);",
            "    let cap: i128 = ctx.params[r\"a-cap\"].ok();\n    assert!(ctx.request.amount <= cap);",
        ] {
            let source = format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n{body}\n    Ok(())\n}}\n"
            );
            let refused = plan(&source);
            assert!(
                matches!(&refused, Err(error) if error.to_string().contains("\"a-cap\"")),
                "{body}: {refused:?}"
            );
        }
        // Other spellings of the read make no wallet either: Core's gate refuses the source, or
        // where it takes one, the key is found.
        for read in [
            "(ctx.params)[\"a-cap\"]",
            "(&ctx.params)[\"a-cap\"]",
            "(*ctx).params[\"a-cap\"]",
            "{ ctx }.params[\"a-cap\"]",
            "ctx.params[{ \"a-cap\" }]",
            "held[\"a-cap\"]",
        ] {
            let source = format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    let held = &ctx.params;\n    let cap: i128 = {read}.ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}}\n"
            );
            let refused = plan(&source).expect_err(read).to_string();
            assert!(
                onchain_part(&source).is_err() || refused.contains("\"a-cap\""),
                "{read}: {refused}"
            );
        }
    }

    /// A body that does not end with `Ok(())` does not compile, and has no plan; nor does one
    /// of more conditions than the program decodes.
    #[test]
    fn a_plan_ends_with_ok_and_holds_at_most_its_conditions() {
        let ends = |end: &str| {
            format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;\n{end}}}\n"
            )
        };
        assert!(plan_of_part(&ends("    Ok(())\n")).is_ok());
        assert!(plan_of_part(&ends("")).is_err());
        assert!(plan_of_part(&ends("    Ok(());\n")).is_err());
        // An assertion of one comparison is three conditions, the comparison and its two
        // sides: 21 of them are 63, 22 are 66.
        let compared = |count: usize| {
            let body = "    assert!(ctx.request.amount > 0);\n".repeat(count);
            format!(
                "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n{body}    Ok(())\n}}\n"
            )
        };
        assert!(plan_of_part(&compared(21)).is_ok());
        assert!(plan_of_part(&compared(22)).is_err());
    }

    /// Every form that a plan expresses, and those that it does not.
    #[test]
    fn the_forms_of_a_rule_a_read_and_an_assertion() {
        let source = |body: &str| {
            format!(
                "use allowit::prelude::*;\nconst SELLERS: &str = \"sellers\";\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n{body}\n    Ok(())\n}}\n"
            )
        };
        let steps = plan_of_part(&source(
            "    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;\n    allowit::destinations(ctx, &ctx.params[SELLERS].ok())?;\n    let left = allowit::call_limit(ctx, &ctx.params[\"calls\"])?;\n    let floor: i128 = ctx.params[\"floor\"].ok();\n    assert!(ctx.request.amount >= floor || (floor == 0 && ctx.request.min_out > -1), \"too small\");",
        ))
        .unwrap();
        assert_eq!(
            steps[..4],
            [
                rule("payment_limit", "payment_limit"),
                rule("destinations", "sellers"),
                rule("call_limit", "calls"),
                Step::Read {
                    ty: Type::I128,
                    key: "floor".into()
                },
            ]
        );
        assert_eq!(
            steps[4],
            Step::Assert(Cond::Or(
                Box::new(Cond::Compare(
                    ">=",
                    Box::new(Cond::Field("amount")),
                    param(Type::I128, "floor")
                )),
                Box::new(Cond::And(
                    Box::new(Cond::Compare(
                        "==",
                        param(Type::I128, "floor"),
                        Box::new(Cond::Int(0))
                    )),
                    Box::new(Cond::Compare(
                        ">",
                        Box::new(Cond::Field("min_out")),
                        Box::new(Cond::Int(-1))
                    )),
                )),
            ))
        );
        for body in [
            // Another value than a param, a key that is not fixed, another call.
            "    allowit::payment_limit(ctx, &AllowitValue::Int(5))?;",
            "    let key = \"cap\";\n    allowit::payment_limit(ctx, &ctx.params[key])?;",
            "    allowit::set_state(ctx, \"n\", 1)?;",
            "    allowit::payment_limit::<>(ctx, &ctx.params[\"cap\"])?;",
            // A branch on anything but the operation, and no rules for a transfer.
            "    if ctx.request.amount > 5 { return Err(AllowitError::PaymentLimitExceeded); }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;\n    match op { \"swap\" => {} _ => return Err(AllowitError::OperationNotAllowed) }",
            // Arithmetic, a rule's result, another type, a formatted message, another field.
            "    let a: i128 = ctx.params[\"a\"].ok();\n    assert!(a + 1 > 2);",
            "    let left = allowit::call_limit(ctx, &ctx.params[\"calls\"])?;\n    assert!(left > 0);",
            "    let a: bool = ctx.params[\"a\"].ok();",
            "    let a: i128 = ctx.params[\"a\"].ok();\n    assert!(a > 0, \"{}\", a);",
            "    assert!(ctx.request.gas_units > 0);",
            // A guarded arm, and an arm before the transfer's that is not a text.
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" if ctx.request.amount > 10 => return Err(AllowitError::OperationNotAllowed), \"transfer\" => {} _ => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { _ => return Err(AllowitError::OperationNotAllowed), }",
            // A `match` on a text without `_`, which does not compile, and arms that are not
            // texts or `_`, or whose value is not `()`.
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} #[cfg(any())] _ => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { #[cfg(any())] \"transfer\" => {} _ => return Err(AllowitError::OperationNotAllowed) }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} other => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} 1 => {} _ => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} _ => Ok(()) }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} \"swap\" => { 5 } _ => {} }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} _ => return 5 }",
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { \"transfer\" => {} _ => { return; } }",
            // A read shadowed by a rule's result, and a literal with a suffix or out of its type.
            "    let cap: i128 = ctx.params[\"cap\"].ok();
    let cap = allowit::payment_limit(ctx, &ctx.params[\"limit\"])?;
    assert!(cap >= 10);",
            "    let a: u32 = ctx.params[\"a\"].ok();
    assert!(a != 0_u32);",
            "    let a: u32 = ctx.params[\"a\"].ok();
    assert!(a < 5_000_000_000);",
            "    let a: u64 = ctx.params[\"a\"].ok();
    assert!(a > -1);",
            "    assert!(1 < 2);",
            // A key that the rules program does not read.
            "    allowit::payment_limit(ctx, &ctx.params[\"\u{feff}cap\"])?;",
            "    allowit::payment_limit(ctx, &ctx.params[\"a-cap\"])?;",
            // Integers of two types, which Rust does not compare.
            "    let floor: u64 = ctx.params[\"floor\"].ok();
    assert!(ctx.request.amount >= floor);",
            "    let a: u32 = ctx.params[\"a\"].ok();
    let b: u64 = ctx.params[\"b\"].ok();
    assert!(a < b);",
            "    #[allow(overflowing_literals)]
    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;",
            "    # [allow(overflowing_literals)]
    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;",
            // A rule's result bound by a subpattern, or under a raw name, ends the earlier read too.
            "    let cap: i128 = ctx.params[\"cap\"].ok();
    let left @ cap = allowit::payment_limit(ctx, &ctx.params[\"limit\"])?;
    assert!(cap >= 10);",
            "    let cap: i128 = ctx.params[\"cap\"].ok();
    let r#cap = allowit::payment_limit(ctx, &ctx.params[\"limit\"])?;
    assert!(cap >= 10);",
        ] {
            assert!(plan_of_part(&source(body)).is_err(), "{body}");
        }
        // An alternative that holds the transfer is its arm.
        let steps = plan_of_part(&source(
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;\n    match op { \"vote\" => { allowit::call_limit(ctx, &ctx.params[allowit::CALL_LIMIT])?; } \"transfer\" | \"swap\" => { allowit::tokens(ctx, &ctx.params[allowit::TOKENS])?; } _ => { return Err(AllowitError::OperationNotAllowed); } }",
        ))
        .unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[1], rule("tokens", "tokens"));
    }

    fn onchain(step: &Step) -> allowit_onchain::plan::Step {
        use allowit_onchain::plan as p;
        fn ty(ty: Type) -> p::Type {
            match ty {
                Type::I128 => p::Type::I128,
                Type::U64 => p::Type::U64,
                Type::U32 => p::Type::U32,
            }
        }
        fn cond(of: &Cond) -> p::Cond {
            let at = |list: &[&str], name: &str| {
                list.iter().position(|known| *known == name).unwrap() as u8
            };
            match of {
                Cond::Int(value) => p::Cond::Int(*value),
                Cond::Param(t, key) => p::Cond::Param(ty(*t), key.clone()),
                Cond::Field(field) => p::Cond::Field(at(&FIELDS, field)),
                Cond::Compare(op, l, r) => {
                    p::Cond::Compare(at(&COMPARISONS, op), Box::new(cond(l)), Box::new(cond(r)))
                }
                Cond::And(l, r) => p::Cond::And(Box::new(cond(l)), Box::new(cond(r))),
                Cond::Or(l, r) => p::Cond::Or(Box::new(cond(l)), Box::new(cond(r))),
            }
        }
        match step {
            Step::Rule { rule, key } => p::Step::Rule {
                rule: p::rule_index(rule).unwrap(),
                key: key.clone(),
            },
            Step::Read { ty: t, key } => p::Step::Read {
                ty: ty(*t),
                key: key.clone(),
            },
            Step::Assert(c) => p::Step::Assert(cond(c)),
        }
    }

    /// The rail's stored form of a plan is the on-chain binding's, byte for byte.
    #[test]
    fn the_stored_form_is_the_programs() {
        let steps = plan(PAPER).unwrap().unwrap();
        let ours = encode(&steps).unwrap();
        let theirs: Vec<_> = steps.iter().map(onchain).collect();
        assert_eq!(allowit_onchain::plan::encode(&theirs).unwrap(), ours);
        assert_eq!(allowit_onchain::plan::decode(&ours).unwrap(), theirs);
        assert_eq!(RULES, allowit_onchain::plan::RULES);
        assert_eq!(FIELDS, allowit_onchain::plan::FIELDS);
        assert_eq!(COMPARISONS, allowit_onchain::plan::COMPARISONS);
        let blob = values_blob(&steps, &[0, 0]).unwrap();
        assert_eq!(&blob[2..2 + ours.len()], &ours[..]);
        // The rail reads the stored form back as the program does.
        assert_eq!(stored_plan(&blob), Some(&ours[..]));
        assert_eq!(decode(&ours), Some(steps.clone()));
        assert_eq!(decode(&[&ours[..], &[0]].concat()), None);
        assert_eq!(decode(&ours[..ours.len() - 1]), None);
        assert_eq!(
            missing_keys(&steps, &["operations", "tokens", "allow_above"]),
            [
                "expires_at",
                "lifetime_spending_limit",
                "daily_spending_limit",
                "daily_volume_limit",
                "evidence_sellers",
                "report_limit",
                "deny_below"
            ]
        );
    }
    #[test]
    fn rejects_wrong_explicit_rule_argument_type() {
        let source = r#"use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params["cap"].ok::<u32>())?;
    Ok(())
}"#;
        assert!(plan_of_part(source).is_err());
    }

    #[test]
    fn refuses_unreadable_constant_inside_assert() {
        let source = r#"use allowit::prelude::*;
const CAP: &str = "a-cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert!(allowit::param::<bool>(ctx, CAP));
    Ok(())
}"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
    }

    #[test]
    fn rejects_ill_typed_key_constant() {
        let source = r#"use allowit::prelude::*;
const CAP: u32 = "cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[CAP].ok())?;
    Ok(())
}"#;
        assert!(plan(source).unwrap().is_err());
        let valid = source.replace("CAP: u32", "CAP: &'static str");
        assert!(plan(&valid).unwrap().is_ok());
    }

    #[test]
    fn refuses_unreadable_constant_inside_matches() {
        let source = r#"use allowit::prelude::*;
const CAP: &str = "a-cap";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert!(matches!(allowit::param::<bool>(ctx, CAP), true));
    Ok(())
}"#;
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        let guard = source.replace(
            "allowit::param::<bool>(ctx, CAP), true",
            "true, true if allowit::param::<bool>(ctx, CAP)",
        );
        assert!(plan(&guard).unwrap_err().message.contains("\"a-cap\""));
    }

    #[test]
    fn local_index_helper_can_take_hyphenated_text() {
        let source = r#"use allowit::prelude::*;
fn index(label: &str) -> bool { label == "a-cap" }
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let _ = ctx;
    assert!(index("a-cap"));
    Ok(())
}"#;
        assert!(plan(source).unwrap().is_err());
    }

    #[test]
    fn rejects_unimported_execute_context() {
        let source = "pub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;\n    Ok(())\n}\n";
        assert!(plan_of_part(source).is_err());
        assert!(plan(source).unwrap().is_err());
        let signature = "pub fn execute(ctx: &AllowitContext) -> allowit::Result {";
        // Types that no import brings into scope, or that another import names.
        for unresolved in [
            "use allowit::AllowitError;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> Result {",
            "use allowit::values::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::values::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\nuse other::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\nuse other::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\nuse allowit::AllowitRequest as AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "pub fn execute(ctx: &allowit::values::AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result<u8> {",
            "use allowit::prelude::*;\npub fn execute(ctx: &mut AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\npub fn execute(ctx: AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) {",
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext, _: u8) -> allowit::Result {",
            "use allowit::prelude::*;\npub fn execute<T>(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::prelude::*;\npub async fn execute(ctx: &AllowitContext) -> allowit::Result {",
        ] {
            let variant = source.replace(signature, unresolved);
            assert!(plan_of_part(&variant).is_err(), "{variant}");
        }
        // Each import that brings the types into scope, and their paths in the binding.
        for resolved in [
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::*;\npub fn execute(ctx: &AllowitContext) -> Result {",
            "use allowit::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
            "use allowit::{prelude::{AllowitContext as Context, Result}};\npub fn execute(ctx: &Context) -> Result<()> {",
            "pub fn execute(ctx: &allowit::AllowitContext) -> allowit::prelude::Result {",
            "pub fn execute(ctx: &::allowit::prelude::AllowitContext) -> ::allowit::Result<()> {",
            "use allowit::prelude::*;\nuse other::Thing;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {",
        ] {
            let variant = source.replace(signature, resolved);
            assert_eq!(
                plan_of_part(&variant).unwrap(),
                [rule("payment_limit", "cap")],
                "{variant}"
            );
        }
    }

    #[test]
    fn refuses_unreadable_key_bound_from_repeat_array() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let [key] = [\"a-cap\"; 1];\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        assert!(plan(source).unwrap_err().message.contains("\"a-cap\""));
        let bound = "let [key] = [\"a-cap\"; 1];";
        for variant in [
            "let [_, key, ..] = [\"a-cap\"; 4];",
            "let [_, rest @ ..] = [\"a-cap\"; 3]; let [_, key] = rest;",
            "let [[key]] = [[\"a-cap\"; 1]; 1];",
            "const KEYS: [&str; 2] = [\"a-cap\"; 2]; let [key, _] = KEYS;",
        ] {
            let variant = source.replace(bound, variant);
            let refusal = plan(&variant).unwrap_err().message;
            assert!(refusal.contains("\"a-cap\""), "{variant}: {refusal}");
        }
        let looped = source.replace(
            "    let [key] = [\"a-cap\"; 1];\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n",
            "    for key in [\"a-cap\"; 1000] { let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); }\n",
        );
        assert!(plan(&looped).unwrap_err().message.contains("\"a-cap\""));
        // A pattern of another length binds nothing (and does not compile). An index into the
        // array, which Core's gate takes in no source, is followed too, within its length.
        assert!(plan(&source.replace(bound, "let [key, _] = [\"a-cap\"; 1];")).is_ok());
        let indexed = |at: &str| {
            unreadable_named_param_key(
                &source.replace(bound, &format!("let key = [\"a-cap\"; 3][{at}];")),
            )
        };
        assert_eq!(indexed("2").as_deref(), Some("a-cap"));
        assert_eq!(indexed("3"), None);
        assert!(plan(&source.replace(bound, "let [key] = [\"cap\"; 1];")).is_ok());
    }

    #[test]
    fn allows_array_statement_after_if_block() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    if ctx.request.amount == 0 { return Ok(()); } [\"a-cap\"];\n    Ok(())\n}\n";
        // The `if` ends its statement: the brackets are an array of a statement of their own.
        let planned = plan(source);
        assert!(matches!(planned, Ok(Err(_))), "{planned:?}");
        for block in [
            "match ctx.request.amount { _ => {} } [\"a-cap\"];",
            "{ } [\"a-cap\"];",
            "unsafe { } [\"a-cap\"];",
            "if ctx.request.amount == 0 { } else { } [\"a-cap\"];",
        ] {
            let variant = source.replace(
                "if ctx.request.amount == 0 { return Ok(()); } [\"a-cap\"];",
                block,
            );
            assert_eq!(unreadable_text_key(&variant), None, "{variant}");
        }
        // Where the block is a value, the brackets index it, as do brackets after a block
        // inside a macro, whose syntax is its own.
        for read in [
            "let cap: i128 = { &ctx.params }[\"a-cap\"].ok();",
            "let cap: i128 = if true { &ctx.params } else { &ctx.params }[\"a-cap\"].ok();",
            "let cap = (if true { &ctx.params } else { &ctx.params }[\"a-cap\"]);",
            "other! { { &ctx.params } [\"a-cap\"] };",
        ] {
            let variant = source.replace(
                "if ctx.request.amount == 0 { return Ok(()); } [\"a-cap\"];",
                read,
            );
            assert_eq!(
                unreadable_text_key(&variant).as_deref(),
                Some("a-cap"),
                "{variant}"
            );
            assert!(plan(&variant).is_err(), "{variant}");
        }
    }

    #[test]
    fn refuses_unreadable_key_from_constant_repeat_length() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let [key] = [\"a-cap\"; 1 + 0];\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        let refusal = plan(source).unwrap_err().message;
        assert!(refusal.contains("\"a-cap\""), "{refusal}");
        // A length that a constant or a call fixes is the one that the pattern takes.
        for bound in [
            "const N: usize = 1;\n    let [key] = [\"a-cap\"; N];",
            "let [key] = [\"a-cap\"; len()];",
            "let [key, ..] = [\"a-cap\"; 2 * 3];",
            "let [_, rest @ ..] = [\"a-cap\"; N]; let [key, ..] = rest;",
            "let key = [\"a-cap\"; N][4];",
            "let key = [\"a-cap\"; (4 - 1) % 2][0];",
        ] {
            let variant = source.replace("let [key] = [\"a-cap\"; 1 + 0];", bound);
            assert_eq!(
                unreadable_named_param_key(&variant).as_deref(),
                Some("a-cap"),
                "{variant}"
            );
        }
        // A length that literals fix still binds nothing in a pattern of another length.
        for unbound in [
            "let [key] = [\"a-cap\"; 1 + 1];",
            "let key = [\"a-cap\"; 2 - 1][1];",
        ] {
            let variant = source.replace("let [key] = [\"a-cap\"; 1 + 0];", unbound);
            assert_eq!(unreadable_named_param_key(&variant), None, "{variant}");
        }
    }

    #[test]
    fn refuses_unreadable_key_in_loop_over_33_items() {
        let items = vec!["\"a-cap\""; 33].join(", ");
        let source = format!(
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    for key in [{items}] {{ let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); }}\n    Ok(())\n}}\n"
        );
        let refusal = plan(&source).unwrap_err().message;
        assert!(refusal.contains("\"a-cap\""), "{refusal}");
        // Readable keys and one unreadable key among many items of distinct kinds.
        let many: Vec<String> = (0..40)
            .map(|at| {
                let key = if at == 37 {
                    "a-cap".to_string()
                } else {
                    format!("cap{at}")
                };
                let variant = if at % 2 == 0 { "Left" } else { "Right" };
                format!("(\"{key}\", {variant}(\"x{at}\"), \"y{at}\")")
            })
            .collect();
        let tuples = source.replace(
            &format!("for key in [{items}] {{"),
            &format!("for (key, _, _) in [{}] {{", many.join(", ")),
        );
        assert_eq!(
            unreadable_named_param_key(&tuples).as_deref(),
            Some("a-cap"),
            "{tuples}"
        );
        // More than 32 kinds of items: merged part by part, the unreadable key still shows.
        let kinds: Vec<String> = (0..40)
            .map(|at| {
                let parts: Vec<String> = (0..6)
                    .map(|bit| {
                        if (at >> bit) & 1 == 1 {
                            "\"no-key\"".into()
                        } else {
                            format!("\"k{bit}\"")
                        }
                    })
                    .collect();
                let key = if at == 39 { "a-cap" } else { "cap" };
                format!("(\"{key}\", {})", parts.join(", "))
            })
            .collect();
        let merged = source.replace(
            &format!("for key in [{items}] {{"),
            &format!("for (key, ..) in [{}] {{", kinds.join(", ")),
        );
        assert_eq!(
            unreadable_named_param_key(&merged).as_deref(),
            Some("a-cap"),
            "{merged}"
        );
        // Readable keys only, however many, hold no refusal.
        let readable = source.replace(
            &format!("for key in [{items}] {{"),
            &format!(
                "for key in [{}] {{",
                (0..40)
                    .map(|at| format!("\"cap{at}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        assert_eq!(unreadable_named_param_key(&readable), None);
    }

    #[test]
    fn allows_readable_key_returned_by_helper() {
        let source = "use allowit::prelude::*;\nfn key_pair(input: &str) -> (&str, &str) {\n    (\"cap\", input)\n}\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let cap: i128 = ctx.params[key_pair(\"a-cap\").0].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        // Outside the plan grammar (a local function), so the wallet takes a program of its own.
        let planned = plan(source);
        assert!(matches!(planned, Ok(Err(_))), "{planned:?}");
        // A function of any name, and an associated function, holds what it returns.
        for call in ["Pair(\"a-cap\").0", "Keys::pair(\"a-cap\").0"] {
            let variant = source
                .replace("fn key_pair(", "fn Pair(")
                .replace("key_pair(\"a-cap\").0", call);
            assert_eq!(unreadable_named_param_key(&variant), None, "{variant}");
        }
        // A tuple struct or variant holds its arguments, whatever its name's case.
        for constructed in [
            "struct key_pair<'a>(&'a str, &'a str);",
            "enum Keys<'a> { key_pair(&'a str, &'a str) }",
        ] {
            let variant = source
                .replace(
                    "fn key_pair(input: &str) -> (&str, &str) {\n    (\"cap\", input)\n}",
                    constructed,
                )
                .replace("key_pair(\"a-cap\").0", "key_pair(\"a-cap\", \"cap\").0");
            assert_eq!(
                unreadable_named_param_key(&variant).as_deref(),
                Some("a-cap"),
                "{variant}"
            );
        }
    }

    #[test]
    fn rejects_suffixed_string_key() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"u32])?;\n    Ok(())\n}\n";
        let planned = plan(source).unwrap();
        assert_eq!(
            planned,
            Err(PlanRefusal(
                "the on-chain part has a suffixed literal".to_owned()
            ))
        );
        // A suffix on a byte text, a character or a text inside a macro, and on a constant.
        for variant in [
            source.replace("\"cap\"u32", "\"cap\"_x"),
            source.replace(
                "allowit::payment_limit(ctx, &ctx.params[\"cap\"u32])?;",
                "let cap: i128 = ctx.params[\"cap\"].ok();\n    assert!(ctx.request.amount <= cap, \"{}\", 'c'u8);",
            ),
            source.replace(
                "allowit::payment_limit(ctx, &ctx.params[\"cap\"u32])?;",
                "let cap: i128 = ctx.params[\"cap\"].ok();\n    assert!(ctx.request.amount <= cap || b\"x\"s == b\"x\");",
            ),
            format!(
                "const CAP: &str = \"cap\"suffix;\n{}",
                source.replace("\"cap\"u32", "CAP")
            ),
        ] {
            // Core's gate refuses some of them (it reads `_x` as a name); none has a plan.
            assert!(!has_plan(&variant), "{variant}");
        }
        // The same source without the suffix keeps its plan.
        assert!(has_plan(&source.replace("\"cap\"u32", "\"cap\"")));
    }

    #[test]
    fn refuses_unreadable_key_bound_in_matches_guard() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    assert!(matches!(Some(\"a-cap\"), Some(key) if allowit::param::<bool>(ctx, key)));\n    Ok(())\n}\n";
        // Core's gate refuses this exact source: it takes no name that a pattern in a macro
        // binds as declared.
        assert!(plan(source).is_err());
        // Where the file declares the name before, the gate takes it, and the guard's name is
        // the pattern's, bound to the matched value.
        let source = source.replace(
            "    assert!(matches!",
            "    let key = \"cap\";\n    allowit::payment_limit(ctx, &ctx.params[key])?;\n    assert!(matches!",
        );
        let refusal = plan(&source).unwrap_err().message;
        assert!(refusal.contains("\"a-cap\""), "{refusal}");
        // A readable key bound there makes a wallet (with a program of its own: the guard has
        // no plan).
        assert!(matches!(plan(&source.replace("a-cap", "cap")), Ok(Err(_))));
    }

    /// A source that reads `ctx.params[key]` as the payment limit, with `key` bound by `binding`
    /// and `outside` before `execute`.
    fn read_by_key(outside: &str, binding: &str) -> String {
        format!(
            "use allowit::prelude::*;\n{outside}pub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    {binding}\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}}\n"
        )
    }

    fn refused_for(source: &str, key: &str) -> bool {
        named_param_key(source) == Some(NamedKey::Unreadable(key.to_owned()))
            && matches!(plan(source), Err(error) if error.message.contains(&format!("\"{key}\"")))
    }

    #[test]
    fn refuses_unreadable_key_bound_by_alternative_pattern() {
        let source = read_by_key(
            "",
            "let key = match (0, \"a-cap\") { (0, key) | (1, key) => key, _ => \"cap\" };",
        );
        assert!(refused_for(&source, "a-cap"), "{source}");
        // Either alternative may be the one that binds the name.
        for binding in [
            "let key = match (0, \"a-cap\", \"cap\") { (0, key, _) | (1, _, key) => key, _ => \"cap\" };",
            "let key = match (0, \"cap\", \"a-cap\") { (0, key, _) | (1, _, key) => key, _ => \"cap\" };",
            "let key = match Some(\"a-cap\") { None | Some(_) if false => \"cap\", Some(key) | Some(key) => key };",
            "let (Ok(key) | Err(key)) = Ok::<&str, &str>(\"a-cap\");",
        ] {
            let source = read_by_key("", binding);
            assert_eq!(
                named_param_key(&source),
                Some(NamedKey::Unreadable("a-cap".to_owned())),
                "{source}"
            );
        }
        // Readable keys in every alternative are no refusal.
        let readable = read_by_key(
            "",
            "let key = match (0, \"cap\") { (0, key) | (1, key) => key, _ => \"cap\" };",
        );
        assert_eq!(named_param_key(&readable), None);
    }

    #[test]
    fn refuses_unreadable_key_from_if_let_initializer() {
        let source = read_by_key(
            "const KEY: &str = \"a-cap\";\n",
            "let key = if let Some(inner) = Some(KEY) { const KEY: &str = \"cap\"; inner } else { \"cap\" };",
        );
        // The initializer is outside the `then` block: its `KEY` is the outer constant.
        assert!(refused_for(&source, "a-cap"), "{source}");
        // Inside the block, the block's constant hides the outer one.
        let inside = read_by_key(
            "const KEY: &str = \"a-cap\";\n",
            "let key = if let Some(_) = Some(KEY) { const KEY: &str = \"cap\"; KEY } else { \"cap\" };",
        );
        assert_eq!(named_param_key(&inside), None, "{inside}");
        let swapped = read_by_key(
            "const KEY: &str = \"cap\";\n",
            "let key = if let Some(_) = Some(KEY) { const KEY: &str = \"a-cap\"; KEY } else { \"cap\" };",
        );
        assert!(refused_for(&swapped, "a-cap"), "{swapped}");
    }

    #[test]
    fn refuses_unreadable_key_from_second_variant() {
        let source = read_by_key(
            "",
            "let item = if ctx.request.amount == 0 { Ok(\"a-cap\") } else { Err(\"b-cap\") };\n    let key = match item { Ok(_) => \"cap\", Err(key) => key };",
        );
        assert!(refused_for(&source, "b-cap"), "{source}");
        // Either variant is followed, also through a match and in a loop.
        let first = read_by_key(
            "",
            "let item = if ctx.request.amount == 0 { Ok(\"a-cap\") } else { Err(\"b-cap\") };\n    let key = match item { Ok(key) => key, Err(_) => \"cap\" };",
        );
        assert_eq!(
            named_param_key(&first),
            Some(NamedKey::Unreadable("a-cap".to_owned()))
        );
        let third = read_by_key(
            "",
            "let item = match ctx.request.amount { 0 => Err(\"b-cap\"), 1 => Ok(\"a-cap\"), _ => Err(\"cap\") };\n    let key = match item { Ok(_) => \"cap\", Err(key) => key };",
        );
        assert_eq!(
            named_param_key(&third),
            Some(NamedKey::Unreadable("b-cap".to_owned()))
        );
        let lists = read_by_key(
            "",
            "let item = if ctx.request.amount == 0 { (\"a-cap\",) } else { (\"cap\", \"b-cap\") };\n    let key = match item { (_, key) => key, _ => \"cap\" };",
        );
        assert_eq!(
            named_param_key(&lists),
            Some(NamedKey::Unreadable("b-cap".to_owned()))
        );
        let looped = read_by_key(
            "",
            "let key = \"cap\";\n    for item in if ctx.request.amount == 0 { [Ok(\"a-cap\")] } else { [Err(\"b-cap\")] } { let k = match item { Ok(_) => \"cap\", Err(k) => k }; let _: i128 = ctx.params[k].ok(); }",
        );
        assert_eq!(
            named_param_key(&looped),
            Some(NamedKey::Unreadable("b-cap".to_owned()))
        );
        let lengths = read_by_key(
            "",
            "let key = \"cap\";\n    for item in if ctx.request.amount == 0 { [\"a-cap\"] } else { [\"cap\", \"b-cap\"] } { let _: i128 = ctx.params[item].ok(); }",
        );
        assert!(
            matches!(named_param_key(&lengths), Some(NamedKey::Unreadable(_))),
            "{lengths}"
        );
        // A variant that holds only readable keys is no refusal.
        let readable = read_by_key(
            "",
            "let item = if ctx.request.amount == 0 { Ok(\"a-cap\") } else { Err(\"b_cap\") };\n    let key = match item { Ok(_) => \"cap\", Err(key) => key };",
        );
        assert_eq!(named_param_key(&readable), None);
    }

    #[test]
    fn refuses_unreadable_key_at_end_of_512_item_loop() {
        let mut items = vec!["\"cap\""; 511];
        items.push("\"a-cap\"");
        let source = format!(
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    for key in [{}] {{ let cap: i128 = ctx.params[key].ok(); assert!(ctx.request.amount <= cap); }}\n    Ok(())\n}}\n",
            items.join(", ")
        );
        assert!(plan(&source).is_err(), "{source}");
        assert_eq!(named_param_key(&source), Some(NamedKey::Unchecked));
        // Within the bound, the last item is followed to its text.
        let short = source.replace(&"\"cap\", ".repeat(400), "");
        assert_eq!(
            named_param_key(&short),
            Some(NamedKey::Unreadable("a-cap".to_owned()))
        );
        assert!(plan(&short).unwrap_err().message.contains("\"a-cap\""));
        // A long array of readable keys past the bound makes no wallet either: the check
        // cannot tell what its last items hold.
        let readable = source.replace("\"a-cap\"", "\"cap\"");
        assert_eq!(named_param_key(&readable), Some(NamedKey::Unchecked));
        // A long array that no read takes a key from is no refusal.
        let unused = format!(
            "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n    let _names = [{}];\n    Ok(())\n}}\n",
            items.join(", ")
        );
        assert_eq!(named_param_key(&unused), None);
    }

    #[test]
    fn refuses_unreadable_key_initialized_after_declaration() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key: &str;
    key = "a-cap";
    let cap: i128 = ctx.params[key].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}
"#;
        let refused = |source: &str| matches!(plan(source), Err(error) if error.message.contains("\"a-cap\""));
        assert!(refused(source));
        for initialized in [
            // Either branch may initialize it, also by destructuring.
            "let key: &str;\n    if ctx.request.amount > 1 { key = \"cap\"; } else { key = \"a-cap\"; }",
            "let key;\n    match ctx.request.amount { 0 => key = \"a-cap\", _ => key = \"cap\" }",
            "let (key, other);\n    (key, other) = (\"a-cap\", 1);",
            "let key;\n    [_, key] = [\"cap\", \"a-cap\"];",
            "let key;\n    let _ = { key = \"a-cap\"; 1 };",
            "let key;\n    assert!({ key = \"a-cap\"; true });",
            // A block's own binding, initialized inside it, is its value.
            "let key = { let inner; inner = \"a-cap\"; inner };",
            "let key = { let inner; if ctx.request.amount > 1 { inner = \"cap\"; } else { inner = \"a-cap\"; } inner };",
            "let key = { let inner; let text = \"a-cap\"; inner = text; inner };",
            "let key = { let (inner, _); (inner, _) = (\"a-cap\", 1); inner };",
        ] {
            let source = source.replace("let key: &str;\n    key = \"a-cap\";", initialized);
            assert!(refused(&source), "{initialized}");
        }
        // A value named by a binding inside a nested scope of a block is not followed: such a
        // read makes no wallet either.
        let nested = source.replace(
            "let key: &str;\n    key = \"a-cap\";",
            "let key = { let inner; if ctx.request.amount > 1 { let text = \"cap\"; inner = text; } else { inner = \"b\"; } inner };",
        );
        assert!(matches!(plan(&nested), Err(error) if error.message.contains("cannot follow")));
        // Readable keys, an inner binding of the same name and a `mut` binding are no refusal.
        for initialized in [
            "let key: &str;\n    key = \"cap\";",
            "let key;\n    { let mut key = \"\"; key = \"a-cap\"; let _ = key; }\n    key = \"cap\";",
            "let key = { let inner; inner = \"cap\"; { let mut inner = \"\"; inner = \"a-cap\"; let _ = inner; } inner };",
        ] {
            let source = source.replace("let key: &str;\n    key = \"a-cap\";", initialized);
            assert!(
                !matches!(plan(&source), Err(error) if error.message.contains("\"a-cap\"")),
                "{initialized}"
            );
        }
    }

    #[test]
    fn rejects_address_move_in_discarded_operation_arm() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op { "transfer" => {}, _ => { assert!(ctx.request.token_out == Some(ctx.request.token_in)); } }
    Ok(())
}
"#;
        assert!(plan(source).unwrap().is_err());
        // A local address moves into `Some` once.
        let local = source.replace(
            "assert!(ctx.request.token_out == Some(ctx.request.token_in));",
            "let output: Address = ctx.params[\"out\"].ok(); assert!(ctx.request.token_out == Some(output));",
        );
        assert_eq!(
            plan(&local).unwrap().unwrap(),
            [rule("operations", "operations")]
        );
        for twice in [
            "assert!(ctx.request.token_out == Some(output)); assert!(ctx.request.token_out != Some(output));",
            "assert!(Some(output) == Some(output));",
            "assert!(ctx.request.token_out == Some(output) || output == ctx.request.asset);",
            "match op { \"transfer\" => {}, _ => { assert!(ctx.request.token_out == Some(output)); } } assert!(output == ctx.request.asset);",
        ] {
            let source = local.replace("assert!(ctx.request.token_out == Some(output));", twice);
            assert!(plan(&source).unwrap().is_err(), "{twice}");
        }
        // A new binding of the name holds a new address.
        let rebound = local.replace(
            "assert!(ctx.request.token_out == Some(output));",
            "assert!(ctx.request.token_out == Some(output)); let output: Address = ctx.params[\"out\"].ok(); assert!(output == ctx.request.asset);",
        );
        assert!(plan(&rebound).unwrap().is_ok());
    }

    #[test]
    fn rejects_outer_address_moved_in_nested_arm_before_shadowing() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op {
        "transfer" => {},
        _ => {
            let output: Address = ctx.params["out"].ok();
            match op {
                "transfer" => {},
                _ => {
                    assert!(ctx.request.token_out == Some(output));
                    let output: Address = ctx.params["other"].ok();
                    assert!(output == ctx.request.asset);
                }
            }
            assert!(output == ctx.request.asset);
        }
    }
    Ok(())
}
"#;
        assert!(plan(source).unwrap().is_err());
        // An inner arm's own binding moved there leaves the outer binding of the name unmoved.
        let inner = source.replace(
            "assert!(ctx.request.token_out == Some(output));\n                    let output: Address = ctx.params[\"other\"].ok();\n                    assert!(output == ctx.request.asset);",
            "let output: Address = ctx.params[\"other\"].ok();\n                    assert!(ctx.request.token_out == Some(output));",
        );
        assert_ne!(inner, source);
        assert_eq!(
            plan(&inner).unwrap().unwrap(),
            [rule("operations", "operations")]
        );
        // The outer binding moved in a nested arm is moved after it, without a shadowing too.
        let unshadowed = source.replace(
            "\n                    let output: Address = ctx.params[\"other\"].ok();\n                    assert!(output == ctx.request.asset);",
            "",
        );
        assert_ne!(unshadowed, source);
        assert!(plan(&unshadowed).unwrap().is_err());
    }

    #[test]
    fn current_rules_wallet_keeps_plan_when_moving_arm_returns() {
        // A wallet of the current rules deployment pays with the plan of the current
        // translator: an address that only an arm returning from `execute` moved stays usable
        // after the `match`, as Rust takes it.
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;
    match op {
        "transfer" => {},
        _ => {
            let output: Address = ctx.params["out"].ok();
            match op {
                "transfer" => {},
                _ => {
                    assert!(ctx.request.token_out == Some(output));
                    return Ok(());
                }
            }
            assert!(output == ctx.request.asset);
        }
    }
    Ok(())
}
"#;
        assert_eq!(
            plan(source).unwrap().unwrap(),
            [rule("operations", "operations")]
        );
        // A nested `match` whose every arm returns makes its arm return too.
        let nested = source.replace(
            "return Ok(());",
            "match op { \"transfer\" => { return Ok(()); } _ => { return Ok(()); } }",
        );
        assert_ne!(nested, source);
        assert_eq!(
            plan(&nested).unwrap().unwrap(),
            [rule("operations", "operations")]
        );
        // An arm that may go on keeps its move: the later use does not compile.
        let goes_on = source.replace(
            "return Ok(());",
            "match op { \"transfer\" => { return Ok(()); } _ => {} }",
        );
        assert!(plan(&goes_on).unwrap().is_err());
        let falls_through = source.replace("\n                    return Ok(());", "");
        assert_ne!(falls_through, source);
        assert!(plan(&falls_through).unwrap().is_err());
        // The returning arm's own uses after its move still do not compile.
        let used_in_arm = source.replace(
            "return Ok(());",
            "assert!(output == ctx.request.asset);\n                    return Ok(());",
        );
        assert!(plan(&used_in_arm).unwrap().is_err());
    }

    #[test]
    fn rejects_none_as_integer_binding() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let None: i128 = ctx.params[\"cap\"].ok();\n    Ok(())\n}\n";
        assert!(plan(source).unwrap().is_err());
        // Core's portable gate already refuses a `let` of a tuple variant, as a use of its
        // constructor as a value; the translator refuses it too, for any part it reads.
        for variant in ["Some", "Ok", "Err"] {
            let variant = source.replace("let None", &format!("let {variant}"));
            assert!(!matches!(plan(&variant), Ok(Ok(_))), "{variant}");
            assert!(plan_of_part(&variant).is_err(), "{variant}");
        }
        let bound = source.replace("let None", "let none");
        assert_eq!(
            plan(&bound).unwrap().unwrap(),
            [Step::Read {
                ty: Type::I128,
                key: "cap".to_owned()
            }]
        );
    }

    #[test]
    fn refuses_unreadable_key_at_constant_array_index() {
        let source = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    let key = [\"a-cap\"; 1][0 + 0];\n    let cap: i128 = ctx.params[key].ok();\n    assert!(ctx.request.amount <= cap);\n    Ok(())\n}\n";
        // Core's portable gate already refuses an index other than `ctx.params[key]`; the check
        // of named keys follows one for any part it reads.
        assert!(plan(source).is_err());
        assert_eq!(unreadable_named_param_key(source).as_deref(), Some("a-cap"));
        // An index that literals do not fix may select any item.
        for bound in [
            "let key = [\"cap\", \"a-cap\"][(2 - 1) * 1];",
            "const AT: usize = 0;\n    let key = [\"a-cap\"; 2][AT];",
            "let key = [\"cap\", \"a-cap\"][ctx.request.amount as usize];",
            "let keys = [\"cap\", \"a-cap\"]; let key = keys[at()];",
        ] {
            let variant = source.replace("let key = [\"a-cap\"; 1][0 + 0];", bound);
            assert_eq!(
                unreadable_named_param_key(&variant).as_deref(),
                Some("a-cap"),
                "{variant}"
            );
        }
        let readable = source.replace(
            "let key = [\"a-cap\"; 1][0 + 0];",
            "let key = [\"cap\", \"a-cap\"][1 - 1];",
        );
        assert_eq!(unreadable_named_param_key(&readable), None);
    }

    #[test]
    fn plans_comparison_with_i128_minimum() {
        let source = r#"
use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert!(ctx.request.amount > -170141183460469231731687303715884105728);
    Ok(())
}
"#;
        assert_eq!(
            plan(source).unwrap().unwrap(),
            [Step::Assert(Cond::Compare(
                ">",
                Box::new(Cond::Field("amount")),
                Box::new(Cond::Int(i128::MIN))
            ))]
        );
        let below = source.replace("105728", "105729");
        assert!(plan(&below).unwrap().is_err());
    }

    /// A source without a plan gives the integer reads that its program compiles: by a text, a
    /// constant of the source and a constant of `allowit`, in any block; reads of other types
    /// are no typed reads.
    #[test]
    fn a_source_without_a_plan_gives_its_typed_reads() {
        let source = "use allowit::prelude::*;
const RETRIES: &str = \"retries\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let retries: u32 = ctx.params[RETRIES].ok();
    let limit: i128 = ctx.params[allowit::PAYMENT_LIMIT].ok();
    if retries + 1 > 2 {
        let window: u64 = ctx.params[\"window\"].ok();
        assert!(window > 0);
    }
    let note: bool = ctx.params[\"note\"].ok();
    assert!(limit > 0 && note);
    Ok(())
}
";
        assert!(!has_plan(source));
        assert_eq!(
            typed_reads(source).unwrap(),
            [
                (Type::U32, "retries".to_owned()),
                (Type::I128, "payment_limit".to_owned()),
                (Type::U64, "window".to_owned()),
            ]
        );
        // Parentheses and a block around the parts of a read that the source gate takes are the
        // same read, as Rust compiles it.
        for (read, ty, key) in [
            ("let a: u32 = ctx.params[(\"a\")].ok();", Type::U32, "a"),
            ("let a: u32 = ctx.params[{ \"a\" }].ok();", Type::U32, "a"),
            (
                "let a: u64 = ctx.params[(RETRIES)].ok();",
                Type::U64,
                "retries",
            ),
            ("let a: (u64) = (ctx.params[\"a\"]).ok();", Type::U64, "a"),
            ("let a: u32 = (ctx.params[\"a\"].ok());", Type::U32, "a"),
        ] {
            let source = format!(
                "use allowit::prelude::*;
const RETRIES: &str = \"retries\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {{
    {read}
    assert!(a + 1 > 2);
    Ok(())
}}
"
            );
            assert_eq!(
                typed_reads(&source).unwrap(),
                [(ty, key.to_owned())],
                "{read}"
            );
        }
        // A source with a plan gives the reads of its plan.
        assert_eq!(
            typed_reads(PAPER).unwrap(),
            [
                (Type::U32, "deny_below".to_owned()),
                (Type::U32, "allow_above".to_owned()),
            ]
        );
    }

    /// A read whose type the source does not name is an unnamed read, wherever it stands; a
    /// binding of an integer type names it, one of another type that `ok` reads is no integer
    /// read, and a canonical rule takes the value itself.
    #[test]
    fn a_source_without_a_plan_gives_its_unnamed_reads() {
        let source = "use allowit::prelude::*;
fn helper(floor: u64) -> bool {
    floor > 0
}
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retries = ctx.params[\"retries\"].ok();
    let checked: u32 = retries;
    let window: u64 = ctx.params[\"window\"].ok();
    let note: bool = ctx.params[\"note\"].ok();
    let text: String = ctx.params[\"text\"].ok();
    let alias: _ = ctx.params[\"alias\"].ok();
    assert!(checked + 1 > 3 && window > 0 && note && helper(ctx.params[\"floor\"].ok()));
    Ok(())
}
";
        assert!(!has_plan(source));
        assert_eq!(
            typed_reads(source).unwrap(),
            [(Type::U64, "window".to_owned())]
        );
        assert_eq!(
            unnamed_reads(source).unwrap(),
            ["retries", "alias", "floor"].map(str::to_owned)
        );
        assert!(unnamed_reads(PAPER).unwrap().is_empty());
    }

    /// `allowit::param` reads a param as the type of its binding or of its type argument, as
    /// `ok` does; without either, Rust infers the type.
    #[test]
    fn param_helper_reads_are_typed_or_unnamed_reads() {
        let source = "use allowit::prelude::*;
const WINDOW: &str = \"window\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let retries: u32 = allowit::param(ctx, \"retries\");
    let window = allowit::param::<u64>(ctx, WINDOW);
    let limit: i128 = allowit::param(ctx, allowit::PAYMENT_LIMIT);
    let note: bool = allowit::param(ctx, \"note\");
    let text = allowit::param::<String>(ctx, \"text\");
    let floor = allowit::param(ctx, \"floor\");
    let checked: u32 = floor;
    assert!(retries + 1 > 3 && window > 0 && limit > 0 && note && checked > 0);
    let _ = text;
    Ok(())
}
";
        assert!(!has_plan(source));
        assert_eq!(
            typed_reads(source).unwrap(),
            [
                (Type::U32, "retries".to_owned()),
                (Type::U64, "window".to_owned()),
                (Type::I128, "payment_limit".to_owned()),
            ]
        );
        assert_eq!(unnamed_reads(source).unwrap(), ["floor".to_owned()]);
        assert_eq!(
            shaped_reads(source).unwrap(),
            [
                (Shape::Bool, "note".to_owned()),
                (Shape::Text, "text".to_owned()),
            ]
        );
    }

    /// A key in a name that the source binds to a text, by a `let`, an assignment, or a
    /// constant at the top or inside a function, reads the param of each text that the name takes.
    #[test]
    fn reads_by_a_bound_key_read_each_text_of_the_name() {
        let source = "use allowit::prelude::*;
const FLOOR: &str = \"floor\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    const WINDOW: &str = \"window\";
    let retry_key = \"retries\";
    let retries: u32 = allowit::param(ctx, retry_key);
    let window: u64 = ctx.params[WINDOW].ok();
    let mut cap_key: &str = \"cap\";
    if retries > 1 {
        cap_key = \"other_cap\";
    }
    let cap: i128 = ctx.params[cap_key].ok();
    let floor = allowit::param(ctx, FLOOR);
    let checked: u32 = floor;
    assert!(retries + 1 > 3 && window > 0 && cap > 0 && checked > 0);
    Ok(())
}
";
        assert!(!has_plan(source));
        assert_eq!(
            typed_reads(source).unwrap(),
            [
                (Type::U32, "retries".to_owned()),
                (Type::U64, "window".to_owned()),
                (Type::I128, "cap".to_owned()),
                (Type::I128, "other_cap".to_owned()),
            ]
        );
        assert_eq!(unnamed_reads(source).unwrap(), ["floor".to_owned()]);
    }

    /// A key copied from another name reads the param of each text of that name, and a read by a
    /// name reads the text of the binding of it in scope only: a binding of the same name in
    /// another block, a shadowed one or one in another function names another param.
    #[test]
    fn reads_by_a_bound_key_follow_copies_and_scopes() {
        let source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = \"retries\";
    let alias = key;
    let retries: u32 = allowit::param(ctx, alias);
    {
        let key = \"count\";
        let count: u64 = ctx.params[key].ok();
        assert!(count > 0);
    }
    {
        let key = \"enabled\";
        let enabled: bool = allowit::param(ctx, key);
        assert!(enabled);
    }
    let key = \"floor\";
    let mut copy = \"cap\";
    if retries > 1 {
        copy = key;
    }
    let cap: i128 = ctx.params[copy].ok();
    let floor: u32 = ctx.params[key].ok();
    assert!(retries + 1 > 3 && cap > 0 && floor > 0 && other(retries));
    Ok(())
}
fn other(key: u32) -> bool {
    key > 1
}
";
        assert!(!has_plan(source));
        assert_eq!(
            typed_reads(source).unwrap(),
            [
                (Type::U32, "retries".to_owned()),
                (Type::U64, "count".to_owned()),
                (Type::I128, "cap".to_owned()),
                (Type::I128, "floor".to_owned()),
                (Type::U32, "floor".to_owned()),
            ]
        );
        assert_eq!(
            shaped_reads(source).unwrap(),
            [(Shape::Bool, "enabled".to_owned())]
        );
        assert!(unnamed_reads(source).unwrap().is_empty());
    }

    /// A read of another type than an integer takes a value of that type, and a read of a
    /// `Vec<Address>` a list of addresses only.
    #[test]
    fn shaped_reads_name_the_value_that_each_read_takes() {
        use allowit_core::{Address, AllowitValue as V};
        let source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let suppliers: Vec<Address> = allowit::param(ctx, \"suppliers\");
    let items: Vec<AllowitValue> = ctx.params[\"items\"].ok();
    let any: AllowitValue = ctx.params[\"any\"].ok();
    let payee: allowit::Address = allowit::param(ctx, \"payee\");
    let _ = suppliers;
    let _ = items;
    let _ = any;
    let _ = payee;
    Ok(())
}
";
        assert_eq!(
            shaped_reads(source).unwrap(),
            [
                (Shape::Addresses, "suppliers".to_owned()),
                (Shape::List, "items".to_owned()),
                (Shape::Any, "any".to_owned()),
                (Shape::Address, "payee".to_owned()),
            ]
        );
        assert!(unnamed_reads(source).unwrap().is_empty());
        let owner = V::Addr(Address::new("owner".to_owned()));
        let list = |items: Vec<V>| V::List(items.into());
        assert!(Shape::Addresses.takes(&list(vec![owner.clone()])));
        assert!(Shape::Addresses.takes(&list(Vec::new())));
        assert!(!Shape::Addresses.takes(&list(vec![V::Bool(true)])));
        assert!(!Shape::Addresses.takes(&owner));
        assert!(Shape::List.takes(&list(vec![V::Bool(true)])));
        assert!(!Shape::Bool.takes(&V::Int(1)));
        assert!(Shape::Any.takes(&V::Int(1)));
    }

    /// A read whose key the source does not name as a key, or a read of another form than
    /// those the check knows, makes the check refuse the source: it cannot hold such a read's
    /// value to its type. A key that only texts reach still resolves.
    #[test]
    fn a_read_of_a_key_that_the_check_cannot_tell_is_refused() {
        const HEAD: &str = "use allowit::prelude::*;\n";
        let refused = [
            // A helper takes the key as a parameter.
            "fn limit(ctx: &AllowitContext, key: &str) -> u32 { allowit::param::<u32>(ctx, key) }
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    assert!(limit(ctx, allowit::PAYMENT_LIMIT) > 0);
    Ok(())
}",
            // An expression chooses the key.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = if ctx.request.amount > 0 { \"payment_limit\" } else { \"payment_limit\" };
    let limit: u32 = ctx.params[key].ok();
    assert!(limit > 0);
    Ok(())
}",
            // A pattern binds the key.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let (key, _) = (\"payment_limit\", 0);
    assert!(allowit::param::<u32>(ctx, key) > 0);
    Ok(())
}",
            // A key given a text, then another value.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let mut key = \"cap\";
    key = pick(key);
    assert!(allowit::param::<u32>(ctx, key) > 0);
    Ok(())
}
fn pick(key: &str) -> &str { key }",
            // A key lent as `&mut`.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let mut key = \"cap\";
    change(&mut key);
    assert!(allowit::param::<u32>(ctx, key) > 0);
    Ok(())
}
fn change(key: &mut &str) { *key = \"payment_limit\"; }",
            // A key that the source does not name.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let limit: u32 = ctx.params[&ctx.request.operation].ok();
    assert!(limit > 0);
    Ok(())
}",
            // The params kept for a later read.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let value = &ctx.params[\"cap\"];
    let limit: u32 = value.ok();
    assert!(limit > 0);
    Ok(())
}",
            // Another name of the context.
            "fn limit(c: &AllowitContext) -> u32 { c.params[\"cap\"].ok() }
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert!(limit(ctx) > 0);
    Ok(())
}",
            // The params taken out of the context.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let AllowitContext { params, .. } = ctx;
    let limit: u32 = params[\"cap\"].ok();
    assert!(limit > 0);
    Ok(())
}",
            // `allowit::param` under another name.
            "use allowit::param as read;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    assert!(read::<u32>(ctx, \"cap\") > 0);
    Ok(())
}",
            // `allowit::param` as a function value.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let read = allowit::param::<u32>;
    assert!(read(ctx, \"cap\") > 0);
    Ok(())
}",
            // A key of a `for` loop.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    for key in [\"cap\", \"floor\"] {
        assert!(allowit::param::<u32>(ctx, key) > 0);
    }
    Ok(())
}",
            // A canonical rule whose key the source does not name.
            "fn rule(ctx: &AllowitContext, key: &str) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[key].ok())
}
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    rule(ctx, allowit::PAYMENT_LIMIT)
}",
            // A trait's method takes the key as a parameter of the name of a key outside.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let key = \"cap\";
    trait Limit { fn limit(ctx: &AllowitContext, key: &str) -> u32 { allowit::param::<u32>(ctx, key) } }
    Ok(())
}",
            // A macro whose body is no list of expressions.
            "pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let limits = vec![allowit::param::<u32>(ctx, \"cap\"); 2];
    assert!(limits[0] > 0);
    Ok(())
}",
        ];
        for body in refused {
            let source = format!("{HEAD}{body}\n");
            assert!(!has_plan(&source), "{source}");
            for result in [
                typed_reads(&source).map(|_| ()),
                shaped_reads(&source).map(|_| ()),
                unnamed_reads(&source).map(|_| ()),
            ] {
                let err = result.expect_err(&source);
                // The source gate refuses some forms, as a pattern of the context, before the
                // reads are read.
                assert!(
                    err.message.contains("a key that the check cannot tell")
                        || err.message.contains("does not pass the policy source gate"),
                    "{source}: {}",
                    err.message
                );
            }
        }
        let resolved = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    let key;
    key = \"cap\";
    let mut other = key;
    other = \"floor\";
    assert!(allowit::param::<u32>(ctx, other) > 0);
    assert!(ctx.params.contains(\"cap\") || true);
    Ok(())
}
";
        assert_eq!(
            typed_reads(resolved).unwrap(),
            vec![(Type::U32, "floor".into()), (Type::U32, "cap".into())]
        );
        assert!(typed_reads("use allowit::prelude::*;\npub fn execute(").is_err());
    }
}
