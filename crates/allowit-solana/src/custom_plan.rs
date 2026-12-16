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
//! - `let NAME: T = ctx.params[KEY].ok();` with `T` one of `i128`, `u64` and `u32`, as a typed
//!   read, which stops where the compiled read stops;
//! - `assert!(CONDITION);` over such names, integer literals and the request's `amount`,
//!   `amount_in`, `min_out` and `spent_units` (each an `i128`): comparisons of two integers of
//!   one type, as Rust compiles them, joined by `&&` and `||`, in parentheses as needed;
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
use std::collections::BTreeMap;
use syn::ext::IdentExt as _;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::visit_mut::VisitMut;
use syn::{
    Arm, BinOp, Block, Expr, ExprCall, ExprIndex, ExprMatch, Item, Lit, Pat, Stmt, Token,
    Type as SynType, UnOp,
};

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
    if let Some(key) = unreadable_text_key(&part) {
        return Err(Error::usage(format!(
            "The policy reads {UNREADABLE_KEY}: {key:?}, which no values can hold"
        )));
    }
    match plan_of_part(&part) {
        Err(refusal) if refusal.0.starts_with(UNREADABLE_KEY) => Err(Error::usage(format!(
            "The policy reads {}, which no values can hold",
            refusal.0
        ))),
        planned => Ok(planned),
    }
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
/// any other value indexed by a text, such as `(ctx).params["KEY"]` or a name that holds the
/// params. Only a map is indexed by a text, and no map of a policy holds such a key, so the
/// read stops wherever it runs. The tokens are read, not the syntax, so a read inside any macro
/// counts, whatever the macro's own syntax; parentheses and a block around the text are taken
/// away. A text is the same key in every scope; a key named by a constant is checked where the
/// translator resolves it.
fn unreadable_text_key(part: &str) -> Option<String> {
    use proc_macro2::{Delimiter, TokenStream, TokenTree};
    use syn::ext::IdentExt;
    fn scan(stream: TokenStream) -> Option<String> {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        for (at, token) in tokens.iter().enumerate() {
            let TokenTree::Group(group) = token else {
                continue;
            };
            if let Some(key) = scan(group.stream()) {
                return Some(key);
            }
            // An index: brackets after the end of an expression, which is a name, a group in
            // parentheses or brackets, or `?`. Brackets after anything else, such as a keyword,
            // an operator or a macro's `!`, are a list of their own, and the brackets of an
            // attribute hold no value.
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
                        Delimiter::Parenthesis => true,
                        Delimiter::Bracket => !attribute(at - 1),
                        _ => false,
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
            let index = unparenthesized(index);
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Str(text),
                ..
            }) = &index
                && !readable_key(&text.value())
            {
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
    scan(tokens.parse().ok()?)
}

/// `expr` without the parentheses around it, and without a block that holds it alone.
fn unparenthesized(expr: Expr) -> Expr {
    match expr {
        Expr::Paren(inner) => unparenthesized(*inner.expr),
        Expr::Group(inner) => unparenthesized(*inner.expr),
        Expr::Block(mut block)
            if block.label.is_none()
                && block.attrs.is_empty()
                && matches!(block.block.stmts.as_slice(), [Stmt::Expr(_, None)]) =>
        {
            match block.block.stmts.pop() {
                Some(Stmt::Expr(inner, None)) => unparenthesized(inner),
                _ => unreachable!("one expression"),
            }
        }
        other => other,
    }
}

/// [`unparenthesized`] of a borrowed `expr`.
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
    let mut constants = BTreeMap::new();
    let mut execute = None;
    for item in &file.items {
        match item {
            Item::Use(_) => {}
            Item::Const(item) => {
                let Expr::Lit(lit) = &*item.expr else {
                    return Err(refuse("a constant of the source is not a text"));
                };
                let Lit::Str(text) = &lit.lit else {
                    return Err(refuse("a constant of the source is not a text"));
                };
                constants.insert(item.ident.unraw().to_string(), text.value());
            }
            Item::Fn(function) if function.sig.ident == "execute" => {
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
        operation: None,
        reads: BTreeMap::new(),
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

struct Reader {
    constants: BTreeMap<String, String>,
    /// The name that `allowit::operations` gave.
    operation: Option<String>,
    /// The names that a typed read of a param bound, with the read.
    reads: BTreeMap<String, (Type, String)>,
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
                        || args.iter().skip(1).any(
                            |arg| !matches!(arg, Expr::Lit(lit) if matches!(lit.lit, Lit::Str(_))),
                        )
                    {
                        return refuse("an assertion with a formatted message");
                    }
                    let cond = self.truth(condition, 0)?;
                    self.steps.push(Step::Assert(cond));
                }
                Stmt::Expr(Expr::Match(matched), _) => self.operation_match(matched)?,
                Stmt::Local(local) => {
                    let Some(init) = &local.init else {
                        return refuse("a `let` without a value");
                    };
                    if init.diverge.is_some() {
                        return refuse("a `let ... else`");
                    }
                    if let Pat::Type(typed) = &local.pat {
                        let Some(bound) = plain_name(&typed.pat) else {
                            return refuse("a param read bound by a pattern");
                        };
                        let ty = integer_type(&typed.ty).ok_or_else(|| {
                            PlanRefusal("a param read of another type than an integer".to_owned())
                        })?;
                        let key = self.typed_read(&init.expr)?;
                        if self.operation.as_deref() == Some(bound.as_str()) {
                            self.operation = None;
                        }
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
                    let Some(bound) = plain_name(&local.pat) else {
                        return refuse("a rule's result bound by a pattern");
                    };
                    self.reads.remove(&bound);
                    if matches!(
                        step,
                        Step::Rule {
                            rule: "operations",
                            ..
                        }
                    ) {
                        self.operation = Some(bound);
                    } else if self.operation.as_deref() == Some(bound.as_str()) {
                        self.operation = None;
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
            Expr::MethodCall(call) if call.method == "ok" && call.args.is_empty() => {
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

    /// The key of `ctx.params[KEY].ok()`.
    fn typed_read(&self, expr: &Expr) -> std::result::Result<String, PlanRefusal> {
        let refuse = || PlanRefusal("a `let` that reads something other than a param".to_owned());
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
                self.key(index)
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
                    Lit::Int(int) if int.suffix().is_empty() => int
                        .base10_parse::<i128>()
                        .ok()
                        .and_then(i128::checked_neg)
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
        let key = match index {
            Expr::Lit(lit) => match &lit.lit {
                Lit::Str(text) => Ok(text.value()),
                _ => Err(refuse()),
            },
            Expr::Path(path) => {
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
        if !is_name(&matched.expr, operation) {
            return refuse("a `match` on another value than the operation");
        }
        let Arm { body, .. } = &matched.arms[transfer_arm(matched)?];
        let Expr::Block(block) = &**body else {
            return refuse("the transfer arm is not a block");
        };
        // The arm's names end with it.
        let (reads, operation) = (self.reads.clone(), self.operation.clone());
        self.block(&block.block, false)?;
        self.reads = reads;
        self.operation = operation;
        Ok(())
    }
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
            "    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;\n    match op { \"transfer\" | \"swap\" => { allowit::tokens(ctx, &ctx.params[allowit::TOKENS])?; } _ => return Err(AllowitError::OperationNotAllowed) }",
        ))
        .unwrap();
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
