//! Source translation from the release of the earlier Devnet rules program (6ca8a94).
//! Existing installations need the same plan bytes for payment checks. New wallets use
//! the current translator, which can tighten source admission independently.

use super::{
    CANONICAL_KEYS, Cond, FIELDS, MAX_DEPTH, MAX_PLAN_BYTES, MAX_STEPS, PlanRefusal, RULES, Step,
    TRANSFER, Type, UNREADABLE_KEY, encode, readable_key,
};
use std::collections::BTreeMap;
use syn::ext::IdentExt as _;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{
    Arm, BinOp, Block, Expr, ExprCall, ExprIndex, ExprMatch, Item, Lit, Pat, Stmt, Token,
    Type as SynType, UnOp,
};

/// The plan of `part`, the on-chain part that Core derived from a source.
pub(super) fn plan_of_part(part: &str) -> std::result::Result<Vec<Step>, PlanRefusal> {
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
    // The plan leaves room for the owner's values in the check state.
    if encode(&reader.steps).map_or(true, |stored| stored.len() > MAX_PLAN_BYTES) {
        return Err(refuse(
            "the on-chain part needs more bytes than a plan holds",
        ));
    }
    Ok(reader.steps)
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
        // The arm that Rust takes for a transfer: the first whose pattern matches it. Every
        // arm before it must be texts that are not the transfer, and no arm up to it may have a
        // guard: anything else could take the transfer, or refuse it, where a plan would not.
        let mut taken = None;
        for arm in &matched.arms {
            if arm.guard.is_some() {
                return refuse("an arm of the operation's `match` has a guard");
            }
            let Some(names) = pattern_texts(&arm.pat) else {
                return refuse("an arm of the operation's `match` is not a list of texts");
            };
            if names.iter().any(|name| name == TRANSFER) {
                taken = Some(arm);
                break;
            }
        }
        let Some(Arm { body, .. }) = taken else {
            return refuse("the policy has no rules for a transfer");
        };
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

/// The integer type that a typed read names.
fn integer_type(ty: &SynType) -> Option<Type> {
    let SynType::Path(path) = ty else {
        return None;
    };
    match path.path.get_ident()?.to_string().as_str() {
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
