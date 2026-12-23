//! The rules plan of the shared rules program: its stored form within the bounds, and a run
//! that ends as the compiled source of the same policy ends, on every path.
use allowit::plan::{self, Cond, Step, Type};
use allowit::{
    Address, AllowitArgs, AllowitContext, AllowitEnv, AllowitMap, AllowitOperation, AllowitParams,
    AllowitRequest, AllowitStandardState, AllowitTier, AllowitValue,
};

const USDC: i128 = 1_000_000;

/// The policy as an owner writes it: a canonical rule, two typed reads and two assertions.
fn compiled(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params["cap"])?;
    let floor: u32 = ctx.params["floor"].ok();
    let ceiling: u32 = ctx.params["ceiling"].ok();
    assert!(floor <= ceiling && ceiling <= 10_000);
    assert!(ctx.request.amount > 1 || ctx.request.min_out >= 1);
    Ok(())
}

/// The plan of that policy, as the rail's translator makes it.
fn planned() -> Vec<Step> {
    let param = |key: &str| Box::new(Cond::Param(Type::U32, key.into()));
    let int = |value: i128| Box::new(Cond::Int(value));
    vec![
        Step::Rule {
            rule: plan::rule_index("payment_limit").unwrap(),
            key: "cap".into(),
        },
        Step::Read {
            ty: Type::U32,
            key: "floor".into(),
        },
        Step::Read {
            ty: Type::U32,
            key: "ceiling".into(),
        },
        Step::Assert(Cond::And(
            Box::new(Cond::Compare(1, param("floor"), param("ceiling"))),
            Box::new(Cond::Compare(1, param("ceiling"), int(10_000))),
        )),
        Step::Assert(Cond::Or(
            Box::new(Cond::Compare(2, Box::new(Cond::Field(0)), int(1))),
            Box::new(Cond::Compare(3, Box::new(Cond::Field(2)), int(1))),
        )),
    ]
}

fn params(floor: Option<AllowitValue>, ceiling: i128) -> AllowitMap {
    let mut params = AllowitMap::new();
    params.insert("cap".into(), AllowitValue::Int(3 * USDC));
    if let Some(floor) = floor {
        params.insert("floor".into(), floor);
    }
    params.insert("ceiling".into(), AllowitValue::Int(ceiling));
    params
}

fn context(params: AllowitMap, amount: i128) -> AllowitContext {
    let mut state = AllowitMap::new();
    AllowitStandardState {
        calls: 4,
        spent: 9 * USDC,
        day: 19_000,
        day_spent: 4 * USDC,
        day_total: 4 * USDC,
        unpriced: false,
        day_unpriced: false,
    }
    .write(&mut state)
    .unwrap();
    let mint = Address::new("mint");
    let now = 19_000 * 86_400 + 600;
    AllowitContext {
        env: AllowitEnv::new(),
        params: AllowitParams::from(params),
        state,
        request: AllowitRequest {
            operation: AllowitOperation::transfer,
            asset: mint.clone(),
            recipient: Address::new("payee"),
            amount,
            token_in: mint,
            amount_in: amount,
            token_out: None,
            min_out: 0,
            now,
            expires_at: now + 60,
            spent_units: amount,
            gas_units: 0,
            unpriced: false,
            args: AllowitArgs::from(AllowitMap::new()),
        },
    }
}

/// How an evaluation ends: its answer, or the stop of the program.
fn outcome(run: impl FnOnce() -> allowit::Result<AllowitMap>) -> String {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(answer) => format!("{answer:?}"),
        Err(_) => "stopped".into(),
    }
}

/// The interpreter ends where the compiled source ends: the same next state, the same denial of
/// a rule, and a stop of the program for a read of another type or range, a param that the
/// values lack and a false assertion. A stop is no denial that the program returns: the check
/// program gives the same failure for both forms.
#[test]
fn a_plan_ends_as_the_compiled_source_ends() {
    let int = |value: i128| Some(AllowitValue::Int(value));
    let cases = [
        ("allowed", params(int(1), 2), 2 * USDC, false),
        ("the rule refuses", params(int(1), 2), 4 * USDC, false),
        (
            "a read of another type",
            params(Some(AllowitValue::Str("one".into())), 2),
            USDC,
            true,
        ),
        ("a read out of range", params(int(-1), 2), USDC, true),
        (
            "a read out of the type's range",
            params(int(1 << 32), 2),
            USDC,
            true,
        ),
        ("a param that the values lack", params(None, 2), USDC, true),
        ("a false assertion", params(int(3), 2), USDC, true),
        (
            "a false second comparison",
            params(int(1), 10_001),
            USDC,
            true,
        ),
        // `||` reads its right side only when the left one is false: both are false here.
        ("a false `||`", params(int(1), 2), 1, true),
    ];
    let steps = planned();
    for (name, params, amount, stops) in cases {
        let ctx = context(params, amount);
        let by_source = outcome(|| allowit::evaluate(&ctx, compiled, AllowitTier::Custom));
        let by_plan =
            outcome(|| allowit::evaluate(&ctx, |ctx| plan::run(ctx, &steps), AllowitTier::Custom));
        assert_eq!(by_plan, by_source, "{name}");
        assert_eq!(by_plan == "stopped", stops, "{name}: {by_plan}");
    }
    let denied = context(params(int(1), 2), 4 * USDC);
    assert_eq!(
        outcome(|| allowit::evaluate(&denied, |ctx| plan::run(ctx, &steps), AllowitTier::Custom)),
        "Err(PaymentLimitExceeded)"
    );
}

/// The values hold every key that a plan reads, or the program takes no write of them.
#[test]
fn the_values_hold_every_key_that_a_plan_reads() {
    let steps = planned();
    let whole = params(Some(AllowitValue::Int(1)), 2);
    assert!(plan::reads_held(&steps, &whole));
    for key in ["cap", "floor", "ceiling"] {
        let mut fewer = whole.clone();
        fewer.remove(key);
        assert!(!plan::reads_held(&steps, &fewer), "{key}");
    }
    // A key that only an assertion reads.
    let only = [Step::Assert(Cond::Compare(
        0,
        Box::new(Cond::Field(0)),
        Box::new(Cond::Param(Type::I128, "limit".into())),
    ))];
    assert!(!plan::reads_held(&only, &whole));
    assert!(plan::reads_held(&[], &AllowitMap::new()));
}

/// The stored form holds a plan of at most 32 steps, conditions 8 deep and 64 in all: the
/// decoder builds no more conditions than that, whatever the bytes say.
#[test]
fn the_stored_form_holds_a_plan_within_its_bounds() {
    let steps = planned();
    let stored = plan::encode(&steps).unwrap();
    assert_eq!(plan::decode(&stored).unwrap(), steps);
    let mut longer = stored.clone();
    longer.push(0);
    assert!(plan::decode(&longer).is_none());
    assert!(plan::decode(&stored[..stored.len() - 1]).is_none());

    // A comparison uses three conditions, and a conjunction of two comparisons uses seven.
    let compare = || Cond::Compare(2, Box::new(Cond::Field(0)), Box::new(Cond::Int(0)));
    let mut most: Vec<Step> = (0..19).map(|_| Step::Assert(compare())).collect();
    most.push(Step::Assert(Cond::And(
        Box::new(compare()),
        Box::new(compare()),
    )));
    let stored = plan::encode(&most).unwrap();
    assert_eq!(plan::decode(&stored).unwrap(), most);
    let mut over = most.clone();
    let extra = Step::Assert(compare());
    let extra_bytes = plan::encode(std::slice::from_ref(&extra)).unwrap();
    over.push(extra);
    assert!(plan::encode(&over).is_none());
    // The same bytes by hand with one comparison more.
    let mut by_hand = stored.clone();
    by_hand[1] += 1;
    by_hand.extend_from_slice(&extra_bytes[2..]);
    assert!(plan::decode(&by_hand).is_none());

    // Eight conditions deep, and no deeper.
    let nested = |depth: usize| {
        let mut cond = compare();
        for _ in 2..depth {
            cond = Cond::And(Box::new(cond), Box::new(compare()));
        }
        [Step::Assert(cond)]
    };
    assert!(plan::encode(&nested(usize::from(plan::MAX_DEPTH))).is_some());
    assert!(plan::encode(&nested(usize::from(plan::MAX_DEPTH) + 1)).is_none());

    // 32 steps, and a key that no values hold.
    let rule = |key: &str| Step::Rule {
        rule: 0,
        key: key.into(),
    };
    let steps: Vec<Step> = (0..plan::MAX_STEPS).map(|_| rule("cap")).collect();
    assert!(plan::encode(&steps).is_some());
    let steps: Vec<Step> = (0..=plan::MAX_STEPS).map(|_| rule("cap")).collect();
    assert!(plan::encode(&steps).is_none());
    assert!(plan::encode(&[rule("a-cap")]).is_none());
    assert!(plan::decode(&[plan::VERSION, 1, 0, 0, 5, b'a', b'-', b'c', b'a', b'p']).is_none());
}

/// The rules on a list read it where the values hold it, and answer as Core's rules answer: for
/// every operation, entries of each kind and of other types, empty and nested lists, and a
/// value that is no list.
#[test]
fn the_rules_on_a_list_answer_as_cores_rules() {
    let addr = |text: &str| AllowitValue::Addr(Address::new(text));
    let text = |text: &str| AllowitValue::Str(text.into());
    let list = |items: Vec<AllowitValue>| AllowitValue::List(allowit::Vec::from(items));
    let values = [
        list(vec![addr("payee")]),
        list(vec![addr("other"), addr("payee")]),
        list(vec![addr("other")]),
        list(vec![addr("mint")]),
        list(vec![addr("mint"), addr("out")]),
        list(vec![addr("out"), addr("mint"), addr("in")]),
        list(vec![addr("in"), addr("mint")]),
        list(vec![]),
        list(vec![addr("payee"), text("payee")]),
        list(vec![text("payee"), addr("payee")]),
        list(vec![list(vec![addr("payee")])]),
        list(vec![text("transfer")]),
        list(vec![text("swap"), text("deposit")]),
        list(vec![text("redeem"), text("custom")]),
        list(vec![text("custom.pay")]),
        list(vec![text("custom.other")]),
        list(vec![text("custom:program.pay")]),
        list(vec![text("custom:other.pay"), text("transfer")]),
        list(vec![text("*")]),
        list(vec![text("transfer"), text("no op")]),
        list(vec![text("no op"), text("transfer")]),
        list(vec![text("transfer"), addr("payee")]),
        list(vec![text(&"t".repeat(300))]),
        text("*"),
        text("transfer"),
        AllowitValue::Int(5),
        AllowitValue::Bool(true),
        addr("payee"),
    ];
    let operations = [
        AllowitOperation::transfer,
        AllowitOperation::swap,
        AllowitOperation::deposit,
        AllowitOperation::redeem,
        AllowitOperation::custom(Address::new("program"), "pay".into()),
        AllowitOperation::custom(Address::new("program"), "no name".into()),
        AllowitOperation::custom(Address::new("pro.gram"), "pay".into()),
    ];
    // A swap pays the asset (`token_in`) or receives it (`token_out`), and its other token is
    // `out` or `in`.
    let ends = [
        (Address::new("mint"), Some(Address::new("out"))),
        (Address::new("in"), Some(Address::new("mint"))),
        (Address::new("in"), None),
    ];
    let mut compared = 0;
    for value in &values {
        for operation in &operations {
            for (token_in, token_out) in &ends {
                let mut params = AllowitMap::new();
                params.insert("v".into(), value.clone());
                let mut ctx = context(params, USDC);
                ctx.request.operation = operation.clone();
                ctx.request.token_in = token_in.clone();
                ctx.request.token_out = token_out.clone();
                let core: [fn(&AllowitContext, &AllowitValue) -> allowit::Result; 3] = [
                    |ctx, value| allowit::destinations(ctx, value).map(drop),
                    |ctx, value| allowit::tokens(ctx, value).map(drop),
                    |ctx, value| allowit::operations(ctx, value).map(drop),
                ];
                for (name, by_core) in ["destinations", "tokens", "operations"].iter().zip(core) {
                    let step = Step::Rule {
                        rule: plan::rule_index(name).unwrap(),
                        key: "v".into(),
                    };
                    let by_plan = plan::run(&ctx, std::slice::from_ref(&step));
                    assert_eq!(
                        by_plan,
                        by_core(&ctx, &ctx.params["v"]),
                        "{name} of {value:?} for {operation:?} {token_in:?} {token_out:?}"
                    );
                    // The program runs a repeated rule once: the plan that repeats it answers
                    // as the compiled source that calls it twice.
                    let twice = by_core(&ctx, &ctx.params["v"])
                        .and_then(|()| by_core(&ctx, &ctx.params["v"]));
                    assert_eq!(plan::run(&ctx, &[step.clone(), step]), twice);
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, values.len() * operations.len() * ends.len() * 3);
}

/// A rule that an earlier step passed passes again, so the program runs it once; the same rule on
/// another key, and another rule on the same key, still run and still refuse.
#[test]
fn a_repeated_rule_runs_once_and_other_rules_still_run() {
    let text = |text: &str| AllowitValue::Str(text.into());
    let list = |items: Vec<AllowitValue>| AllowitValue::List(allowit::Vec::from(items));
    let mut params = AllowitMap::new();
    params.insert("ops".into(), list(vec![text("transfer")]));
    params.insert("none".into(), list(vec![text("swap")]));
    let ctx = context(params, USDC);
    let rule = |name: &str, key: &str| Step::Rule {
        rule: plan::rule_index(name).unwrap(),
        key: key.into(),
    };
    let ops = rule("operations", "ops");
    assert_eq!(plan::run(&ctx, &vec![ops.clone(); plan::MAX_STEPS]), Ok(()));
    assert_eq!(
        plan::run(
            &ctx,
            &[ops.clone(), ops.clone(), rule("operations", "none")]
        ),
        Err(allowit::AllowitError::OperationNotAllowed)
    );
    assert_eq!(
        plan::run(&ctx, &[ops.clone(), rule("destinations", "ops")]),
        Err(allowit::AllowitError::InvalidParam)
    );
}
