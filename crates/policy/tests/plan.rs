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

    // An assertion of one comparison is three conditions: 21 of them are 63, and one more
    // condition is the last that a plan holds.
    let compared = || {
        Step::Assert(Cond::Compare(
            2,
            Box::new(Cond::Field(0)),
            Box::new(Cond::Int(0)),
        ))
    };
    let mut most: Vec<Step> = (0..21).map(|_| compared()).collect();
    most.push(Step::Assert(Cond::Field(0)));
    let stored = plan::encode(&most).unwrap();
    assert_eq!(plan::decode(&stored).unwrap(), most);
    let mut over = most.clone();
    over.push(Step::Assert(Cond::Field(0)));
    assert!(plan::encode(&over).is_none());
    // The same bytes by hand: one step more, of one condition.
    let mut by_hand = stored.clone();
    by_hand[1] += 1;
    by_hand.extend_from_slice(&[2, 2, 0]);
    assert!(plan::decode(&by_hand).is_none());

    // Eight conditions deep, and no deeper.
    let nested = |depth: usize| {
        let mut cond = Cond::Field(0);
        for _ in 1..depth {
            cond = Cond::And(Box::new(cond), Box::new(Cond::Field(0)));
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
