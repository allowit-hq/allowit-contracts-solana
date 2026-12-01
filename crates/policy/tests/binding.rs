//! The Solana binding gives the answers of Core's host binding for the same authored policy, and
//! stops natively where the host records a failed read.
//!
//! One authored source is compiled twice, against this crate and against Core's host evaluator.
//! The cases compare the whole answer of `evaluate`: the next state, or the denial.

/// What a case varies.
#[derive(Clone, Copy)]
struct Case {
    amount: i128,
    /// The policy's own state before the run.
    streak: i128,
    /// The owner's `streak_cap`, `None` when it is unset.
    cap: Option<Cap>,
    now: u64,
}

#[derive(Clone, Copy)]
enum Cap {
    Number(i128),
    /// A value of another type than the policy reads.
    Text,
}

const USDC: i128 = 1_000_000;
const DAY: u64 = 86_400;

macro_rules! binding {
    ($name:ident, $krate:ident) => {
        mod $name {
            use super::{Cap, Case, USDC};
            use $krate::{
                self as allowit, AllowitArgs, AllowitEnv, AllowitMap, AllowitParams,
                AllowitStandardState, AllowitTier, prelude::*,
            };

            /// The authored policy: two canonical rules, a typed read of an owner param through
            /// `ok` and through `param`, and a state key of its own.
            pub fn execute(ctx: &AllowitContext) -> allowit::Result {
                allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
                allowit::daily_spending_limit(ctx, &ctx.params["daily_spending_limit"])?;
                let cap: i128 = ctx.params["streak_cap"].ok();
                let same: i128 = allowit::param(ctx, "streak_cap");
                assert_eq!(cap, same);
                let streak: i128 = allowit::get_state(ctx, "streak")?.unwrap_or(0);
                // A write before the denial: a denied run must not keep it.
                allowit::set_state(ctx, "streak", streak + 1)?;
                if streak >= cap {
                    return Err(AllowitError::CallLimitExceeded);
                }
                Ok(())
            }

            fn context(case: &Case) -> AllowitContext {
                let mut params = AllowitMap::new();
                params.insert("payment_limit".into(), AllowitValue::Int(3 * USDC));
                params.insert("daily_spending_limit".into(), AllowitValue::Int(5 * USDC));
                match case.cap {
                    Some(Cap::Number(cap)) => {
                        params.insert("streak_cap".into(), AllowitValue::Int(cap));
                    }
                    Some(Cap::Text) => {
                        params.insert("streak_cap".into(), AllowitValue::Str("three".into()));
                    }
                    None => {}
                }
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
                state.insert("streak".into(), AllowitValue::Int(case.streak));
                let mint = Address::new("mint");
                AllowitContext {
                    env: AllowitEnv::new(),
                    params: AllowitParams::from(params),
                    state,
                    request: AllowitRequest {
                        operation: AllowitOperation::transfer,
                        asset: mint.clone(),
                        recipient: Address::new("payee"),
                        amount: case.amount,
                        token_in: mint,
                        amount_in: case.amount,
                        token_out: None,
                        min_out: 0,
                        now: case.now,
                        expires_at: case.now + 60,
                        spent_units: case.amount,
                        gas_units: 0,
                        unpriced: false,
                        args: AllowitArgs::from(AllowitMap::new()),
                    },
                }
            }

            /// The whole answer of the evaluation: the next state or the denial.
            pub fn run(case: &Case) -> std::string::String {
                let ctx = context(case);
                format!(
                    "{:?}",
                    allowit::evaluate(&ctx, execute, AllowitTier::Custom)
                )
            }

            /// The answer of two evaluations in one environment: what a denied run left behind
            /// must not reach the next one.
            pub fn run_after_a_denial(denied: &Case, case: &Case) -> std::string::String {
                let mut ctx = context(denied);
                assert!(allowit::evaluate(&ctx, execute, AllowitTier::Custom).is_err());
                let env = ctx.env.clone();
                ctx = context(case);
                ctx.env = env;
                format!(
                    "{:?}",
                    allowit::evaluate(&ctx, execute, AllowitTier::Custom)
                )
            }
        }
    };
}

binding!(solana, allowit);
binding!(host, allowit_core);

const TODAY: u64 = 19_000 * DAY + 600;

fn case(amount: i128, streak: i128) -> Case {
    Case {
        amount,
        streak,
        cap: Some(Cap::Number(3)),
        now: TODAY,
    }
}

#[test]
fn an_authored_policy_gives_the_hosts_answer_on_every_path() {
    let cases = [
        // Allowed: the counters move and the policy's own key is written.
        case(USDC, 0),
        // The day rolled over: the daily figures start again.
        Case {
            now: TODAY + DAY,
            ..case(3 * USDC, 2)
        },
        // Denied by a canonical rule, by the day's figures, and by the policy's own state.
        case(4 * USDC, 0),
        case(2 * USDC, 0),
        case(USDC, 3),
        // An amount that is no payment.
        case(0, 0),
    ];
    let mut allowed = 0;
    for case in &cases {
        let here = solana::run(case);
        assert_eq!(here, host::run(case));
        allowed += usize::from(here.starts_with("Ok("));
    }
    assert_eq!(allowed, 2);
    // The allowed run wrote the policy's key and counted the call.
    let next = solana::run(&cases[0]);
    assert!(next.contains("\"streak\": Int(1)"), "{next}");
    assert!(next.contains("\"calls\": Int(5)"), "{next}");
}

#[test]
fn a_denied_run_leaves_no_write_for_the_next_one() {
    let denied = case(USDC, 3);
    let next = case(4 * USDC, 0);
    assert_eq!(
        solana::run_after_a_denial(&denied, &next),
        host::run_after_a_denial(&denied, &next)
    );
    let allowed = case(USDC, 1);
    let here = solana::run_after_a_denial(&denied, &allowed);
    assert_eq!(here, host::run_after_a_denial(&denied, &allowed));
    assert!(here.contains("\"streak\": Int(2)"), "{here}");
}

/// The message of the panic that `run` ends with.
fn stopped(run: impl FnOnce() -> String + std::panic::UnwindSafe) -> String {
    let panic = std::panic::catch_unwind(run).expect_err("the program stops");
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_default()
}

#[test]
fn a_failed_read_stops_the_program_where_the_host_records_a_denial() {
    // An unset param: the host answers `MissingParam`, a program stops and names it.
    let unset = Case {
        cap: None,
        ..case(USDC, 0)
    };
    assert_eq!(host::run(&unset), "Err(MissingParam)");
    let message = stopped(move || solana::run(&unset));
    assert!(
        message.contains("MissingParam") && message.contains("streak_cap"),
        "{message}"
    );
    // A value of another type: `InvalidParam`.
    let mistyped = Case {
        cap: Some(Cap::Text),
        ..case(USDC, 0)
    };
    assert_eq!(host::run(&mistyped), "Err(InvalidParam)");
    assert!(stopped(move || solana::run(&mistyped)).contains("InvalidParam"));
}
