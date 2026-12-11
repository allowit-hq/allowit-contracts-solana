//! A check program frees no memory: its heap is 32 KiB, and every allocation of an instruction
//! stays until the instruction ends. This test counts every byte that the decoding of the
//! largest plan and of values at Core's bounds asks of the allocator, as that heap counts them.
use allowit::plan::{self, Cond, Step, Type};
use allowit::{AllowitMap, AllowitValue, values};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// The bytes that this thread asked of the allocator, freed or not.
    static ASKED: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, which counts what each thread asks. A growth of a block counts as a
/// new block: the default `realloc` asks for one, as the heap of a check program does.
struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ASKED.try_with(|asked| asked.set(asked.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The bytes that `run` asks of the allocator.
fn asked<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = ASKED.with(Cell::get);
    let made = run();
    (made, ASKED.with(Cell::get) - before)
}

/// A plan at its bounds: 32 steps, 63 of the 64 conditions, 36 of them reads of a param, in
/// at most 768 bytes.
fn largest_plan() -> Vec<Step> {
    let param = |at: usize| Box::new(Cond::Param(Type::I128, format!("threshold_{}", at % 4)));
    let compared = |at: usize| Box::new(Cond::Compare(1, param(at), param(at + 1)));
    let mut steps: Vec<Step> = (0..4)
        .map(|at| Step::Read {
            ty: Type::I128,
            key: format!("threshold_{at}"),
        })
        .collect();
    steps.extend((0..9).map(|at| Step::Assert(Cond::And(compared(at), compared(at + 1)))));
    steps.extend((steps.len()..plan::MAX_STEPS).map(|_| Step::Rule {
        rule: 0,
        key: "cap".into(),
    }));
    steps
}

/// Values at Core's bounds of one value and of the params' size: three lists four deep of 61
/// flags, which are 64 values each, and the numbers that the plan reads.
fn heaviest_values() -> AllowitMap {
    let mut values = AllowitMap::new();
    for at in 0..3 {
        let mut list = AllowitValue::List(allowit::Vec::from(vec![AllowitValue::Bool(true); 61]));
        for _ in 0..3 {
            list = AllowitValue::List(allowit::Vec::from(vec![list]));
        }
        values.insert(format!("flags_{at}"), list);
    }
    for at in 0..4 {
        values.insert(format!("threshold_{at}"), AllowitValue::Int(at));
    }
    values.insert("cap".into(), AllowitValue::Int(5_000_000));
    values
}

/// The decoding of the largest plan and of the heaviest values takes a small part of the heap,
/// where Core's own check of the same values alone takes more than half of it: it copies every
/// item of a list, with all that the item holds.
#[test]
fn the_largest_plan_and_values_decode_within_the_heap_of_a_check_program() {
    const HEAP: usize = 32 * 1024;
    let steps = largest_plan();
    let stored_plan = plan::encode(&steps).unwrap();
    assert_eq!(steps.len(), plan::MAX_STEPS);
    assert!(
        stored_plan.len() > 600 && stored_plan.len() <= 768,
        "{}",
        stored_plan.len()
    );
    // Two conditions more are over the bound of 64.
    let mut over = steps.clone();
    over[31] = Step::Assert(Cond::Compare(
        0,
        Box::new(Cond::Field(0)),
        Box::new(Cond::Field(1)),
    ));
    assert!(plan::encode(&over).is_none());

    let held = heaviest_values();
    allowit::check_params(&held, allowit::AllowitTier::Custom).unwrap();
    let stored_values = values::encode(&held).unwrap();

    let ((decoded_plan, decoded_values), decoding) = asked(|| {
        let decoded_plan = plan::decode(&stored_plan).unwrap();
        let decoded_values = values::decode(&stored_values).unwrap();
        assert!(plan::reads_held(&decoded_plan, &decoded_values));
        (decoded_plan, decoded_values)
    });
    assert_eq!(decoded_plan, steps);
    assert_eq!(decoded_values, held);
    assert!(decoding < HEAP / 2, "{decoding} bytes");

    // What the in-place check of the values saves: Core's check of them, value by value.
    let (_, by_core) = asked(|| {
        for value in held.values() {
            allowit::check_value(value).unwrap();
        }
    });
    assert!(by_core > HEAP / 2, "{by_core} bytes");
    println!("decoding: {decoding} bytes; Core's check of the values: {by_core} bytes");
}

/// A run of a plan takes no heap: its rules on a list read the list where the values hold it.
/// A compiled source that calls Core's rule takes a copy of every item of the list for each
/// call, and `ok` before it a copy of the whole list: an authored program bounds that by its own
/// source (`docs/vault-abi3.md`).
#[test]
fn a_run_of_a_plan_takes_no_heap_where_a_compiled_rule_copies_the_list() {
    use allowit::{
        Address, AllowitArgs, AllowitContext, AllowitEnv, AllowitOperation, AllowitParams,
        AllowitRequest, AllowitStandardState,
    };
    // 40 addresses of 44 characters, the payee's last.
    let address = |at: usize| Address::new(format!("{at:0>44}"));
    let sellers: Vec<AllowitValue> = (0..40).map(|at| AllowitValue::Addr(address(at))).collect();
    let mut params = AllowitMap::new();
    params.insert(
        "sellers".into(),
        AllowitValue::List(allowit::Vec::from(sellers)),
    );
    params.insert(
        "operations".into(),
        AllowitValue::List(allowit::Vec::from(vec![AllowitValue::Str(
            "transfer".into(),
        )])),
    );
    let mut state = AllowitMap::new();
    AllowitStandardState::default().write(&mut state).unwrap();
    let ctx = AllowitContext {
        env: AllowitEnv::new(),
        params: AllowitParams::from(params),
        state,
        request: AllowitRequest {
            operation: AllowitOperation::transfer,
            asset: address(39),
            recipient: address(39),
            amount: 1,
            token_in: address(39),
            amount_in: 1,
            token_out: None,
            min_out: 0,
            now: 1,
            expires_at: 2,
            spent_units: 1,
            gas_units: 0,
            unpriced: false,
            args: AllowitArgs::from(AllowitMap::new()),
        },
    };
    let rule = |name: &str, key: &str| Step::Rule {
        rule: plan::rule_index(name).unwrap(),
        key: key.into(),
    };
    let mut steps = vec![rule("operations", "operations")];
    while steps.len() < plan::MAX_STEPS {
        steps.push(rule("destinations", "sellers"));
        steps.push(rule("tokens", "sellers"));
    }
    steps.truncate(plan::MAX_STEPS);
    let (ran, by_plan) = asked(|| plan::run(&ctx, &steps));
    assert_eq!(ran, Ok(()));
    assert_eq!(by_plan, 0);

    // The compiled form: one call of Core's rule, as `allowit::destinations(ctx,
    // &ctx.params[SELLERS])?` makes it, and as `allowit::destinations(ctx,
    // &ctx.params[SELLERS].ok())?` makes it.
    let (_, one_call) = asked(|| allowit::destinations(&ctx, &ctx.params["sellers"]).unwrap());
    let (_, with_ok) = asked(|| {
        let list: AllowitValue = ctx.params["sellers"].ok();
        allowit::destinations(&ctx, &list).unwrap()
    });
    assert!(one_call >= 40 * 44, "{one_call}");
    assert!(with_ok >= one_call + 40 * (44 + 32), "{with_ok}");
    println!(
        "a compiled call of `destinations` on 40 addresses: {one_call} bytes, with `ok`: {with_ok}"
    );
}

/// Core's budget of the params bounds the heap of the decoded values. The bytes of a check state
/// hold far more items than the budget: 14 lists of 64 flags are 1,892 bytes stored, and their
/// decoded form, as a copy of them takes it, is most of the program's heap. Core refuses them,
/// and so does the decoding, before the lists take any room.
#[test]
fn cores_budget_of_the_params_bounds_the_heap_of_the_decoded_values() {
    const HEAP: usize = 32 * 1024;
    let mut values = AllowitMap::new();
    let mut stored = vec![14, 0];
    for at in 0..14 {
        let key = format!("f{at:02}");
        values.insert(
            key.clone(),
            AllowitValue::List(allowit::Vec::from(vec![AllowitValue::Bool(true); 64])),
        );
        stored.push(key.len() as u8);
        stored.extend_from_slice(key.as_bytes());
        stored.extend_from_slice(&[4, 64, 0]);
        stored.extend_from_slice(&[1, 1].repeat(64));
    }
    assert!(stored.len() < 2_048 - 43 - 4, "{}", stored.len());
    for value in values.values() {
        allowit::check_value(value).unwrap();
    }
    assert!(allowit::check_params(&values, allowit::AllowitTier::Custom).is_err());
    assert!(values::encode(&values).is_none());
    let (decoded, decoding) = asked(|| values::decode(&stored));
    assert!(decoded.is_none());
    let (_, copy) = asked(|| values.clone());
    assert!(copy > HEAP * 7 / 8, "{copy}");
    // What the refused decoding took: the lists that the budget held, of 2 KiB each.
    assert!(decoding < copy / 3, "{decoding} {copy}");
    println!(
        "14 lists of 64 flags: {} bytes stored, {copy} decoded; the decoding stopped at {decoding}",
        stored.len()
    );
}
