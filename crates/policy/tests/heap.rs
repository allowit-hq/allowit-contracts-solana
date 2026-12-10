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
