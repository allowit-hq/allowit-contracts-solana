//! The heap of the shared rules program. A program frees no memory, and its heap is 32 KiB: the
//! bump allocator of the entrypoint hands out room downwards from the heap's end and takes
//! nothing back. These tests run the owner's write and a payment of the program on the host,
//! with the heap counted as that allocator counts it, for the largest plan and the heaviest
//! values that the write takes: 32 steps of 64 conditions, values to Core's budget of the
//! params or its 32 params, and a check state of 2,048 bytes.
use super::{
    process_instruction, ABI, CREATED_SLOT, CUSTOM, MAX_CHECK_STATE, MAX_PLAN, SET_VALUES,
    SYSTEM_PROGRAM, TEST_VAULT, VALUES_HEAD, VAULT_SEED,
};
use allowit::plan::{self, Cond, Step, Type};
use allowit::{values, AllowitMap, AllowitTier, AllowitValue};
use solana_account_info::AccountInfo;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The heap of a program, less the bytes at its start that hold the allocator's position.
const HEAP: usize = 32 * 1024 - 8;

thread_local! {
    /// While this thread counts: the lowest address that the bump allocator has handed out.
    static LOW: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The system allocator, which also moves the position of a bump allocator as the program's
/// does: down by the size of each block, then down to its alignment. A growth of a block is a
/// new block, as it is there.
struct Bump;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LOW.try_with(|low| {
            if let Some(at) = low.get() {
                low.set(Some(
                    at.saturating_sub(layout.size()) & !(layout.align() - 1),
                ));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Bump = Bump;

/// What `run` returns, and the heap that it takes of a bump allocator.
fn heap_of<T>(run: impl FnOnce() -> T) -> (T, usize) {
    const END: usize = 1 << 32;
    LOW.with(|low| low.set(Some(END)));
    let made = run();
    let low = LOW.with(Cell::take).unwrap();
    (made, END - low)
}

const PROGRAM: Pubkey = Pubkey::new_from_array([7; 32]);
const OWNER: Pubkey = Pubkey::new_from_array([8; 32]);
const INSTANCE: [u8; 32] = [9; 32];
const MINT: Pubkey = Pubkey::new_from_array([5; 32]);
const PAYEE: Pubkey = Pubkey::new_from_array([6; 32]);
const CREATED: u64 = 77;
const NOW: i64 = 1_800_000_000;

/// A Custom wallet of the test vault program that names this program.
struct Wallet {
    vault: Pubkey,
    header: Vec<u8>,
    check_state: Pubkey,
}

impl Wallet {
    fn new() -> Self {
        let (vault, bump) =
            Pubkey::find_program_address(&[VAULT_SEED, OWNER.as_ref(), &INSTANCE], &TEST_VAULT);
        let mut header = vec![0; 240];
        header[0] = ABI;
        header[1] = bump;
        header[2] = CUSTOM;
        header[8..40].copy_from_slice(OWNER.as_ref());
        header[104..136].copy_from_slice(MINT.as_ref());
        header[136..168].copy_from_slice(&INSTANCE);
        header[CREATED_SLOT].copy_from_slice(&CREATED.to_le_bytes());
        header[208..240].copy_from_slice(PROGRAM.as_ref());
        let (check_state, _) = Pubkey::find_program_address(&[vault.as_ref()], &PROGRAM);
        Self {
            vault,
            header,
            check_state,
        }
    }

    /// The owner's write of the values blob `blob` to a check state of this program of its
    /// size: the check state that the write leaves, and the write's heap.
    fn write(&self, blob: &[u8]) -> (ProgramResult, Vec<u8>, usize) {
        let mut data = vec![SET_VALUES];
        data.extend_from_slice(&CREATED.to_le_bytes());
        // The vault's version, 0 in its header.
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(blob);
        // The head, the values, and the kept state's length and count of keys: the program
        // keeps no state of a plan.
        let mut stored = vec![0; VALUES_HEAD + blob.len() + 4];
        let (mut header, mut lamports) = (self.header.clone(), [0u64; 4]);
        let [vault, owner, check_state, system] = &mut lamports;
        let (result, heap) = heap_of(|| {
            let accounts = vec![
                AccountInfo::new(
                    &self.vault,
                    false,
                    false,
                    vault,
                    &mut header,
                    &TEST_VAULT,
                    false,
                ),
                AccountInfo::new(&OWNER, true, true, owner, &mut [], &SYSTEM_PROGRAM, false),
                AccountInfo::new(
                    &self.check_state,
                    false,
                    true,
                    check_state,
                    &mut stored,
                    &PROGRAM,
                    false,
                ),
                AccountInfo::new(
                    &SYSTEM_PROGRAM,
                    false,
                    false,
                    system,
                    &mut [],
                    &SYSTEM_PROGRAM,
                    true,
                ),
            ];
            process_instruction(&PROGRAM, &accounts, &data)
        });
        (result, stored, heap)
    }

    /// The vault's check of a payment of `amount` to the payee, with the check state `stored`:
    /// its result and its heap, as the entrypoint starts it with the accounts of the call.
    fn pay(&self, stored: &mut [u8], amount: u64) -> (ProgramResult, usize) {
        let mut data = vec![ABI];
        data.extend_from_slice(&amount.to_le_bytes());
        data.extend_from_slice(PAYEE.as_ref());
        data.extend_from_slice(MINT.as_ref());
        data.extend_from_slice(&NOW.to_le_bytes());
        data.extend_from_slice(&(NOW as u64 / 86_400).to_le_bytes());
        // The calls, then the spent, the day's spent and the day's total.
        data.extend_from_slice(&4u64.to_le_bytes());
        for total in [7_000i128, 2_000, 2_000] {
            data.extend_from_slice(&total.to_le_bytes());
        }
        let (mut header, mut lamports) = (self.header.clone(), [0u64; 2]);
        let [vault, check_state] = &mut lamports;
        heap_of(|| {
            let accounts = vec![
                AccountInfo::new(
                    &self.vault,
                    true,
                    false,
                    vault,
                    &mut header,
                    &TEST_VAULT,
                    false,
                ),
                AccountInfo::new(
                    &self.check_state,
                    false,
                    true,
                    check_state,
                    stored,
                    &PROGRAM,
                    false,
                ),
            ];
            process_instruction(&PROGRAM, &accounts, &data)
        })
    }
}

/// The values blob of `steps` and `values`, as the owner writes it.
fn blob(steps: &[Step], values: &AllowitMap) -> Vec<u8> {
    let plan = plan::encode(steps).unwrap();
    let mut blob = (plan.len() as u16).to_le_bytes().to_vec();
    blob.extend_from_slice(&plan);
    blob.extend_from_slice(&values::encode(values).unwrap());
    blob
}

fn address(key: &Pubkey) -> AllowitValue {
    AllowitValue::Addr(allowit::Address::new(key.to_string()))
}

fn list(items: Vec<AllowitValue>) -> AllowitValue {
    AllowitValue::List(allowit::Vec::from(items))
}

/// The largest plan that the write takes, every step of which a payment of 1,000 passes: the
/// rules on the three lists and on the limits, a typed read, and nine assertions of seven
/// conditions each, 63 of the 64, then the rule on the payee's list again up to 32 steps. Its
/// keys are of one letter, so that the values have the most room of the check state.
fn largest_plan() -> Vec<Step> {
    let rule = |name: &str, key: &str| Step::Rule {
        rule: plan::rule_index(name).unwrap(),
        key: key.into(),
    };
    let limit = || Box::new(Cond::Param(Type::I128, "l".into()));
    let amount = || Box::new(Cond::Field(0));
    // `amount <= l && 1 < l`
    let condition = || {
        Cond::And(
            Box::new(Cond::Compare(1, amount(), limit())),
            Box::new(Cond::Compare(0, Box::new(Cond::Int(1)), limit())),
        )
    };
    let mut steps = vec![
        rule("operations", "o"),
        rule("destinations", "d"),
        rule("tokens", "t"),
        rule("payment_limit", "l"),
        rule("lifetime_spending_limit", "l"),
        rule("daily_spending_limit", "l"),
        rule("daily_volume_limit", "l"),
        rule("call_limit", "l"),
        rule("expires_at", "e"),
        Step::Read {
            ty: Type::U64,
            key: "l".into(),
        },
    ];
    steps.extend((0..9).map(|_| Step::Assert(condition())));
    while steps.len() < plan::MAX_STEPS {
        steps.push(rule("destinations", "d"));
    }
    steps
}

/// The values that `largest_plan` reads. The payee's and the mint's lists end with their entry,
/// after other addresses.
fn plan_values() -> AllowitMap {
    let mut values = AllowitMap::new();
    values.insert("o".into(), list(vec![AllowitValue::Str("transfer".into())]));
    let others = |at: u8, last: &Pubkey| {
        let mut items: Vec<_> = (0..3)
            .map(|n| address(&Pubkey::new_from_array([at + n; 32])))
            .collect();
        items.push(address(last));
        list(items)
    };
    values.insert("d".into(), others(30, &PAYEE));
    values.insert("t".into(), others(40, &MINT));
    values.insert("l".into(), AllowitValue::Int(1_000_000));
    values.insert("e".into(), AllowitValue::Int(i128::from(NOW) + 86_400));
    values
}

/// Whether the owner's write takes `values` with the plan `steps`: Core takes them as a Custom
/// wallet's params, and the check state is at most 2,048 bytes.
fn taken(steps: &[Step], values: &AllowitMap) -> bool {
    allowit::check_params(values, AllowitTier::Custom).is_ok()
        && VALUES_HEAD + blob(steps, values).len() + 4 <= MAX_CHECK_STATE
}

/// Add `item` to `values` while the write takes it, in lists of 64 under the keys `{prefix}0`,
/// `{prefix}1` and on.
fn add_items(steps: &[Step], values: &mut AllowitMap, prefix: &str, item: &AllowitValue) {
    loop {
        let mut next = values.clone();
        let key = (0..)
            .map(|at| format!("{prefix}{at}"))
            .find(|key| match next.get(key.as_str()) {
                Some(AllowitValue::List(items)) => items.as_slice().len() < 64,
                _ => true,
            })
            .unwrap();
        let mut items = match next.get(key.as_str()) {
            Some(AllowitValue::List(items)) => items.as_slice().to_vec(),
            _ => Vec::new(),
        };
        items.push(item.clone());
        next.insert(key, list(items));
        if !taken(steps, &next) {
            return;
        }
        *values = next;
    }
}

/// Add flags to `values` while the write takes them. A flag is the shortest item of a list: two
/// bytes stored, 32 decoded, 80 of Core's budget.
fn add_flags(steps: &[Step], values: &mut AllowitMap) {
    add_items(steps, values, "f", &AllowitValue::Bool(true));
}

/// Add addresses of 44 characters to `values` while the write takes them. An address takes the
/// most heap for its part of Core's budget: 32 bytes and its text decoded, 80 of the budget.
fn add_addresses(steps: &[Step], values: &mut AllowitMap) {
    let key = (0..=u8::MAX)
        .map(|at| Pubkey::new_from_array([at; 32]))
        .find(|key| key.to_string().len() == 44)
        .unwrap();
    add_items(steps, values, "a", &address(&key));
}

/// Add keys of a flag each to `values` while the write takes them, up to Core's 32 params. A key
/// takes a node's part of the map besides its text.
fn add_keys(steps: &[Step], values: &mut AllowitMap) {
    for at in 0.. {
        let mut next = values.clone();
        next.insert(format!("k{at:02}"), AllowitValue::Bool(true));
        if !taken(steps, &next) {
            return;
        }
        *values = next;
    }
}

/// Add texts to `values` while the write takes them, each the longest that it takes, under the
/// keys `x00`, `x01` and on. A text takes its bytes decoded as stored.
fn add_texts(steps: &[Step], values: &mut AllowitMap) {
    for at in 0.. {
        let key = format!("x{at:02}");
        let text = |len: usize| AllowitValue::Str("x".repeat(len).as_str().into());
        let longest = (0..=256).rev().find(|len| {
            let mut next = values.clone();
            next.insert(key.clone(), text(*len));
            taken(steps, &next)
        });
        let Some(len) = longest else {
            return;
        };
        values.insert(key, text(len));
    }
}

/// A way to fill the values: its name and the function.
type Filler = (&'static str, fn(&[Step], &mut AllowitMap));

/// The ways to fill the values, in every order: each order fills to another bound first (Core's
/// budget, its 32 params or the check state's 2,048 bytes), with the items that take the most heap
/// for that bound.
fn fill_orders() -> Vec<Vec<Filler>> {
    let fillers: [Filler; 4] = [
        ("keys", add_keys),
        ("flags", add_flags),
        ("addresses", add_addresses),
        ("texts", add_texts),
    ];
    let mut orders: Vec<Vec<Filler>> = vec![vec![]];
    for _ in 0..fillers.len() {
        let mut longer = Vec::new();
        for order in &orders {
            for filler in &fillers {
                if !order.iter().any(|done| done.0 == filler.0) {
                    let mut next = order.clone();
                    next.push(*filler);
                    longer.push(next);
                }
            }
        }
        orders = longer;
    }
    orders
}

/// The largest plan with the heaviest values that the write takes passes a payment within half
/// of the program's heap, and so does the write: the values of the plan, and then as many keys,
/// flags, addresses and texts as Core's budget of the params, its 32 params and the check state of
/// 2,048 bytes take, in each of the 24 orders. A run of the plan takes no heap: the rules on a
/// list read it where it is, so the steps of a plan take only their decoding.
#[test]
fn the_heaviest_wallet_that_the_write_takes_pays_within_half_of_the_heap() {
    let wallet = Wallet::new();
    let steps = largest_plan();
    assert_eq!(steps.len(), plan::MAX_STEPS);
    assert!(plan::encode(&steps).unwrap().len() <= MAX_PLAN);
    let mut most = (0, 0);
    let orders = fill_orders();
    assert_eq!(orders.len(), 24);
    for order in orders {
        let mut heaviest = plan_values();
        for (_, fill) in &order {
            fill(&steps, &mut heaviest);
        }
        let names: Vec<_> = order.iter().map(|(name, _)| *name).collect();
        let blob = blob(&steps, &heaviest);
        let size = VALUES_HEAD + blob.len() + 4;
        let (written, mut stored, write) = wallet.write(&blob);
        assert_eq!(written, Ok(()));
        assert_eq!(&stored[VALUES_HEAD..VALUES_HEAD + blob.len()], &blob[..]);
        let (paid, payment) = wallet.pay(&mut stored, 1_000);
        assert_eq!(paid, Ok(()));
        // The plan's own rules refuse what they refuse: the plan ran.
        let (refused, _) = wallet.pay(&mut stored, 2_000_000);
        assert_eq!(refused, Err(ProgramError::Custom(super::POLICY_DENIED)));
        println!(
            "{names:?}: {} keys, a check state of {size} bytes; the write takes {write} bytes of the heap, a payment {payment}",
            heaviest.len()
        );
        most = (most.0.max(write), most.1.max(payment));

        // The plan's steps take only their decoding at a payment: the same values under a plan
        // of its first ten steps take the heap of the longer plan's decoding less.
        let short = &steps[..10];
        let (_, mut stored, _) = wallet.write(&self::blob(short, &heaviest));
        let (paid, of_short) = wallet.pay(&mut stored, 1_000);
        assert_eq!(paid, Ok(()));
        let decoding = |steps: &[Step]| {
            let stored = plan::encode(steps).unwrap();
            heap_of(|| plan::decode(&stored).unwrap()).1
        };
        // The two differ in the padding to an alignment, at most.
        let steps_take = payment - of_short;
        assert!(
            steps_take.abs_diff(decoding(&steps) - decoding(short)) < 64,
            "{steps_take}"
        );
    }
    let (write, payment) = most;
    println!("at most: the write takes {write} bytes of the heap, a payment {payment}");
    assert!(write <= HEAP / 2, "{write}");
    assert!(payment <= HEAP / 2, "{payment}");
}

/// Values over Core's budget of the params by one flag are refused at the write, and so is one
/// step more than a plan holds: no owner writes a wallet whose payments would pass the heap.
#[test]
fn one_item_or_one_step_more_is_refused_at_the_write() {
    let wallet = Wallet::new();
    let steps = largest_plan();
    let mut most = plan_values();
    add_flags(&steps, &mut most);
    let (written, _, _) = wallet.write(&blob(&steps, &most));
    assert_eq!(written, Ok(()));
    // The last list of flags, which has room for one more flag.
    let last = (0..)
        .map(|at| format!("f{at}"))
        .take_while(|key| most.contains_key(key.as_str()))
        .last()
        .unwrap();
    let AllowitValue::List(flags) = &most[last.as_str()] else {
        panic!("a list of flags");
    };
    let mut flags = flags.as_slice().to_vec();
    assert!(flags.len() < 64);
    flags.push(AllowitValue::Bool(false));
    let mut over = most.clone();
    over.insert(last.clone(), list(flags));
    // Core and the encoding refuse them; their bytes, written by hand, the program refuses.
    assert!(allowit::check_params(&over, AllowitTier::Custom).is_err());
    assert!(values::encode(&over).is_none());
    let mut stored = values::encode(&most).unwrap();
    let plan_bytes = plan::encode(&steps).unwrap();
    let mut forged = (plan_bytes.len() as u16).to_le_bytes().to_vec();
    forged.extend_from_slice(&plan_bytes);
    let at = find_list(&stored, last.as_bytes());
    let count = u16::from_le_bytes([stored[at], stored[at + 1]]);
    stored[at..at + 2].copy_from_slice(&(count + 1).to_le_bytes());
    stored.splice(at + 2..at + 2, [1, 0]);
    forged.extend_from_slice(&stored);
    assert!(VALUES_HEAD + forged.len() + 4 < MAX_CHECK_STATE);
    let (written, _, _) = wallet.write(&forged);
    assert_eq!(written, Err(ProgramError::InvalidInstructionData));

    let mut longer = steps.clone();
    longer.push(Step::Read {
        ty: Type::I128,
        key: "l".into(),
    });
    assert!(plan::encode(&longer).is_none());
    let mut plan_bytes = plan::encode(&steps).unwrap();
    plan_bytes[1] += 1;
    plan_bytes.extend_from_slice(&[1, 0, 1, b'l']);
    let mut forged = (plan_bytes.len() as u16).to_le_bytes().to_vec();
    forged.extend_from_slice(&plan_bytes);
    forged.extend_from_slice(&values::encode(&plan_values()).unwrap());
    let (written, _, _) = wallet.write(&forged);
    assert_eq!(written, Err(ProgramError::InvalidInstructionData));
}

/// The offset of the item count of the list under `key` in the stored values `stored`: the
/// key's length and bytes, then the list's tag.
fn find_list(stored: &[u8], key: &[u8]) -> usize {
    let mut entry = vec![key.len() as u8];
    entry.extend_from_slice(key);
    entry.push(4);
    stored
        .windows(entry.len())
        .position(|window| window == entry)
        .unwrap()
        + entry.len()
}
