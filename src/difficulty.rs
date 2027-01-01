// Mining difficulty: LWMA over the last blocks (60 on mainnet's rules, 90 on the testnet), newer blocks weigh more,
// whole numbers only, plus the emergency easing after a long wait. A block is mined when its scrypt result is at or
// below the target.
//
// Every function takes the new block's ancestors, its parent first, then the parent's parent and so on, down to the
// genesis if it is that close. From a RandomX switch the count starts again (see steady_target). `enough` of them are needed: the 11 newest for times, and the difficulty window plus one.
use crate::rules::{Network, MEDIAN_BLOCKS};
use num_bigint::BigUint;
use num_traits::{One, Zero};

const MAX_JUMP: u64 = 10;
const EASE_AFTER: i64 = 20;
const EASE_EVERY: i64 = 10;
const MAX_EASE: i64 = 64;

#[derive(Clone, Debug)]
pub struct Past {
    pub height: u64,
    pub time: i64,
    pub difficulty: BigUint,
}

// How many ancestors the functions below look at, at most.
pub fn enough(network: &Network) -> usize {
    (network.difficulty_blocks + 1).max(MEDIAN_BLOCKS)
}

pub fn two_256() -> BigUint {
    BigUint::one() << 256u32
}

// How many tries a block with this target takes on average.
pub fn work_of(target: &BigUint) -> BigUint {
    two_256() / (target + BigUint::one())
}

// The times of the last 11 blocks, the parent first. The genesis counts too.
fn last_times(ancestors: &[Past]) -> Vec<i64> {
    ancestors.iter().take(MEDIAN_BLOCKS).map(|p| p.time).collect()
}

// The earliest time the block after the parent may carry.
pub fn earliest_time(network: &Network, ancestors: &[Past]) -> i64 {
    let mut times = last_times(ancestors);
    let newest = *times.iter().max().unwrap();
    times.sort();
    let middle = times[times.len() / 2] + 1;
    match network.max_behind {
        None => middle,
        Some(behind) => middle.max(newest - behind),
    }
}

// How many times the work is halved for a block with this time on top of the parent.
pub fn easing(network: &Network, ancestors: &[Past], time: Option<i64>) -> u32 {
    let Some(time) = time else { return 0 };
    let parent = &ancestors[0];
    if parent.height == 0 {
        return 0;
    }
    let since = if network.ease_from_newest { *last_times(ancestors).iter().max().unwrap() } else { parent.time };
    let gap = time - since;
    let on_time = network.block_seconds;
    if gap < EASE_AFTER * on_time {
        return 0;
    }
    let halvings = 1 + (gap - EASE_AFTER * on_time) / (EASE_EVERY * on_time);
    halvings.min(MAX_EASE) as u32
}

// The target for the block after the parent. With the new block's time, it includes the emergency easing.
pub fn next_target(network: &Network, ancestors: &[Past], time: Option<i64>) -> BigUint {
    let target = steady_target(network, ancestors);
    let halvings = easing(network, ancestors, time);
    if halvings == 0 {
        return target;
    }
    let eased = ((target + BigUint::one()) << halvings) - BigUint::one();
    if eased > network.easiest {
        network.easiest.clone()
    } else {
        eased
    }
}

fn steady_target(network: &Network, ancestors: &[Past]) -> BigUint {
    let longest = BigUint::from(network.longest_wait as u64);
    // From a RandomX switch on, the difficulty starts again: only blocks from the switch count, and the ones missing
    // count as on time at RandomX's starting target (it can still fall to the network's easiest from there).
    let switched = network.randomx.as_ref().filter(|s| ancestors[0].height + 1 >= s.from);
    let lowest = switched.map(|s| s.from).unwrap_or(1);
    let start = switched.map(|s| s.start.clone()).unwrap_or_else(|| network.easiest.clone());
    // newest first, and one extra to know when the oldest began; the genesis doesn't count
    let mut blocks: Vec<&Past> = ancestors.iter().take_while(|p| p.height >= lowest).take(network.difficulty_blocks + 1).collect();
    if blocks.len() < 2 {
        return start;
    }
    let on_time = BigUint::from(network.block_seconds as u64);
    let missing = BigUint::from((network.difficulty_blocks - blocks.len() + 1) as u64);
    let mut weight = missing.clone();
    let mut seconds = (&on_time * &missing * (&missing + BigUint::one())) / BigUint::from(2u32);
    let mut work = work_of(&start) * &missing;
    let mut before = blocks.pop().unwrap().time;
    for block in blocks.iter().rev() {
        let ended = block.time.max(before + 1); // a clock that goes back can't undo time that was counted
        let took = BigUint::from((ended - before) as u64);
        before = ended;
        weight += BigUint::one();
        let cap = &longest * &on_time;
        seconds += &weight * if took < cap { took } else { cap };
        work += &block.difficulty;
    }
    let expected = (&on_time * &weight * (&weight + BigUint::one())) / BigUint::from(2u32);
    let floor = &expected / BigUint::from(MAX_JUMP);
    if seconds < floor {
        seconds = floor;
    }
    let difficulty = (work * &expected) / (&weight * &seconds);
    let difficulty = if difficulty.is_zero() { BigUint::one() } else { difficulty };
    let target = two_256() / difficulty - BigUint::one();
    if target > network.easiest {
        network.easiest.clone()
    } else {
        target
    }
}
