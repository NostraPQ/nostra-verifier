// Mining difficulty: LWMA over the last blocks (60 on mainnet's rules, 90 on the testnet), newer blocks weigh more,
// whole numbers only, plus the emergency easing after a long wait. `best[h]` is the block at height h, with the
// genesis at 0. A block is mined when its scrypt result is at or below the target.
use crate::chain::Entry;
use crate::rules::{Network, MEDIAN_BLOCKS};
use num_bigint::BigUint;
use num_traits::{One, Zero};

const MAX_JUMP: u64 = 10;
const EASE_AFTER: i64 = 20;
const EASE_EVERY: i64 = 10;
const MAX_EASE: i64 = 64;

pub fn two_256() -> BigUint {
    BigUint::one() << 256u32
}

// How many tries a block with this target takes on average.
pub fn work_of(target: &BigUint) -> BigUint {
    two_256() / (target + BigUint::one())
}

// The times of the last 11 blocks, the parent first. The genesis counts too.
fn last_times(best: &[Entry], parent: u64) -> Vec<i64> {
    let mut times = vec![];
    let mut h = parent as i64;
    while h >= 0 && times.len() < MEDIAN_BLOCKS {
        times.push(best[h as usize].time);
        h -= 1;
    }
    times
}

// The earliest time the block after `parent` may carry.
pub fn earliest_time(network: &Network, best: &[Entry], parent: u64) -> i64 {
    let mut times = last_times(best, parent);
    let newest = *times.iter().max().unwrap();
    times.sort();
    let middle = times[times.len() / 2] + 1;
    match network.max_behind {
        None => middle,
        Some(behind) => middle.max(newest - behind),
    }
}

// How many times the work is halved for a block with this time on top of `parent`.
pub fn easing(network: &Network, best: &[Entry], parent: u64, time: Option<i64>) -> u32 {
    let Some(time) = time else { return 0 };
    if parent == 0 {
        return 0;
    }
    let since = if network.ease_from_newest {
        *last_times(best, parent).iter().max().unwrap()
    } else {
        best[parent as usize].time
    };
    let gap = time - since;
    let on_time = network.block_seconds;
    if gap < EASE_AFTER * on_time {
        return 0;
    }
    let halvings = 1 + (gap - EASE_AFTER * on_time) / (EASE_EVERY * on_time);
    halvings.min(MAX_EASE) as u32
}

// The target for the block after `parent`. With the new block's time, it includes the emergency easing.
pub fn next_target(network: &Network, best: &[Entry], parent: u64, time: Option<i64>) -> BigUint {
    let target = steady_target(network, best, parent);
    let halvings = easing(network, best, parent, time);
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

fn steady_target(network: &Network, best: &[Entry], parent: u64) -> BigUint {
    let longest = BigUint::from(network.longest_wait as u64);
    // newest first, and one extra to know when the oldest began
    let mut blocks: Vec<&Entry> = vec![];
    let mut h = parent;
    while h > 0 && blocks.len() <= network.difficulty_blocks {
        blocks.push(&best[h as usize]);
        h -= 1;
    }
    if blocks.len() < 2 {
        return network.easiest.clone();
    }
    let on_time = BigUint::from(network.block_seconds as u64);
    let missing = BigUint::from((network.difficulty_blocks - blocks.len() + 1) as u64);
    let mut weight = missing.clone();
    let mut seconds = (&on_time * &missing * (&missing + BigUint::one())) / BigUint::from(2u32);
    let mut work = work_of(&network.easiest) * &missing;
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
