// The numbers every node must agree on, written again from the rules (the JavaScript node's rules.js describes the same ones).
// A difference here makes a different blockchain, so the genesis id is worked out from them and checked.
use crate::bytes::{hash_from_hex, sha256, Hash};
use num_bigint::BigUint;
use num_traits::One;

pub const COIN: u128 = 100_000_000;
pub const REWARD_WAIT: u64 = 20; // blocks before a mining reward can be spent
pub const MEDIAN_BLOCKS: usize = 11; // a block must be later than the middle of this many
pub const MAX_AHEAD: i64 = 600; // seconds a block's time may be ahead of the clock
pub const MAX_BLOCK_SIZE: usize = 1_000_000;
pub const DIFFICULTY_BLOCKS: usize = 90;
pub const LONGEST_WAIT: i64 = 6;
pub const HALVINGS_MAX: u64 = 64;

#[derive(Clone, Debug)]
pub struct Reward {
    pub first: u128,
    pub halving: u64, // 0: never halves
    pub tail: u128,
    pub burn: u32, // hundredths of each block's scheduled amount that are burned
}

#[derive(Clone, Debug)]
pub struct Network {
    pub key: &'static str, // how it is named on the command line
    pub name: &'static str, // part of every signature
    pub block_seconds: i64,
    pub easiest: BigUint,
    pub start_time: i64,
    pub reward: Reward,
    pub max_block_size: usize,
    pub difficulty_blocks: usize,
    pub longest_wait: i64,
    pub reserve: u128,
    pub ease_from_newest: bool,
    pub max_behind: Option<i64>,
    pub checkpoints: Vec<(u64, Hash)>,
    pub genesis: Hash,
    pub expected_genesis: &'static str, // what the network publishes, so a wrong rule shows at once
    // Upgrades at a height, not part of the genesis: RandomX instead of scrypt (randomx.rs), and the bridge (bridge.rs).
    pub randomx: Option<crate::randomx::Switch>,
    pub bridge: Option<crate::bridge::Rule>,
}

fn easiest(start_work: u64) -> BigUint {
    (BigUint::one() << 256u32) / BigUint::from(start_work) - BigUint::one()
}

// The genesis id commits to every consensus setting. Form v1 for a network with the testnet's numbers, v2 for others.
fn genesis_of(n: &Network) -> Hash {
    let first = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        n.name, n.block_seconds, n.easiest, n.start_time, n.reward.first, n.reward.halving, n.reward.tail
    );
    let as_testnet = n.max_block_size == MAX_BLOCK_SIZE
        && n.difficulty_blocks == DIFFICULTY_BLOCKS
        && n.longest_wait == LONGEST_WAIT
        && n.reserve == 0
        && !n.ease_from_newest
        && n.max_behind.is_none()
        && n.reward.burn == 0;
    let settings = if as_testnet {
        format!("Nostra genesis v1\n{first}")
    } else {
        format!(
            "Nostra genesis v2\n{first}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            n.max_block_size,
            n.difficulty_blocks,
            n.longest_wait,
            n.reserve,
            if n.ease_from_newest { "newest" } else { "parent" },
            n.max_behind.map(|s| s.to_string()).unwrap_or_else(|| "none".into()),
            n.reward.burn
        )
    };
    sha256(&[settings.as_bytes()])
}

const TESTNET_START: i64 = 1_796_256_000; // 3 December 2026, 00:00 UTC
const REHEARSAL_START: i64 = 1_796_774_400; // 9 December 2026, 00:00 UTC
const MAINNET_START: i64 = 1_797_259_085; // 14 December 2026, 14:38:05 UTC
pub const MAINNET_RANDOMX_FROM: u64 = 17_180;
pub const MAINNET_RANDOMX_START: u64 = 1_200_000;
pub const MAINNET_BRIDGE_FROM: u64 = 7_369;

pub fn network(key: &str) -> Option<Network> {
    let mainnet_reward = Reward { first: 500_000_000 * COIN / (2 * 2_102_400), halving: 2_102_400, tail: 0, burn: 25 };
    let mut n = match key {
        "testnet" => Network {
            key: "testnet",
            name: "nostra-testnet-1",
            block_seconds: 60,
            easiest: easiest(2048),
            start_time: TESTNET_START,
            reward: Reward { first: 10 * COIN, halving: 0, tail: 0, burn: 0 },
            max_block_size: MAX_BLOCK_SIZE,
            difficulty_blocks: DIFFICULTY_BLOCKS,
            longest_wait: LONGEST_WAIT,
            reserve: 0,
            ease_from_newest: false,
            max_behind: None,
            checkpoints: [
                (500, "9f7bb200f4d22cbe57bf126ba13fb1a21270b089b2179c2efeec90226d66c7f9"),
                (1000, "f0175ce18405e935db7864a71ba709c05ebfdc5b38af0a6937045592b71962f3"),
                (1500, "12bd20e29faa3340abd7a1422d61793cb717b57ed43a3ce9d2de6a4e69c0f40e"),
                (2000, "240ec1f39b1cbaf2872a3bb55777f815f693e7e69c07dd0cd8987c2b4699b128"),
                (2300, "17108230fbbf24dfcdce5e251c22d1420b313860216496f1346ce542d5992980"),
                (3110, "ddb6a54d9310fbaa435fc2ab1f57a5195b4180481a80265b6628c6c942e39fa2"),
                (3350, "53320e4a8e2cab8d00beb46efc2071d8414e2b49c1edd3b339013b9051720723"),
            ]
            .iter()
            .map(|(h, id)| (*h, hash_from_hex(id).unwrap()))
            .collect(),
            genesis: [0; 32],
            expected_genesis: "",
            randomx: None,
            bridge: None,
        },
        "rehearsal" => Network {
            key: "rehearsal",
            name: "nostra-rehearsal-1",
            block_seconds: 60,
            easiest: easiest(2048),
            start_time: REHEARSAL_START,
            reward: mainnet_reward,
            max_block_size: 4_000_000,
            difficulty_blocks: 60,
            longest_wait: 20,
            reserve: 500_000_000 * COIN,
            ease_from_newest: true,
            max_behind: Some(MAX_AHEAD),
            checkpoints: vec![],
            genesis: [0; 32],
            expected_genesis: "af15e895acec8e28cd2e50bbeb7d5a036d668eba87723c2b601eb82780aea7cf",
            randomx: None,
            bridge: None,
        },
        // Mainnet: the rehearsal's rules under its own name and start (14 Dec 2026, 14:38:05 UTC); a checkpoint at block 5,820
        // (node 1.0.2 on); the bridge from block 7,369 (node 1.2.0); RandomX from block 17,180 (node 1.1.0), its difficulty
        // starting again at 1,200,000 tries a block.
        "mainnet" => Network {
            key: "mainnet",
            name: "nostra-mainnet-1",
            block_seconds: 60,
            easiest: easiest(2048),
            start_time: MAINNET_START,
            reward: mainnet_reward,
            max_block_size: 4_000_000,
            difficulty_blocks: 60,
            longest_wait: 20,
            reserve: 500_000_000 * COIN,
            ease_from_newest: true,
            max_behind: Some(MAX_AHEAD),
            checkpoints: vec![(5820, hash_from_hex("8e001ce2fc0b3731846484eb56a4cfaeaa89aa85d713dc1409fb6987130ce292").unwrap())],
            genesis: [0; 32],
            expected_genesis: "cb1732f5204bf3b933d01f6a96f822279ccd11bceceb9ca20cd7baae2af72967",
            randomx: Some(crate::randomx::Switch {
                from: MAINNET_RANDOMX_FROM,
                start: easiest(MAINNET_RANDOMX_START),
                start_work: MAINNET_RANDOMX_START,
            }),
            bridge: None, // set below: its signatures name the genesis
        },
        _ => return None,
    };
    n.genesis = genesis_of(&n);
    if n.key == "mainnet" {
        n.bridge = Some(crate::bridge::Rule::mainnet(MAINNET_BRIDGE_FROM, crate::bridge::mainnet_signers().ok()?).ok()?);
    }
    Some(n)
}

impl Network {
    // What the schedule has for the block at `height`, before the burn.
    pub fn scheduled_at(&self, height: u64) -> u128 {
        if height < 1 {
            return 0;
        }
        let r = &self.reward;
        if r.halving == 0 {
            return r.first;
        }
        let era = (height - 1) / r.halving;
        let halved = if era >= HALVINGS_MAX { 0 } else { r.first >> era };
        halved.max(r.tail)
    }
    // What the miner is paid: the scheduled amount less the burn, rounded down.
    pub fn reward_at(&self, height: u64) -> u128 {
        self.scheduled_at(height) * (100 - self.reward.burn as u128) / 100
    }
    pub fn burned_at(&self, height: u64) -> u128 {
        self.scheduled_at(height) - self.reward_at(height)
    }
    // Added up from block 1 to `height`, one halving era at a time.
    fn total(&self, at: impl Fn(u64) -> u128, height: u64) -> u128 {
        let halving = self.reward.halving;
        if halving == 0 {
            return at(1) * height as u128;
        }
        let mut sum = 0u128;
        let mut start = 1u64;
        while start <= height && at(start) != 0 {
            sum += at(start) * (halving.min(height - start + 1)) as u128;
            start += halving;
        }
        sum
    }
    pub fn mined(&self, height: u64) -> u128 {
        self.total(|h| self.reward_at(h), height)
    }
    pub fn burned(&self, height: u64) -> u128 {
        self.total(|h| self.burned_at(h), height)
    }
    pub fn supply_limit(&self) -> Option<u128> {
        if self.reward.halving == 0 || self.reward.tail != 0 {
            return None;
        }
        Some(self.total(|h| self.scheduled_at(h), HALVINGS_MAX * self.reward.halving) + self.reserve)
    }
    pub fn checkpoint(&self, height: u64) -> Option<&Hash> {
        self.checkpoints.iter().find(|(h, _)| *h == height).map(|(_, id)| id)
    }
}
