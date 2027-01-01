// The bridge's on-chain side: how a Nostra node checks a release from the reserve. Written again from the bridge rule as
// the node's rules describe it, not translated line by line.
//
// Only the way in is on this chain: $NOSTRA locked in the vault on Robinhood Chain gives N out of the 500 M reserve, paid
// by a release batch signed by `threshold` of the 8 bridge signers (6 of 8 on mainnet). The way back has no record here.
//
// Two items may sit in a block body among the payments, on a network with a bridge, from the height `from` on:
//
//   5  release:  5 | first lock 8 | epoch 4 | count 2 | signers 1 | count x (to 32 | amount 8) | T x (ML-DSA 3309 | SLH-DSA 7856)
//   6  control:  6 | action 1 | sequence 4 | voidFrom 8 | signers 1 | k x (ML-DSA 3309 | SLH-DSA 7856)
//
// `signers` is a bitmap (bit i = signer i); the signature pairs follow in increasing signer order. A release carries exactly
// `threshold` pairs, a pause (action 1) exactly `pause`, a resume (action 2) exactly `resume`. Numbers are big-endian.
//
// What every signature covers: a label, the Nostra network (name and genesis), the signer set (its id), the source chain and
// vault, and the item's fields. A release also names its epoch (how many controls the chain had when it was signed), so a
// batch signed before a pause/resume can never come back.
//
// The rules of a block, in order:
//   1. first, at every height from `from` on: unless paused, every waiting batch whose wait is over is paid to its
//      addresses (oldest first), out of the reserve; releases older than the window stop counting against the limit;
//   2. then each bridge item in body order:
//      release: not paused; its epoch is the chain's count of controls; its first lock is the next one; at most
//        `per_block` batches a block; every amount within the vault's lock limits and no address with 12 zero bytes in
//        front; the window's total stays within the limit; the reserve has enough left; all named signers signed with
//        both keys. It then waits `wait` blocks (pending).
//      control: its sequence is the count of controls; a pause needs the bridge running and voids nothing; a resume needs it
//        paused, and voids every pending lock from `voidFrom` on (which must lie between the last paid lock and the next);
//        the opening resume of a bridge that starts paused may set where releases start (at or after the first lock).
//        Every batch a resume keeps waits the whole `wait` again from the resume's block.
//   Anything the rule refuses makes the whole block invalid.
use crate::bytes::{be, sha256, Hash};
use crate::rules::Network;
use crate::sig::{hash_verify, lattice_verify};

pub const RELEASE: u8 = 5;
pub const CONTROL: u8 = 6;
pub const PAUSE: u8 = 1;
pub const RESUME: u8 = 2;
const LATTICE_KEY: usize = 1952;
const HASH_KEY: usize = 32;
const LATTICE_SIG: usize = 3309;
const HASH_SIG: usize = 7856;
const PAIR: usize = LATTICE_SIG + HASH_SIG;
const ENTRY: usize = 40;
const RELEASE_HEAD: usize = 16;
const CONTROL_HEAD: usize = 15;
const COIN: u128 = 100_000_000;

#[derive(Clone, Debug)]
pub struct Signer {
    pub lattice: Vec<u8>,
    pub hash: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub from: u64,
    pub signers: Vec<Signer>,
    pub threshold: usize,
    pub pause: usize,
    pub resume: usize,
    pub wait: u64,
    pub window: u64,
    pub limit: u128,
    pub max_batch: usize,
    pub per_block: usize,
    pub min_amount: u128,
    pub max_amount: u128,
    pub close_height: Option<u64>,
    pub start_paused: bool,
    pub first_lock: u64,
    pub chain_id: u64,
    pub vault: [u8; 20],
    pub set_id: Hash,
}

impl Rule {
    // Mainnet's bridge: 6 of 8 to release, 2 to pause, 6 to resume, started paused, releases from lock 2 on (locks 0 and 1
    // were paid before the rule), vault v2 on Robinhood Chain (chain 4663); wait 30 blocks, 50 M N per 1,440 blocks, a
    // batch of 1 to 256 locks, 4 batches a block, 50 to 500,000 N a lock, no end.
    pub fn mainnet(from: u64, signers: Vec<Signer>) -> Result<Rule, String> {
        let mut vault = [0u8; 20];
        vault.copy_from_slice(&crate::bytes::unhex("3f44b762c7aabcfbc766149102e111d9b61ca1fb").unwrap());
        let mut rule = Rule {
            from,
            signers,
            threshold: 6,
            pause: 2,
            resume: 6,
            wait: 30,
            window: 1440,
            limit: 50_000_000 * COIN,
            max_batch: 256,
            per_block: 4,
            min_amount: 50 * COIN,
            max_amount: 500_000 * COIN,
            close_height: None,
            start_paused: true,
            first_lock: 2,
            chain_id: 4663,
            vault,
            set_id: [0; 32],
        };
        rule.check()?;
        rule.set_id = rule.make_set_id();
        Ok(rule)
    }

    // A rule that could release without a majority, or whose pause the honest signers couldn't reach, is refused.
    fn check(&self) -> Result<(), String> {
        let n = self.signers.len();
        if !(1..=8).contains(&n) {
            return Err("a bridge has 1 to 8 signers".into());
        }
        for s in &self.signers {
            if s.lattice.len() != LATTICE_KEY || s.hash.len() != HASH_KEY {
                return Err("each signer has a 1952-byte ML-DSA-65 key and a 32-byte SLH-DSA key".into());
            }
        }
        let mut keys: Vec<&[u8]> = self.signers.iter().flat_map(|s| [s.lattice.as_slice(), s.hash.as_slice()]).collect();
        keys.sort();
        keys.dedup();
        if keys.len() != 2 * n {
            return Err("two signers share a key".into());
        }
        if 2 * self.threshold <= n || self.threshold > n {
            return Err("the release threshold must be a majority".into());
        }
        let most_pause = n - self.threshold + usize::from(n == self.threshold);
        if self.pause < 1 || self.pause > most_pause {
            return Err("the pause must be reachable by the honest signers".into());
        }
        if self.resume < self.threshold || self.resume > n {
            return Err("a resume needs at least the release threshold".into());
        }
        if self.min_amount > self.max_amount || self.max_amount > self.limit {
            return Err("min amount <= max amount <= limit".into());
        }
        Ok(())
    }

    fn make_set_id(&self) -> Hash {
        let mut parts: Vec<Vec<u8>> = vec![
            b"Nostra bridge signers v1\n".to_vec(),
            vec![self.threshold as u8, self.pause as u8, self.resume as u8, self.signers.len() as u8],
        ];
        for s in &self.signers {
            parts.push(s.lattice.clone());
            parts.push(s.hash.clone());
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        sha256(&refs)
    }

    // A signer's fingerprint as the node's API shows it: SHA-256 of its two keys.
    pub fn fingerprints(&self) -> Vec<Hash> {
        self.signers.iter().map(|s| sha256(&[&s.lattice, &s.hash])).collect()
    }

    fn pairs_for(&self, action: u8) -> Option<usize> {
        match action {
            PAUSE => Some(self.pause),
            RESUME => Some(self.resume),
            _ => None,
        }
    }
}

// The mainnet signers from the file kept next to this code.
pub fn mainnet_signers() -> Result<Vec<Signer>, String> {
    let mut out = vec![];
    for line in include_str!("mainnet-bridge-signers.txt").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (a, b) = line.split_once(' ').ok_or("bad signer line")?;
        out.push(Signer {
            lattice: crate::bytes::unhex(a).ok_or("bad signer hex")?,
            hash: crate::bytes::unhex(b).ok_or("bad signer hex")?,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Pair {
    pub index: usize,
    pub lattice: Vec<u8>,
    pub hash: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum Item {
    Release { first: u64, epoch: u32, entries: Vec<(Hash, u128)>, signers: u8, pairs: Vec<Pair>, message: Vec<u8>, id: Hash, total: u128 },
    Control { action: u8, sequence: u32, void_from: u64, signers: u8, pairs: Vec<Pair>, message: Vec<u8>, id: Hash },
}

impl Item {
    pub fn id(&self) -> Hash {
        match self {
            Item::Release { id, .. } | Item::Control { id, .. } => *id,
        }
    }
    fn parts(&self) -> (&[Pair], &[u8]) {
        match self {
            Item::Release { pairs, message, .. } | Item::Control { pairs, message, .. } => (pairs, message),
        }
    }
}

// The size of the bridge item starting at `at`, or None if none can start there on this network.
pub fn size_at(body: &[u8], at: usize, network: &Network) -> Option<usize> {
    let rule = network.bridge.as_ref()?;
    match body[at] {
        RELEASE => {
            if at + RELEASE_HEAD > body.len() {
                return None;
            }
            let count = be(&body[at + 13..at + 15]) as usize;
            if count < 1 || count > rule.max_batch {
                return None;
            }
            Some(RELEASE_HEAD + ENTRY * count + rule.threshold * PAIR)
        }
        CONTROL => {
            if at + 2 > body.len() {
                return None;
            }
            Some(CONTROL_HEAD + rule.pairs_for(body[at + 1])? * PAIR)
        }
        _ => None,
    }
}

// What the signatures cover besides an item's own fields.
fn domain(network: &Network, rule: &Rule) -> Vec<u8> {
    let mut d = format!("{}\n", network.name).into_bytes();
    d.extend_from_slice(&network.genesis);
    d.extend_from_slice(&rule.set_id);
    d.extend_from_slice(&rule.chain_id.to_be_bytes());
    d.extend_from_slice(&rule.vault);
    d
}

pub fn release_message(network: &Network, rule: &Rule, first: u64, epoch: u32, entries: &[(Hash, u128)]) -> Vec<u8> {
    let mut m = b"Nostra bridge release v2\n".to_vec();
    m.extend(domain(network, rule));
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&first.to_be_bytes());
    m.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (to, amount) in entries {
        m.extend_from_slice(to);
        m.extend_from_slice(&(*amount as u64).to_be_bytes());
    }
    m
}

pub fn control_message(network: &Network, rule: &Rule, action: u8, sequence: u32, void_from: u64) -> Vec<u8> {
    let mut m = b"Nostra bridge control v1\n".to_vec();
    m.extend(domain(network, rule));
    m.push(action);
    m.extend_from_slice(&sequence.to_be_bytes());
    m.extend_from_slice(&void_from.to_be_bytes());
    m
}

fn pairs(bytes: &[u8], at: usize, bits: u8, need: usize, rule: &Rule) -> Result<Vec<Pair>, String> {
    let n = rule.signers.len();
    if n < 8 && (bits as usize) >> n != 0 {
        return Err("a bridge item names a signer outside the set".into());
    }
    if bits.count_ones() as usize != need {
        return Err(format!("a bridge item must carry exactly {need} signers"));
    }
    Ok((0..8)
        .filter(|i| bits >> i & 1 == 1)
        .enumerate()
        .map(|(k, index)| {
            let start = at + k * PAIR;
            Pair { index, lattice: bytes[start..start + LATTICE_SIG].to_vec(), hash: bytes[start + LATTICE_SIG..start + PAIR].to_vec() }
        })
        .collect())
}

// Reads one bridge item. Its form only: no state, no signature checked yet.
pub fn decode_item(bytes: &[u8], network: &Network) -> Result<Item, String> {
    let rule = network.bridge.as_ref().ok_or("this network has no bridge")?;
    if size_at(bytes, 0, network) != Some(bytes.len()) {
        return Err("a bridge item has the wrong size".into());
    }
    if bytes[0] == RELEASE {
        let first = be(&bytes[1..9]) as u64;
        let epoch = be(&bytes[9..13]) as u32;
        let count = be(&bytes[13..15]) as usize;
        let bits = bytes[15];
        let entries: Vec<(Hash, u128)> = (0..count)
            .map(|i| {
                let at = RELEASE_HEAD + i * ENTRY;
                (bytes[at..at + 32].try_into().unwrap(), be(&bytes[at + 32..at + 40]))
            })
            .collect();
        let pairs = pairs(bytes, RELEASE_HEAD + count * ENTRY, bits, rule.threshold, rule)?;
        let message = release_message(network, rule, first, epoch, &entries);
        let total = entries.iter().map(|e| e.1).sum();
        return Ok(Item::Release { first, epoch, id: sha256(&[&message]), entries, signers: bits, pairs, message, total });
    }
    let action = bytes[1];
    let sequence = be(&bytes[2..6]) as u32;
    let void_from = be(&bytes[6..14]) as u64;
    let bits = bytes[14];
    let pairs = pairs(bytes, CONTROL_HEAD, bits, rule.pairs_for(action).unwrap(), rule)?;
    if action == PAUSE && void_from != 0 {
        return Err("a pause voids nothing: its voidFrom must be 0".into());
    }
    let message = control_message(network, rule, action, sequence, void_from);
    Ok(Item::Control { action, sequence, void_from, id: sha256(&[&message]), signers: bits, pairs, message })
}

// Every signer the item names signed its message with both keys.
pub fn signatures_valid(item: &Item, rule: &Rule) -> bool {
    let (pairs, message) = item.parts();
    pairs.iter().all(|p| {
        let key = &rule.signers[p.index];
        lattice_verify(&key.lattice, message, &p.lattice, &[]) && hash_verify(&key.hash, message, &p.hash, &[])
    })
}

// ---- the state ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub first: u64,
    pub entries: Vec<(Hash, u128)>,
    pub total: u128,
    pub at: u64, // the block it waits from
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub next: u64,     // the next lock a release must start at
    pub credited: u64, // every lock below it is paid
    pub pending: Vec<Batch>,
    pub claimed: u128,        // paid out of the reserve
    pub pending_amount: u128, // released but still waiting
    pub voided: u128,
    pub paused: bool,
    pub controls: u32,
    pub recent: Vec<(u64, u128)>, // (height, amount released there) inside the window
    pub batches: usize,           // release batches in the block being applied
}

impl State {
    pub fn initial(rule: Option<&Rule>) -> State {
        let first = rule.map(|r| r.first_lock).unwrap_or(0);
        State {
            next: first,
            credited: first,
            pending: vec![],
            claimed: 0,
            pending_amount: 0,
            voided: 0,
            paused: rule.is_some_and(|r| r.start_paused),
            controls: 0,
            recent: vec![],
            batches: 0,
        }
    }
    pub fn reserve_left(&self, network: &Network) -> u128 {
        network.reserve - self.claimed - self.pending_amount
    }
    // N released in blocks height - window + 1 ..= height (voided ones count too).
    pub fn window_used(&self, height: u64, rule: &Rule) -> u128 {
        self.recent.iter().filter(|(h, _)| h + rule.window > height).map(|(_, a)| a).sum()
    }
}

// Step 1 of every block from `from` on. Gives the new state and the payments (address, amount) it makes.
pub fn start_block(state: &State, height: u64, rule: &Rule) -> (State, Vec<(Hash, u128)>) {
    let mut s = state.clone();
    let mut credits = vec![];
    if !s.paused {
        while let Some(batch) = s.pending.first() {
            if batch.at + rule.wait > height {
                break;
            }
            let batch = s.pending.remove(0);
            credits.extend(batch.entries.iter().cloned());
            s.credited = batch.first + batch.entries.len() as u64;
            s.claimed += batch.total;
            s.pending_amount -= batch.total;
        }
    }
    s.recent.retain(|(h, _)| h + rule.window > height);
    s.batches = 0;
    (s, credits)
}

pub fn apply_release(state: &State, item: &Item, height: u64, network: &Network, verify: bool) -> Result<State, String> {
    let rule = network.bridge.as_ref().ok_or("this network has no bridge")?;
    let Item::Release { first, epoch, entries, total, .. } = item else { return Err("not a release".into()) };
    if height < rule.from {
        return Err("the bridge is not on yet at this height".into());
    }
    if rule.close_height.is_some_and(|c| height > c) {
        return Err("the bridge has closed".into());
    }
    if state.paused {
        return Err("the bridge is paused".into());
    }
    if *epoch != state.controls {
        return Err(format!("release signed in epoch {epoch}, the bridge is in epoch {}", state.controls));
    }
    if *first != state.next {
        return Err(format!("the next lock to release is {}, not {first}", state.next));
    }
    if state.batches >= rule.per_block {
        return Err(format!("a block takes at most {} release batches", rule.per_block));
    }
    for (to, amount) in entries {
        if *amount < rule.min_amount || *amount > rule.max_amount {
            return Err("a release entry is outside the vault's lock limits".into());
        }
        if to[..12].iter().all(|b| *b == 0) {
            return Err("a release entry pays an address the vault would refuse".into());
        }
    }
    if state.window_used(height, rule) + total > rule.limit {
        return Err("the window's limit is full".into());
    }
    if *total > state.reserve_left(network) {
        return Err("the reserve has too little left".into());
    }
    if verify && !signatures_valid(item, rule) {
        return Err("a release batch without valid signatures from the signers it names".into());
    }
    let mut s = state.clone();
    match s.recent.last_mut() {
        Some((h, a)) if *h == height => *a += total,
        _ => s.recent.push((height, *total)),
    }
    s.pending.push(Batch { first: *first, entries: entries.clone(), total: *total, at: height });
    s.next += entries.len() as u64;
    s.pending_amount += total;
    s.batches += 1;
    Ok(s)
}

pub fn apply_control(state: &State, item: &Item, height: u64, network: &Network, verify: bool) -> Result<State, String> {
    let rule = network.bridge.as_ref().ok_or("this network has no bridge")?;
    let Item::Control { action, sequence, void_from, .. } = item else { return Err("not a control".into()) };
    if height < rule.from {
        return Err("the bridge is not on yet at this height".into());
    }
    if *sequence != state.controls {
        return Err(format!("the next control is number {}, not {sequence}", state.controls));
    }
    if *action == PAUSE && state.paused {
        return Err("the bridge is already paused".into());
    }
    if *action == RESUME && !state.paused {
        return Err("the bridge is not paused".into());
    }
    let opening = *action == RESUME && rule.start_paused && state.controls == 0;
    if opening && *void_from < state.next {
        return Err(format!("the opening resume starts at lock {} or later", state.next));
    }
    if *action == RESUME && !opening && (*void_from < state.credited || *void_from > state.next) {
        return Err("a resume can only void pending locks".into());
    }
    if verify && !signatures_valid(item, rule) {
        return Err("a control without valid signatures from the signers it names".into());
    }
    let mut s = state.clone();
    s.controls += 1;
    s.paused = *action == PAUSE;
    if *action == PAUSE {
        return Ok(s);
    }
    if opening {
        s.next = *void_from;
        s.credited = *void_from;
        return Ok(s);
    }
    // A resume: every pending lock from voidFrom on goes back to the reserve; every batch kept waits again from here.
    let mut kept = vec![];
    let mut voided = 0u128;
    for batch in &state.pending {
        let mut b = batch.clone();
        b.at = height;
        let keep = void_from.saturating_sub(b.first).min(b.entries.len() as u64) as usize;
        voided += b.entries[keep..].iter().map(|e| e.1).sum::<u128>();
        b.entries.truncate(keep);
        b.total = b.entries.iter().map(|e| e.1).sum();
        if !b.entries.is_empty() {
            kept.push(b);
        }
    }
    s.pending = kept;
    s.pending_amount -= voided;
    s.voided += voided;
    s.next = *void_from;
    Ok(s)
}

// For the report: amounts in whole N with 8 decimals.
pub fn coins(units: u128) -> String {
    format!("{}.{:08}", units / COIN, units % COIN)
}

