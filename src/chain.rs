// The chain this verifier follows: every block on it fully checked, every account's balance, and undo for a
// chain change at the tip. Written from the rules, not translated line by line from chain.js.
use std::collections::HashMap;

use num_bigint::BigUint;
use num_traits::Zero;

use crate::block::{decode_block, pow_hash, Block, Header, Keys, Kind, Payment, HEADER_SIZE};
use crate::bytes::Hash;
use crate::difficulty::{earliest_time, next_target, work_of};
use crate::rules::{Network, MAX_AHEAD, REWARD_WAIT};
use crate::sig::check_payment;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u128, // without rewards that can't be spent yet
    pub nonce: u128,
    pub keys: Vec<Keys>, // every key pair it used, oldest first
}

#[derive(Clone, Debug)]
pub struct Record {
    pub id: Hash,
    pub kind: Kind,
    pub from: Hash,
    pub to: Hash,
    pub amount: u128,
    pub fee: u128,
    pub nonce: u128,
    pub generation: u64,
    pub height: u64,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: Hash,
    pub header: [u8; HEADER_SIZE],
    pub height: u64,
    pub time: i64,
    pub miner: Hash,
    pub nonce: u64,
    pub previous: Hash,
    pub payments_hash: Hash,
    pub difficulty: BigUint, // the work the target asked for, easing included
    pub work: BigUint,       // all the chain's work up to this block
    pub reward: u128,        // what its miner is paid, fees not included
    pub burned: u128,
    pub fees: u128,
    pub size: usize,
    pub records: Vec<Record>,
    pub before: Vec<(Hash, Option<Account>)>, // for undo
}

#[derive(Clone)]
pub struct Chain {
    pub network: Network,
    pub best: Vec<Entry>,
    pub accounts: HashMap<Hash, Account>,
    pub history: HashMap<Hash, u64>, // payments each address took part in
    pub sent: HashMap<Hash, u128>,   // amounts each address sent, fees not counted
    pub rewards_paid: u128,          // added up block by block, to check against the schedule's formula
    pub burned_total: u128,
    pub signatures_checked: u64,
}

impl Chain {
    pub fn new(network: Network) -> Chain {
        let genesis = Entry {
            id: network.genesis,
            header: [0; HEADER_SIZE],
            height: 0,
            time: network.start_time,
            miner: [0; 32],
            nonce: 0,
            previous: [0; 32],
            payments_hash: [0; 32],
            difficulty: BigUint::zero(),
            work: BigUint::zero(),
            reward: 0,
            burned: 0,
            fees: 0,
            size: 0,
            records: vec![],
            before: vec![],
        };
        Chain {
            network,
            best: vec![genesis],
            accounts: HashMap::new(),
            history: HashMap::new(),
            sent: HashMap::new(),
            rewards_paid: 0,
            burned_total: 0,
            signatures_checked: 0,
        }
    }

    pub fn tip(&self) -> &Entry {
        self.best.last().unwrap()
    }

    pub fn next_target(&self, time: Option<i64>) -> BigUint {
        next_target(&self.network, &self.best, self.tip().height, time)
    }

    // Balance as the API shows it: with the rewards of the newest blocks that can't be spent yet.
    pub fn waiting_for(&self, address: &Hash) -> u128 {
        let start = (self.best.len() as i64 - REWARD_WAIT as i64 + 1).max(1) as usize;
        self.best[start..].iter().filter(|e| &e.miner == address).map(|e| e.reward + e.fees).sum()
    }
    pub fn waiting(&self) -> u128 {
        let start = (self.best.len() as i64 - REWARD_WAIT as i64 + 1).max(1) as usize;
        self.best[start..].iter().map(|e| e.reward + e.fees).sum()
    }

    // Checks a block on top of the tip with every rule, and adds it. Changes nothing if it breaks one.
    // `now`: this computer's clock, for the "not too far ahead" rule.
    pub fn add(&mut self, bytes: &[u8], now: i64) -> Result<&Entry, String> {
        let Block { header, payments, size } = decode_block(bytes, &self.network)?;
        let parent = self.tip();
        if header.previous != parent.id || header.height != parent.height + 1 {
            return Err(format!("block {} doesn't follow our tip {}", header.height, parent.height));
        }
        if header.time < earliest_time(&self.network, &self.best, parent.height) {
            return Err("block time is too old".into());
        }
        if let Some(agreed) = self.network.checkpoint(header.height) {
            if agreed != &header.id {
                return Err("not the checkpoint block".into());
            }
        }
        if header.time > now + MAX_AHEAD {
            return Err("block time is too far ahead".into());
        }
        let target = next_target(&self.network, &self.best, parent.height, Some(header.time));
        if pow_hash(&header.bytes) > target {
            return Err("not enough proof of work".into());
        }
        let difficulty = work_of(&target);
        let work = &parent.work + &difficulty;
        let fees: u128 = payments.iter().map(|p| p.fee).sum();
        let mut entry = Entry {
            id: header.id,
            header: header.bytes,
            height: header.height,
            time: header.time,
            miner: header.miner,
            nonce: header.nonce,
            previous: header.previous,
            payments_hash: header.payments,
            difficulty,
            work,
            reward: self.network.reward_at(header.height),
            burned: self.network.burned_at(header.height),
            fees,
            size,
            records: vec![],
            before: vec![],
        };
        self.apply(&mut entry, &payments)?;
        self.rewards_paid += entry.reward;
        self.burned_total += entry.burned;
        self.best.push(entry);
        Ok(self.tip())
    }

    // The payments in order, then the reward of the block REWARD_WAIT - 1 below. All or nothing.
    pub fn apply(&mut self, entry: &mut Entry, payments: &[Payment]) -> Result<(), String> {
        let mut changed: HashMap<Hash, Account> = HashMap::new();
        let mut order: Vec<Hash> = vec![];
        let get = |changed: &HashMap<Hash, Account>, accounts: &HashMap<Hash, Account>, a: &Hash| {
            changed.get(a).or_else(|| accounts.get(a)).cloned().unwrap_or_default()
        };
        let mut records = vec![];
        let mut checked = 0;
        for (index, p) in payments.iter().enumerate() {
            let refuse = |why: &str| Err(format!("payment {index} in block {}: {why}", entry.height));
            let sender = get(&changed, &self.accounts, &p.from);
            if p.nonce != sender.nonce {
                return refuse("wrong counter");
            }
            if p.expires != 0 && entry.height > p.expires {
                return refuse("expired");
            }
            if sender.balance < p.amount + p.fee {
                return refuse("not enough coins");
            }
            // Which keys must have signed it, and the account's keys after it.
            let current = sender.keys.last();
            let mut keys = sender.keys.clone();
            let signer = match (&p.carried, current) {
                (Some(own), Some(current)) if own != current => return refuse("signed with keys the account no longer uses"),
                (Some(_), Some(current)) => current.clone(),
                (Some(own), None) => {
                    keys = vec![own.clone()]; // the first payment stores the keys
                    own.clone()
                }
                (None, Some(current)) => current.clone(),
                (None, None) => return refuse("the account's keys aren't on the chain, so it must carry them"),
            };
            let generation = keys.len() as u64 - 1;
            if p.kind == Kind::KeyChange {
                if p.generation != Some(generation) {
                    return refuse("key change for the wrong key generation");
                }
                let next = p.new_keys.clone().unwrap();
                if keys.contains(&next) {
                    return refuse("key change to keys used before");
                }
                keys.push(next);
            }
            if !check_payment(p, &signer) {
                return refuse("bad signature");
            }
            checked += 1;
            if !changed.contains_key(&p.from) {
                order.push(p.from);
            }
            changed.insert(p.from, Account { balance: sender.balance - p.amount - p.fee, nonce: p.nonce + 1, keys });
            if p.amount != 0 {
                let mut to = get(&changed, &self.accounts, &p.to);
                to.balance += p.amount;
                if !changed.contains_key(&p.to) {
                    order.push(p.to);
                }
                changed.insert(p.to, to);
            }
            records.push(Record {
                id: p.id,
                kind: p.kind,
                from: p.from,
                to: p.to,
                amount: p.amount,
                fee: p.fee,
                nonce: p.nonce,
                generation,
                height: entry.height,
            });
        }
        // This reward can be spent from the next block on.
        let rewarded = entry.height as i64 - REWARD_WAIT as i64 + 1;
        if rewarded > 0 {
            // (always on our chain; the self-test may ask about a height above the tip)
            let Some(paid) = self.best.get(rewarded as usize) else { return Err("no such block below".into()) };
            let (miner, amount) = (paid.miner, paid.reward + paid.fees);
            let mut account = get(&changed, &self.accounts, &miner);
            account.balance += amount;
            if !changed.contains_key(&miner) {
                order.push(miner);
            }
            changed.insert(miner, account);
        }
        entry.before = order.iter().map(|a| (*a, self.accounts.get(a).cloned())).collect();
        for address in order {
            self.accounts.insert(address, changed.remove(&address).unwrap());
        }
        for r in &records {
            *self.history.entry(r.from).or_default() += 1;
            if r.to != r.from {
                *self.history.entry(r.to).or_default() += 1;
            }
            if r.amount != 0 {
                *self.sent.entry(r.from).or_default() += r.amount;
            }
        }
        entry.records = records;
        self.signatures_checked += checked * 2;
        Ok(())
    }

    // Takes the newest block off the chain.
    pub fn undo(&mut self) -> Entry {
        assert!(self.best.len() > 1, "can't undo the genesis");
        let entry = self.best.pop().unwrap();
        for (address, account) in &entry.before {
            match account {
                Some(account) => self.accounts.insert(*address, account.clone()),
                None => self.accounts.remove(address),
            };
        }
        for r in &entry.records {
            for a in if r.to != r.from { vec![r.from, r.to] } else { vec![r.from] } {
                let count = self.history.get_mut(&a).unwrap();
                *count -= 1;
                if *count == 0 {
                    self.history.remove(&a);
                }
            }
            if r.amount != 0 {
                let left = self.sent[&r.from] - r.amount;
                if left == 0 {
                    self.sent.remove(&r.from);
                } else {
                    self.sent.insert(r.from, left);
                }
            }
        }
        self.rewards_paid -= entry.reward;
        self.burned_total -= entry.burned;
        entry
    }

    pub fn height_of(&self, id: &Hash) -> Option<u64> {
        self.best.iter().rposition(|e| &e.id == id).map(|h| h as u64)
    }

    // All the work of a branch that leaves our chain after block `fork`, from its headers alone: each one is checked
    // with every header rule (proof of work too). Our chain isn't touched.
    pub fn branch_work(&self, fork: u64, headers: &[Header], now: i64) -> Result<BigUint, String> {
        let mut branch = Chain::new(self.network.clone());
        branch.best = self.best[..=fork as usize].iter().map(|e| Entry { records: vec![], before: vec![], ..e.clone() }).collect();
        for header in headers {
            branch.add_from_api(&header.bytes, &[], now).map_err(|e| format!("header {}: {e}", header.height))?;
        }
        Ok(branch.tip().work.clone())
    }

    // For a chain whose raw blocks we can't download (the testnet, from its web API): the header is rebuilt from the
    // API's fields and checked with every header rule (id, parent, time, checkpoint, proof of work, difficulty), and
    // the payments are applied from the API's view of them: counters, balances, key generations, fees and rewards.
    // Their signatures and expiry can't be checked this way, because the API doesn't give the signed bytes.
    pub fn add_from_api(&mut self, header: &[u8], views: &[Record], now: i64) -> Result<&Entry, String> {
        let header = crate::block::decode_header(header)?;
        let parent = self.tip();
        if header.previous != parent.id || header.height != parent.height + 1 {
            return Err(format!("block {} doesn't follow our tip {}", header.height, parent.height));
        }
        if header.time < earliest_time(&self.network, &self.best, parent.height) {
            return Err("block time is too old".into());
        }
        if let Some(agreed) = self.network.checkpoint(header.height) {
            if agreed != &header.id {
                return Err("not the checkpoint block".into());
            }
        }
        if header.time > now + MAX_AHEAD {
            return Err("block time is too far ahead".into());
        }
        let target = next_target(&self.network, &self.best, parent.height, Some(header.time));
        if pow_hash(&header.bytes) > target {
            return Err("not enough proof of work".into());
        }
        let difficulty = work_of(&target);
        let mut entry = Entry {
            id: header.id,
            header: header.bytes,
            height: header.height,
            time: header.time,
            miner: header.miner,
            nonce: header.nonce,
            previous: header.previous,
            payments_hash: header.payments,
            work: &parent.work + &difficulty,
            difficulty,
            reward: self.network.reward_at(header.height),
            burned: self.network.burned_at(header.height),
            fees: views.iter().map(|v| v.fee).sum(),
            size: 0,
            records: vec![],
            before: vec![],
        };
        let mut changed: HashMap<Hash, Account> = HashMap::new();
        let mut order = vec![];
        let get = |changed: &HashMap<Hash, Account>, accounts: &HashMap<Hash, Account>, a: &Hash| {
            changed.get(a).or_else(|| accounts.get(a)).cloned().unwrap_or_default()
        };
        let placeholder = || Keys { lattice: vec![], hash: vec![] };
        for (index, v) in views.iter().enumerate() {
            let refuse = |why: &str| Err(format!("payment {index} in block {}: {why}", entry.height));
            let sender = get(&changed, &self.accounts, &v.from);
            if v.nonce != sender.nonce {
                return refuse("wrong counter");
            }
            if sender.balance < v.amount + v.fee {
                return refuse("not enough coins");
            }
            let mut keys = sender.keys.clone();
            if keys.is_empty() {
                keys.push(placeholder()); // its first payment carries its keys and stores them
            }
            let generation = keys.len() as u64 - 1;
            if v.generation != generation {
                return refuse("wrong key generation");
            }
            if v.kind == Kind::KeyChange {
                keys.push(placeholder());
            }
            if !changed.contains_key(&v.from) {
                order.push(v.from);
            }
            changed.insert(v.from, Account { balance: sender.balance - v.amount - v.fee, nonce: v.nonce + 1, keys });
            if v.amount != 0 {
                let mut to = get(&changed, &self.accounts, &v.to);
                to.balance += v.amount;
                if !changed.contains_key(&v.to) {
                    order.push(v.to);
                }
                changed.insert(v.to, to);
            }
            entry.records.push(v.clone());
        }
        let rewarded = entry.height as i64 - REWARD_WAIT as i64 + 1;
        if rewarded > 0 {
            let paid = &self.best[rewarded as usize];
            let (miner, amount) = (paid.miner, paid.reward + paid.fees);
            let mut account = get(&changed, &self.accounts, &miner);
            account.balance += amount;
            if !changed.contains_key(&miner) {
                order.push(miner);
            }
            changed.insert(miner, account);
        }
        entry.before = order.iter().map(|a| (*a, self.accounts.get(a).cloned())).collect();
        for address in order {
            self.accounts.insert(address, changed.remove(&address).unwrap());
        }
        for r in &entry.records {
            *self.history.entry(r.from).or_default() += 1;
            if r.to != r.from {
                *self.history.entry(r.to).or_default() += 1;
            }
            if r.amount != 0 {
                *self.sent.entry(r.from).or_default() += r.amount;
            }
        }
        self.rewards_paid += entry.reward;
        self.burned_total += entry.burned;
        self.best.push(entry);
        Ok(self.tip())
    }
}

