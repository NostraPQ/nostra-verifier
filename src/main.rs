// nostra-rs: a second Nostra node, written in Rust. For now it is a verifier: it downloads every block from one
// node as a plain peer, checks each block and payment with the chain's rules, and compares its results with the
// JavaScript node's web API. It never mines, never sends a payment, and keeps no keys.
//
//   nostra-rs acvp [vectors folder]
//   nostra-rs sync --network mainnet --peer seed1.nostra.sh:4200 [--api URL] [--follow MINUTES]   (or testnet, rehearsal)
//   nostra-rs file --network testnet <blocks.dat> [--api URL] [--then-api]
//   nostra-rs selftest [blocks.dat]
//   nostra-rs fuzz-make [payments] [blocks.dat]
//   nostra-rs randomx
//   nostra-rs mainnet-test [blocks.dat]
mod api;
mod block;
mod bridge;
mod bytes;
mod chain;
mod difficulty;
mod peer;
mod randomx;
mod rules;
mod sig;
mod store;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bytes::{hex, unhex, Hash};
use chain::Chain;
use store::Store;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn option(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

// Refuses what this command doesn't know: a mistyped --api would otherwise give a report without the comparison.
// `with_value`: options followed by a value. `alone`: options without one. Returns the other words.
fn words(args: &[String], with_value: &[&str], alone: &[&str], most: usize) -> Result<Vec<String>, String> {
    let mut words = vec![];
    let mut seen = vec![];
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        if arg.starts_with("--") {
            if seen.contains(&arg) {
                return Err(format!("{arg} is given twice"));
            }
            seen.push(arg);
        }
        if with_value.contains(&arg.as_str()) {
            if rest.next().is_none_or(|value| value.is_empty() || value.starts_with("--")) {
                return Err(format!("{arg} needs a value"));
            }
        } else if arg.starts_with('-') && !alone.contains(&arg.as_str()) {
            return Err(format!("unknown option {arg}"));
        } else if !arg.starts_with('-') {
            words.push(arg.clone());
        }
    }
    if words.len() > most {
        return Err(format!("one word too many: {}", words[most]));
    }
    Ok(words)
}

fn api_from(args: &[String]) -> Option<String> {
    option(args, "--api").map(|api| api.trim_end_matches('/').to_string())
}

// data/ and out/ are made in the folder it runs from.
fn here() -> PathBuf {
    PathBuf::from(".")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("acvp") => words(&args, &[], &[], 1).and_then(|w| acvp(w.first().map(PathBuf::from).unwrap_or_else(|| here().join("vectors")))),
        Some("sync") => sync(&args),
        Some("file") => file(&args),
        Some("selftest") => words(&args, &[], &[], 1).and_then(|w| selftest(w.first().map(PathBuf::from))),
        Some("fuzz-make") => words(&args, &[], &[], 2).and_then(|w| {
            let count = w.first().map_or(Ok(60), |n| n.parse().ok().filter(|n| *n > 0).ok_or(format!("{n} is not a number of payments")))?;
            fuzz_make(count, w.get(1).map(PathBuf::from))
        }),
        Some("randomx") => words(&args, &[], &[], 0).and_then(|_| randomx_check()),
        Some("mainnet-test") => words(&args, &[], &[], 1).and_then(|w| mainnet_test(w.first().map(PathBuf::from))),
        _ => Err("usage: nostra-rs acvp [folder] | sync --network mainnet|testnet|rehearsal --peer host:port [--api URL] [--follow MINUTES] | file --network testnet <blocks.dat> [--api URL] [--then-api] | selftest [blocks.dat] | fuzz-make [payments] [blocks.dat] | randomx | mainnet-test [blocks.dat]".into()),
    };
    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn network_from(args: &[String]) -> Result<rules::Network, String> {
    let key = option(args, "--network").unwrap_or_else(|| "rehearsal".into());
    let network = rules::network(&key).ok_or(format!("unknown network {key}"))?;
    let genesis = hex(&network.genesis);
    if !network.expected_genesis.is_empty() && genesis != network.expected_genesis {
        return Err(format!("the rules give genesis {genesis}, but the network's is {}", network.expected_genesis));
    }
    println!("Network {} ({}), genesis {genesis}", network.name, network.key);
    if let Some(s) = &network.randomx {
        let n = randomx::self_check()?;
        println!("RandomX from block {} (difficulty restarting at {} tries a block); RandomX's own {n} test vectors give the right hashes here", s.from, s.start_work);
    }
    if let Some(rule) = &network.bridge {
        // The signer set's id as the node's rules and its API name it: a wrong key copied here would change it.
        const MAINNET_SET_ID: &str = "2894789e1c648e96e9520b5a2e4e76a6988ac129c9edc9f04814c7c674bf71e7";
        if network.key == "mainnet" && hex(&rule.set_id) != MAINNET_SET_ID {
            return Err(format!("the bridge signer set gives id {}, not {MAINNET_SET_ID}", hex(&rule.set_id)));
        }
        println!("Bridge from block {}: {} of {} signers to release, {} to pause, {} to resume, set {}", rule.from, rule.threshold, rule.signers.len(), rule.pause, rule.resume, hex(&rule.set_id));
    }
    Ok(network)
}

// RandomX's own test vectors through this build, and how long one light-mode hash takes here.
fn randomx_check() -> Result<(), String> {
    let started = Instant::now();
    let n = randomx::self_check()?;
    println!("RandomX v1.2.1: {n} of {n} of its own test vectors give the right hash ({:.2}s, the first builds a 256 MiB cache)", started.elapsed().as_secs_f64());
    let started = Instant::now();
    for i in 0..50u8 {
        randomx::raw_hash(b"test key 000", &[i; 117])?;
    }
    println!("50 hashes of 117 bytes with one key: {:.1} ms a hash", started.elapsed().as_secs_f64() * 20.0);
    Ok(())
}

// NIST's ACVP answers for both signatures, from the same files the JavaScript node's tests use.
fn acvp(folder: PathBuf) -> Result<(), String> {
    let mut failed = 0;
    for (file, lattice) in [("acvp-ml-dsa-65.json", true), ("acvp-slh-dsa-sha2-128s.json", false)] {
        let path = folder.join(file);
        let data: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?).map_err(|e| e.to_string())?;
        let cases = data["cases"].as_array().ok_or("no cases")?;
        let (mut right, mut skipped) = (0, 0);
        for c in cases {
            // A case that can't be read must not count as "refused, as NIST says".
            let bad = |k: &str| format!("{file} case {}: no {k}", c["tcId"]);
            let field = |k: &str| c[k].as_str().and_then(unhex).ok_or(bad(k));
            let (pk, message, signature, context) = (field("pk")?, field("message")?, field("signature")?, field("context")?);
            let internal = c["internal"].as_bool().ok_or(bad("internal"))?;
            let expected = c["passed"].as_bool().ok_or(bad("passed"))?;
            let answer = match (lattice, internal) {
                (true, false) => sig::lattice_verify(&pk, &message, &signature, &context),
                (true, true) => sig::lattice_verify_internal(&pk, &message, &signature),
                (false, false) => sig::hash_verify(&pk, &message, &signature, &context),
                // The SLH-DSA library only has the plain entry point, which builds M' = 0 | len(ctx) | ctx | M itself.
                // An internal case whose M' has that shape can still be run through it; others are skipped.
                (false, true) => match message.as_slice() {
                    [0, len, rest @ ..] if rest.len() >= *len as usize => {
                        sig::hash_verify(&pk, &rest[*len as usize..], &signature, &rest[..*len as usize])
                    }
                    _ => {
                        skipped += 1;
                        continue;
                    }
                },
            };
            if answer == expected {
                right += 1;
            } else {
                failed += 1;
                println!("  {file} case {}: got {answer}, NIST says {expected}", c["tcId"]);
            }
        }
        if cases.len() == skipped {
            return Err(format!("{file}: no case was checked"));
        }
        println!("{file}: {right} of {} cases give NIST's answer{}", cases.len() - skipped, if skipped > 0 { format!(" ({skipped} internal-only cases skipped)") } else { String::new() });
    }
    if failed > 0 {
        return Err(format!("{failed} ACVP cases differ"));
    }
    Ok(())
}

fn progress(chain: &Chain, started: Instant) {
    let tip = chain.tip();
    if tip.height % 100 == 0 {
        println!(
            "  block {} checked ({} signatures so far, {:.0}s)",
            tip.height,
            chain.signatures_checked,
            started.elapsed().as_secs_f64()
        );
    }
}

fn sync(args: &[String]) -> Result<(), String> {
    words(args, &["--network", "--peer", "--data", "--api", "--follow"], &[], 0)?;
    let network = network_from(args)?;
    let peer_address = option(args, "--peer").ok_or("--peer host:port is needed")?;
    let folder = option(args, "--data").map(PathBuf::from).unwrap_or_else(|| here().join("data").join(network.key));
    let api = api_from(args);
    let follow: u64 = option(args, "--follow").map_or(Ok(0), |m| m.parse().ok().filter(|m| *m <= 525_600).ok_or(format!("--follow {m}: give whole minutes, at most a year")))?;
    let mut chain = Chain::new(network);
    let (mut store, saved) = Store::open(&folder)?;
    let started = Instant::now();
    if !saved.is_empty() {
        println!("Checking {} blocks saved in {} ...", saved.len(), store.path.display());
    }
    let mut kept = 0;
    for bytes in &saved {
        match chain.add(bytes, now()) {
            Ok(_) => kept += 1,
            Err(e) => {
                println!("  saved block {} not taken ({e}); it and the rest are fetched again", chain.tip().height + 1);
                break;
            }
        }
        progress(&chain, started);
    }
    if kept < saved.len() {
        store.set_aside(kept)?;
    }
    drop(saved);
    println!("Connecting to {peer_address} as a plain peer (no mining, nothing sent but requests) ...");
    let mut peer = dial(&peer_address, &chain)?;
    let mut redials = 0;
    let added = sync_with_redial(&mut peer, &peer_address, &mut chain, &mut store, started, &mut redials)?;
    if redials > 0 {
        println!("The other node closed the link {redials} time(s) (a busy node makes room that way); each time it was dialled again and the download went on from our tip, every block still checked once, in order.");
    }
    let tip = chain.tip();
    println!(
        "Caught up: {} new blocks, tip {} at height {}, {} signatures checked, {:.0}s",
        added,
        hex(&tip.id),
        tip.height,
        chain.signatures_checked,
        started.elapsed().as_secs_f64()
    );
    let mut report = api::Report::new();
    let mut lost = None; // why the connection to the other node, or following it, ended early
    if let Some(api) = &api {
        peer.uncompared = Some(1); // everything, the saved blocks too
        compare_all(&mut peer, &mut chain, &mut store, api, 6, &mut lost, &mut report);
    }
    // Keep following the chain for a while: every new block is checked, and the state compared again.
    let until = Instant::now() + Duration::from_secs(follow * 60);
    while lost.is_none() && Instant::now() < until {
        match peer.wait_for_more(until.saturating_duration_since(Instant::now()).min(Duration::from_secs(120)), &chain, &mut store) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                lost = Some(e);
                break;
            }
        }
        let added = match peer.sync(&mut chain, &mut store, |_| {}) {
            Ok(added) => added,
            Err(e) => {
                lost = Some(e);
                break;
            }
        };
        if added == 0 {
            std::thread::sleep(Duration::from_secs(1)); // it announced more than it has: don't ask again at once
            continue;
        }
        println!("  followed to block {} (+{added})", chain.tip().height);
        if let Some(api) = &api {
            std::thread::sleep(Duration::from_secs(2));
            // Only when the API is at our tip. Until then the blocks stay on the list, and are compared later.
            let from = peer.uncompared.unwrap_or(chain.tip().height);
            let mut now = api::Report::new();
            let result = peer.alive_during(&chain, || -> Result<bool, String> {
                if !api::compare_state(&chain, api, &mut now)? {
                    return Ok(false);
                }
                api::compare_blocks(&chain, api, from, chain.tip().height, &mut now)?;
                Ok(true)
            });
            match result {
                Ok(true) => {
                    peer.uncompared = None;
                    report.checked.extend(now.checked);
                    report.missing.extend(now.missing);
                    report.differences.extend(now.differences);
                }
                Ok(false) => println!("  (state not compared this time: the API's tip moved)"),
                Err(e) => println!("  (not compared this time: {e})"),
            }
        }
    }
    if let (Some(api), Some(_)) = (&api, peer.uncompared) {
        compare_all(&mut peer, &mut chain, &mut store, api, 3, &mut lost, &mut report);
    }
    if let Some(e) = lost {
        report.differences.push(format!("the run ended early, at block {}: {e}", chain.tip().height));
    }
    println!("Payments the peer passed on while we were connected (not kept): {}", peer.payments_seen);
    finish(&chain, &report)
}

// Whether an error is only the link going down (a busy node may close the link of a peer that only asks), not a
// refused block or a node on another chain.
fn link_error(e: &str) -> bool {
    e.starts_with("connection closed") || e.starts_with("nothing heard") || e.contains("os error") || e.contains("timed out")
}

// Catches up, dialling again when the link goes down, at most 300 times in a run. Blocks are only ever taken in order
// from our tip, and each is checked once. Any other error ends the run.
fn sync_with_redial(peer: &mut peer::Peer, address: &str, chain: &mut Chain, store: &mut Store, started: Instant, redials: &mut u32) -> Result<u64, String> {
    let start = chain.tip().height;
    loop {
        match peer.sync(chain, store, |c| progress(c, started)) {
            Ok(_) => return Ok(chain.tip().height - start),
            Err(e) if *redials < 300 && link_error(&e) => {
                *redials += 1;
                println!("  at block {}: {e}; dialling again ({redials})", chain.tip().height);
                std::thread::sleep(Duration::from_secs(3));
                *peer = dial(address, chain)?;
            }
            Err(e) => return Err(format!("at block {}: {e}", chain.tip().height)),
        }
    }
}

// A full node turns a newcomer away at once when all its places are taken: try again every 20 s, for up to 15 minutes.
// Nothing listening at the address (connection refused) ends it at once.
fn dial(address: &str, chain: &Chain) -> Result<peer::Peer, String> {
    let mut tries = 0;
    loop {
        match peer::Peer::connect(address, chain) {
            Ok(p) => return Ok(p),
            Err(e) if tries < 45 && link_error(&e) && !e.contains("refused") => {
                tries += 1;
                println!("  could not connect ({e}); trying again in 20 s ({tries})");
                std::thread::sleep(Duration::from_secs(20));
            }
            Err(e) => return Err(e),
        }
    }
}

// Compares the state at the tip, and every block that wasn't compared yet, with the API. What can't be compared is
// written down as a difference: it must not look like "all the same".
fn compare_all(peer: &mut peer::Peer, chain: &mut Chain, store: &mut Store, api: &str, tries: usize, lost: &mut Option<String>, report: &mut api::Report) {
    let started = Instant::now();
    // The state compare needs both at the same tip: catch up again, then ask, up to a few times.
    let mut why = Some("the API's tip kept moving or differs from the peer's".to_string());
    for _ in 0..tries {
        if lost.is_none() {
            *lost = peer.sync(chain, store, |c| progress(c, started)).err();
        }
        match peer.alive_during(chain, || api::compare_state(chain, api, report)) {
            Ok(true) => {
                why = None;
                break;
            }
            Ok(false) => {}
            Err(e) => {
                why = Some(e);
                break;
            }
        }
        if lost.is_some() {
            break;
        }
        println!("  the API's tip moved while comparing; waiting for the next block and trying again");
        *lost = peer.wait_for_more(Duration::from_secs(90), chain, store).err();
    }
    if let Some(why) = why {
        report.differences.push(format!("could not compare the state: {why}"));
    }
    let (from, upto) = (peer.uncompared.take().unwrap_or(1), chain.tip().height);
    if let Err(e) = peer.alive_during(chain, || api::compare_blocks(chain, api, from, upto, report)) {
        report.differences.push(format!("could not compare blocks {from}-{upto}: {e}"));
    }
}

fn finish(chain: &Chain, report: &api::Report) -> Result<(), String> {
    let tip = chain.tip();
    println!();
    println!("chain-rs result for {}:", chain.network.name);
    println!("  blocks checked: {} (tip {})", tip.height, hex(&tip.id));
    println!("  signatures checked: {}", chain.signatures_checked);
    println!("  total work: {}", tip.work);
    println!("  rewards paid: {}  burned: {}  accounts: {}", chain.rewards_paid, chain.burned_total, chain.accounts.len());
    let (builds, hashes) = randomx::counts();
    if let Some(s) = chain.network.randomx.as_ref().filter(|s| tip.height >= s.from) {
        println!("  RandomX: blocks {}-{} checked with RandomX ({hashes} hashes, {builds} caches built)", s.from, tip.height);
    }
    if chain.network.bridge.is_some() {
        let b = &chain.bridge;
        println!(
            "  bridge: {} releases and {} controls checked ({} signatures), every lock below {} paid, next lock {}, {} N paid out of the reserve, {} N pending, paused: {}",
            chain.bridge_seen.0, chain.bridge_seen.1, chain.bridge_seen.2, b.credited, b.next, bridge::coins(b.claimed), bridge::coins(b.pending_amount), b.paused
        );
    }
    for line in &report.checked {
        println!("  compared: {line}");
    }
    for line in &report.missing {
        println!("  not compared: {line}");
    }
    println!("  differences: {}", report.differences.len());
    for d in report.differences.iter().take(50) {
        println!("    {d}");
    }
    if report.differences.len() > 50 {
        println!("    ... and {} more, all in the file below", report.differences.len() - 50);
    }
    let out = here().join("out");
    std::fs::create_dir_all(&out).ok();
    let path = out.join(format!("{}-{}.txt", chain.network.key, tip.height));
    let mut text = format!(
        "network {}\nblocks {}\ntip {}\nsignatures {}\nwork {}\nrewards {}\nburned {}\naccounts {}\nrandomx hashes {hashes} caches {builds}\nbridge releases {} controls {} signatures {} credited {} claimed {}\n",
        chain.network.name,
        tip.height,
        hex(&tip.id),
        chain.signatures_checked,
        tip.work,
        chain.rewards_paid,
        chain.burned_total,
        chain.accounts.len(),
        chain.bridge_seen.0,
        chain.bridge_seen.1,
        chain.bridge_seen.2,
        chain.bridge.credited,
        chain.bridge.claimed
    );
    for line in &report.checked {
        text.push_str(&format!("compared: {line}\n"));
    }
    for line in &report.missing {
        text.push_str(&format!("not compared: {line}\n"));
    }
    text.push_str(&format!("differences: {}\n", report.differences.len()));
    for d in &report.differences {
        text.push_str(&format!("  {d}\n"));
    }
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    println!("  written to {}", path.display());
    if tip.height == 0 {
        return Err("no block was checked".into());
    }
    match report.differences.len() {
        0 => Ok(()),
        1 => Err("1 difference, see above".into()),
        n => Err(format!("{n} differences, see above")),
    }
}

// Checks a blocks.dat the JavaScript node wrote, following the chain the API calls best (a JS file can also hold
// blocks of a branch that lost). Compares every block it checks with the API.
fn file(args: &[String]) -> Result<(), String> {
    let words = words(args, &["--network", "--api"], &["--then-api"], 1)?;
    let network = network_from(args)?;
    let path = words.first().ok_or("give the blocks.dat to check")?;
    let api = api_from(args);
    let then_api = args.iter().any(|a| a == "--then-api");
    if then_api && api.is_none() {
        return Err("--then-api needs --api URL".into());
    }
    let mut report = api::Report::new();
    let records = store::read_records(&PathBuf::from(path))?;
    println!("{} blocks in {path}", records.blocks.len());
    if let Some(damage) = records.damage() {
        println!("  {damage}");
        report.differences.push(format!("the file is not whole: {damage}, and not checked"));
    }
    let records = records.blocks;
    let mut by_parent: HashMap<Hash, Vec<(Hash, &Vec<u8>)>> = HashMap::new();
    let mut ids = HashSet::new();
    for r in &records {
        if r.len() >= block::HEADER_SIZE {
            let id = block::block_id(&r[..block::HEADER_SIZE]);
            if ids.insert(id) {
                by_parent.entry(r[5..37].try_into().unwrap()).or_default().push((id, r));
            }
        }
    }
    // Every block that hangs together with the start of the chain, parents first, and how many blocks follow each one
    // on its longest branch.
    let mut connected = vec![network.genesis];
    let mut at = 0;
    while at < connected.len() {
        if let Some(children) = by_parent.get(&connected[at]) {
            connected.extend(children.iter().map(|(id, _)| *id));
        }
        at += 1;
    }
    let mut depth: HashMap<Hash, usize> = HashMap::new();
    for id in connected.iter().rev() {
        let below = by_parent.get(id).and_then(|children| children.iter().map(|(id, _)| depth[id] + 1).max()).unwrap_or(0);
        depth.insert(*id, below);
    }
    let loose = records.len() - (connected.len() - 1) - (records.len() - ids.len()); // not counting copies of a block
    if loose > 0 {
        report.differences.push(format!("{loose} block(s) in the file don't connect to its first blocks, so they were not checked: a block before them is missing"));
    }
    // The ids the API has on its best chain, so we follow the same branch.
    let mut best_ids: HashMap<u64, String> = HashMap::new();
    if let Some(api) = &api {
        let top = records.len() as u64 + 200;
        let mut before = top;
        while before > 1 {
            let page = api::get(&format!("{api}/blocks?before={before}&limit=100"))?;
            for row in page.as_array().ok_or("blocks list is not a list")? {
                best_ids.insert(row["height"].as_u64().ok_or("block without height")?, row["id"].as_str().ok_or("block without id")?.to_string());
            }
            before = before.saturating_sub(100);
        }
    }
    let mut chain = Chain::new(network);
    let started = Instant::now();
    loop {
        let tip_id = chain.tip().id;
        let Some(children) = by_parent.get(&tip_id) else { break };
        let next_height = chain.tip().height + 1;
        let pick = match best_ids.get(&next_height) {
            Some(id) => children.iter().find(|(c, _)| hex(c) == *id),
            // the API says nothing about this height: the longest branch, the first of them if several are
            None => children.iter().rev().max_by_key(|(c, _)| depth[c]),
        };
        let Some((_, bytes)) = pick else {
            let after = depth[&tip_id];
            report.differences.push(format!(
                "block {next_height}: the file has another block here than the JS node, so {after} block(s) of the file from here on were not checked{}",
                if after == 1 { " (normal when its last block lost to another one)" } else { "" }
            ));
            break;
        };
        chain.add(bytes, now()).map_err(|e| format!("block {next_height} refused: {e}"))?;
        progress(&chain, started);
    }
    println!(
        "Checked {} blocks from the file in {:.0}s ({} block(s) of other branches left aside)",
        chain.tip().height,
        started.elapsed().as_secs_f64(),
        connected.len() - 1 - chain.tip().height as usize
    );
    let from_file = chain.tip().height;
    if let Some(api) = &api {
        if then_api {
            continue_from_api(&mut chain, api).inspect_err(|_| forget_answers(&chain))?;
        }
        let upto = chain.tip().height;
        api::compare_blocks(&chain, api, 1, upto, &mut report)?;
        if chain.tip().height > from_file && !report.differences.is_empty() {
            forget_answers(&chain);
        }
        if then_api {
            if chain.tip().height > from_file {
                report.checked.push(format!("blocks 1-{from_file} in full from the file (signatures too); blocks {}-{upto} from the API: headers, proof of work, difficulty, counters, balances, fees and rewards, but not signatures", from_file + 1));
            }
            let mut matched = false;
            for _ in 0..8 {
                // Catch up with the API's tip, then compare the state at it.
                let top = api::get(&format!("{api}/status"))?["height"].as_u64().unwrap_or(0);
                while chain.tip().height < top {
                    let next = chain.tip().height + 1;
                    let (header, views) = api::block_from_api(api, next)?;
                    chain.add_from_api(&header, &views, now()).map_err(|e| format!("block {next} refused: {e}"))?;
                }
                if api::compare_state(&chain, api, &mut report)? {
                    matched = true;
                    break;
                }
            }
            if !matched {
                report.differences.push("could not compare the state: the API's tip kept moving".into());
            }
        }
    }
    finish(&chain, &report)
}

fn answers(chain: &Chain) -> PathBuf {
    here().join("data").join(format!("{}-api", chain.network.key))
}

// After an error or a difference: the saved answers may be the reason, so the next run asks for all of them again.
fn forget_answers(chain: &Chain) {
    let mut gone = 0;
    for file in std::fs::read_dir(answers(chain)).into_iter().flatten().flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        if name.strip_suffix(".json").is_some_and(|height| height.parse::<u64>().is_ok()) {
            gone += std::fs::remove_file(file.path()).is_ok() as usize;
        }
    }
    if gone > 0 {
        println!("  {gone} saved API answer(s) deleted: the next run asks again");
    }
}

// Goes on from our tip with blocks rebuilt from the API, up to its tip.
fn continue_from_api(chain: &mut Chain, api: &str) -> Result<(), String> {
    let status = api::get(&format!("{api}/status"))?;
    let top = status["height"].as_u64().ok_or("no height")?;
    let started = Instant::now();
    let first = chain.tip().height + 1;
    println!("Continuing from block {first} to {top} with headers and payments from the API (4 at a time) ...");
    let mut h = first;
    while h <= top {
        let last = (h + 199).min(top);
        // Blocks more than 30 below the API's tip don't change any more: they are kept in data/<network>-api/.
        // Only an answer that passed every check here is kept, and it is checked again each time it is used.
        let cache = answers(chain);
        std::fs::create_dir_all(&cache).ok();
        let cached = |x: u64| std::fs::read(cache.join(format!("{x}.json"))).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let missing: Vec<u64> = (h..=last).filter(|x| cached(*x).is_none()).collect();
        let urls: Vec<String> = missing.iter().map(|x| format!("{api}/blocks/{x}")).collect();
        let mut fetched: HashMap<u64, serde_json::Value> = HashMap::new();
        for (x, answer) in missing.iter().zip(api::get_many(&urls, 4)?) {
            fetched.insert(*x, answer);
        }
        for x in h..=last {
            let mut take = |view: &serde_json::Value| -> Result<(), String> {
                let (header, views) = api::block_from_view(view)?;
                chain.add_from_api(&header, &views, now()).map_err(|e| format!("block {x} refused: {e}"))?;
                Ok(())
            };
            let saved = if fetched.contains_key(&x) { None } else { cached(x) };
            if !saved.is_some_and(|view| take(&view).is_ok()) {
                // not saved, or what was saved is wrong: the API's own answer decides
                let view = fetched.remove(&x).map_or_else(|| api::get(&format!("{api}/blocks/{x}")), Ok)?;
                take(&view)?;
                if x + 30 <= top {
                    std::fs::write(cache.join(format!("{x}.json")), view.to_string()).ok();
                }
            }
            progress(chain, started);
        }
        h = last + 1;
    }
    println!("Reached block {} in {:.0}s", chain.tip().height, started.elapsed().as_secs_f64());
    Ok(())
}

// The blocks for the self-test and for fuzz-make. A damaged file isn't used in part.
fn whole_file(path: Option<PathBuf>) -> Result<Vec<Vec<u8>>, String> {
    let path = path.unwrap_or_else(|| here().join("data/rehearsal/blocks.dat"));
    let records = store::read_records(&path)?;
    match records.damage() {
        Some(damage) => Err(format!("{}: {damage}", path.display())),
        None => Ok(records.blocks),
    }
}

// The keys that must have signed each payment of a block on top of `chain`: a payment can use keys that an earlier
// one in the same block stored or changed.
fn signers(chain: &Chain, payments: &[block::Payment]) -> Result<Vec<block::Keys>, String> {
    let mut stored: HashMap<Hash, block::Keys> = HashMap::new();
    let mut signers = vec![];
    for (index, p) in payments.iter().enumerate() {
        let on_chain = || chain.accounts.get(&p.from).and_then(|a| a.keys.last()).cloned();
        let keys = p.carried.clone().or_else(|| stored.get(&p.from).cloned()).or_else(on_chain);
        let keys = keys.ok_or(format!("payment {index} in block {}: the account's keys aren't on the chain", chain.tip().height + 1))?;
        stored.insert(p.from, p.new_keys.clone().unwrap_or_else(|| keys.clone()));
        signers.push(keys);
    }
    Ok(signers)
}

// Proof that the checks refuse what they must: tampered blocks, tampered signatures, payments out of order or
// expired. Uses the rehearsal blocks saved by `sync`. Nothing is sent anywhere.
fn selftest(path: Option<PathBuf>) -> Result<(), String> {
    let network = rules::network("rehearsal").unwrap();
    let blocks = whole_file(path)?;
    let mut chain = Chain::new(network.clone());
    let (mut passed, mut failed) = (0, 0);
    let mut expect = |what: &str, ok: bool| {
        if ok { passed += 1 } else { failed += 1; println!("  FAILED: {what}") }
    };
    let mut tested_block = false;
    let mut tested_expiry = false;
    for bytes in &blocks {
        let decoded = block::decode_block(bytes, &network)?;
        if decoded.payments.len() >= 2 && !tested_block {
            tested_block = true;
            let h = decoded.header.height;
            println!("Block {h} ({} payments):", decoded.payments.len());
            let mut body = bytes.clone();
            let last = body.len() - 1;
            body[last] ^= 1;
            expect("a changed byte in the body is refused", chain.clone().add(&body, now()).is_err());
            let mut header = bytes.clone();
            header[116] ^= 0x55;
            expect("a changed nonce is refused (proof of work)", chain.clone().add(&header, now()).is_err());
            let mut late = bytes.clone();
            late[101..109].copy_from_slice(&((now() + 3600) as u64).to_be_bytes());
            expect("a block an hour ahead of the clock is refused", chain.clone().add(&late, now()).is_err());
            let mut old = bytes.clone();
            old[101..109].copy_from_slice(&(network.start_time as u64).to_be_bytes());
            expect("a block older than the middle of the last 11 is refused", chain.clone().add(&old, now()).is_err());
            let mut tall = bytes.clone();
            tall[1..5].copy_from_slice(&((h + 1) as u32).to_be_bytes());
            expect("a block with the wrong height is refused", chain.clone().add(&tall, now()).is_err());
            let signers = signers(&chain, &decoded.payments)?;
            for (i, (p, keys)) in decoded.payments.iter().zip(&signers).enumerate().take(3) {
                expect(&format!("payment {i} verifies"), sig::check_payment(p, keys));
                let mut q = p.clone();
                q.lattice_sig[100] ^= 1;
                expect(&format!("payment {i}: a changed ML-DSA signature is refused"), !sig::check_payment(&q, keys));
                let mut q = p.clone();
                q.hash_sig[5000] ^= 1;
                expect(&format!("payment {i}: a changed SLH-DSA signature is refused"), !sig::check_payment(&q, keys));
                let mut q = p.clone();
                let at = q.message.len() - 20;
                q.message[at] ^= 1;
                expect(&format!("payment {i}: a changed amount or fee is refused"), !sig::check_payment(&q, keys));
                let mut wrong = keys.clone();
                wrong.hash[0] ^= 1;
                expect(&format!("payment {i}: someone else's key is refused"), !sig::check_payment(p, &wrong));
            }
            let mut entry = chain.tip().clone();
            entry.height = h;
            let twice = vec![decoded.payments[0].clone(), decoded.payments[0].clone()];
            expect("the same payment twice in a block is refused (counter)", chain.clone().apply(&mut entry.clone(), &twice).is_err());
            let mut swapped = decoded.payments.clone();
            let same_sender = (1..swapped.len()).find(|&j| swapped[j].from == swapped[0].from);
            if let Some(j) = same_sender {
                swapped.swap(0, j);
                expect("two payments of one sender out of order are refused (counter)", chain.clone().apply(&mut entry.clone(), &swapped).is_err());
            }
            let mut other_net = rules::network("testnet").unwrap();
            other_net.max_block_size = network.max_block_size;
            let elsewhere = block::decode_block(bytes, &other_net)?;
            let p = &elsewhere.payments[0];
            let keys = &signers[0];
            expect("a rehearsal payment is refused on the testnet (signatures name the network)", !sig::check_payment(p, keys));
        }
        if let Some(p) = decoded.payments.iter().find(|p| p.expires != 0) {
            if !tested_expiry {
                tested_expiry = true;
                let mut entry = chain.tip().clone();
                entry.height = p.expires + 1;
                let first = decoded.payments.iter().position(|q| q.expires != 0).unwrap();
                let result = chain.clone().apply(&mut entry, &decoded.payments[..=first]);
                expect(
                    &format!("a payment that expired at block {} is refused at block {}", p.expires, p.expires + 1),
                    matches!(&result, Err(e) if e.contains("expired")),
                );
                let mut entry = chain.tip().clone();
                entry.height = p.expires;
                let result = chain.clone().apply(&mut entry, &decoded.payments[..=first]);
                expect("... and is not refused as expired at its last block", !matches!(&result, Err(e) if e.contains("expired")));
            }
        }
        chain.add(bytes, now()).map_err(|e| format!("saved block refused: {e}"))?;
    }
    println!("Self-test over {} blocks: {passed} checks passed, {failed} failed", blocks.len());
    if !tested_expiry {
        println!("  Not tested: an expired payment. No payment in this file has a last block");
    }
    if failed > 0 {
        Err("self-test failed".into())
    } else if !tested_block {
        Err("nothing was tested: the file has no block with two payments".into())
    } else {
        Ok(())
    }
}

// Writes valid and broken signatures, taken from real payments, with this program's verdict for each. The script
// fuzz/check.mjs runs the JavaScript node's own library on the same cases and lists every case where they disagree.
fn fuzz_make(count: usize, path: Option<PathBuf>) -> Result<(), String> {
    let network = rules::network("rehearsal").unwrap();
    let blocks = whole_file(path)?;
    let mut chain = Chain::new(network.clone());
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut rand = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let mut lines = vec![];
    let mut taken = 0;
    for bytes in &blocks {
        let decoded = block::decode_block(bytes, &network)?;
        for (p, keys) in decoded.payments.iter().zip(signers(&chain, &decoded.payments)?) {
            if taken >= count {
                break;
            }
            taken += 1;
            // ML-DSA-65 signature: c~ 48 | z 3200 | hints 61 (55 indices, then 6 running counts)
            const HINTS: usize = 3248;
            let counts = |s: &[u8]| -> Vec<usize> { (0..6).map(|i| s[HINTS + 55 + i] as usize).collect() };
            let mut cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![("valid", p.lattice_sig.clone(), keys.lattice.clone())];
            let mut s = p.lattice_sig.clone(); let b = rand(48 * 8); s[b / 8] ^= 1 << (b % 8); cases.push(("flip c~", s, keys.lattice.clone()));
            let mut s = p.lattice_sig.clone(); let b = 48 * 8 + rand(3200 * 8); s[b / 8] ^= 1 << (b % 8); cases.push(("flip z", s, keys.lattice.clone()));
            let c = counts(&p.lattice_sig);
            let used = c[5];
            if used < 55 {
                let mut s = p.lattice_sig.clone(); s[HINTS + 54] = 1 + rand(250) as u8; cases.push(("hint padding not zero", s, keys.lattice.clone()));
                let mut s = p.lattice_sig.clone(); s[HINTS + 55 + 5] = (used + 1) as u8; cases.push(("hint last count +1", s, keys.lattice.clone()));
            }
            let mut s = p.lattice_sig.clone(); s[HINTS + 55 + 5] = 56 + rand(200) as u8; cases.push(("hint count over omega", s, keys.lattice.clone()));
            if let Some(i) = (1..6).find(|&i| c[i] > c[i - 1]) {
                let mut s = p.lattice_sig.clone(); s[HINTS + 55 + i - 1] = (c[i] + 1).min(255) as u8; cases.push(("hint counts go down", s, keys.lattice.clone()));
            }
            // two indices in one polynomial: swap them, or repeat one
            let mut start = 0;
            for i in 0..6 {
                if c[i] >= start + 2 {
                    let (a, b) = (HINTS + start, HINTS + start + 1);
                    let mut s = p.lattice_sig.clone(); s.swap(a, b); cases.push(("hint indices out of order", s, keys.lattice.clone()));
                    let mut s = p.lattice_sig.clone(); s[b] = s[a]; cases.push(("hint index repeated", s, keys.lattice.clone()));
                    break;
                }
                start = c[i];
            }
            if used > 0 {
                let mut s = p.lattice_sig.clone(); s[HINTS + used - 1] ^= 1; cases.push(("hint index moved", s, keys.lattice.clone()));
            }
            let mut k = keys.lattice.clone(); let b = rand(1952 * 8); k[b / 8] ^= 1 << (b % 8); cases.push(("flip key", p.lattice_sig.clone(), k));
            for (what, sig, key) in cases {
                let ours = sig::lattice_verify(&key, &p.message, &sig, &[]);
                lines.push(format!("{{\"kind\":\"ml-dsa-65\",\"case\":\"{what}\",\"rust\":{ours},\"pk\":\"{}\",\"msg\":\"{}\",\"sig\":\"{}\"}}", hex(&key), hex(&p.message), hex(&sig)));
            }
            // SLH-DSA-SHA2-128s signature: R 16 | FORS 14 x 13 x 16 | hypertree 7 x (35 + 9) x 16
            let mut cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![("valid", p.hash_sig.clone(), keys.hash.clone())];
            for (what, from, to) in [("flip R", 0, 16), ("flip FORS", 16, 16 + 2912), ("flip hypertree", 2928, 7856)] {
                let mut s = p.hash_sig.clone(); let b = from * 8 + rand((to - from) * 8); s[b / 8] ^= 1 << (b % 8); cases.push((what, s, keys.hash.clone()));
            }
            let mut k = keys.hash.clone(); let b = rand(32 * 8); k[b / 8] ^= 1 << (b % 8); cases.push(("flip key", p.hash_sig.clone(), k));
            for (what, sig, key) in cases {
                let ours = sig::hash_verify(&key, &p.message, &sig, &[]);
                lines.push(format!("{{\"kind\":\"slh-dsa-sha2-128s\",\"case\":\"{what}\",\"rust\":{ours},\"pk\":\"{}\",\"msg\":\"{}\",\"sig\":\"{}\"}}", hex(&key), hex(&p.message), hex(&sig)));
            }
        }
        chain.add(bytes, now()).map_err(|e| format!("saved block refused: {e}"))?;
        if taken >= count {
            break;
        }
    }
    if taken == 0 {
        return Err("no case was written: the file has no payments".into());
    }
    std::fs::create_dir_all(here().join("out")).ok();
    let path = here().join("out/fuzz-cases.jsonl");
    std::fs::write(&path, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    println!("{} cases from {taken} real payments written to {}", lines.len(), path.display());
    Ok(())
}

// Proof that the RandomX and bridge checks refuse what they must, on real mainnet blocks saved by `sync --network mainnet`.
// Each tampered block or item is checked on a copy of the chain as it was right before the real one. Nothing is sent.
// `path`: the blocks.dat to use (default data/mainnet/blocks.dat, as `sync --network mainnet` writes it).
fn mainnet_test(path: Option<PathBuf>) -> Result<(), String> {
    use bridge::Item;
    let network = rules::network("mainnet").ok_or("no mainnet rules")?;
    let rx = network.randomx.clone().unwrap();
    let rule = network.bridge.clone().unwrap();
    randomx::self_check()?;
    let blocks = whole_file(Some(path.unwrap_or_else(|| here().join("data").join("mainnet").join("blocks.dat"))))?;
    println!("{} saved mainnet blocks", blocks.len());
    let mut chain = Chain::new(network.clone());
    let (mut passed, mut failed) = (0, 0);
    let mut expect = |what: &str, ok: bool, detail: String| {
        if ok {
            passed += 1;
            println!("  ok: {what}{}", if detail.is_empty() { String::new() } else { format!(" ({detail})") });
        } else {
            failed += 1;
            println!("  FAILED: {what} ({detail})");
        }
    };
    let refused = |r: &Result<num_bigint::BigUint, chain::Refusal>| match r {
        Ok(_) => (false, "accepted".to_string()),
        Err(e) => (true, e.reason.clone()),
    };
    let header_at = |bytes: &[u8]| block::decode_header(&bytes[..block::HEADER_SIZE]).unwrap();
    let period = randomx::KEY_EVERY;
    // The RandomX blocks to tamper with: the first, the last and first around each key change, and the newest saved.
    let mut rx_heights = vec![rx.from, rx.from + 1];
    let mut k = randomx::key_height(rx.from) + period + randomx::KEY_LAG;
    while k + 1 <= blocks.len() as u64 {
        rx_heights.push(k);
        rx_heights.push(k + 1);
        k += period;
    }
    rx_heights.push(blocks.len() as u64);
    let first_release = chain_first(&blocks, &network, true);
    let first_control = chain_first(&blocks, &network, false);
    println!("RandomX blocks to tamper with: {rx_heights:?}; first bridge control at {first_control:?}, first release at {first_release:?}");
    let mut release_item: Option<Item> = None;
    let mut release_height = 0;
    for bytes in &blocks {
        let h = chain.tip().height + 1;
        let parent = chain.tip().id;
        let past = chain.past(h - 1);
        if h == rx.from - 1 || rx_heights.contains(&h) {
            let header = header_at(bytes);
            let key = chain.key_for(h);
            println!("Block {h} ({}):", if h >= rx.from { format!("RandomX, key = id of block {}", randomx::key_height(h)) } else { "scrypt, the last before the switch".into() });
            let real = chain::check_header(&network, &header, &parent, &past, now(), key.as_ref());
            expect("the real header passes", real.is_ok(), String::new());
            let mut no_rx = network.clone();
            no_rx.randomx = None;
            let as_scrypt = chain::check_header(&no_rx, &header, &parent, &past, now(), None);
            if h >= rx.from {
                let (ok, why) = refused(&as_scrypt);
                expect("checked as scrypt instead (no switch), it is refused", ok, why);
                let mut tampered = bytes.clone();
                tampered[116] ^= 1;
                let t = header_at(&tampered);
                let (ok, why) = refused(&chain::check_header(&network, &t, &parent, &past, now(), key.as_ref()));
                expect("a changed nonce is refused", ok, why);
                let (ok, why) = match chain.clone().add(&tampered, now()) {
                    Ok(_) => (false, "accepted".into()),
                    Err(e) => (true, e),
                };
                expect("... also as a whole block", ok, why);
                let mut tampered = bytes.clone();
                tampered[69] ^= 1; // the miner's address: someone else claiming the block
                let t = header_at(&tampered);
                let (ok, why) = refused(&chain::check_header(&network, &t, &parent, &past, now(), key.as_ref()));
                expect("another miner address on the same work is refused", ok, why);
                let kh = randomx::key_height(h);
                let wrong_keys: Vec<(String, Hash)> = [
                    (kh.checked_sub(period), "the key before"),
                    (Some(kh + period).filter(|x| *x < h), "the next key"),
                    (Some(h - 1), "the parent's id"),
                ]
                .into_iter()
                .filter_map(|(x, name)| x.filter(|x| *x != kh).map(|x| (format!("{name} (block {x})"), chain.best[x as usize].id)))
                .collect();
                for (name, wrong) in wrong_keys {
                    let (ok, why) = refused(&chain::check_header(&network, &header, &parent, &past, now(), Some(&wrong)));
                    expect(&format!("the real header with {name} as key is refused"), ok, why);
                }
                let (ok, why) = refused(&chain::check_header(&network, &header, &parent, &past, now(), None));
                expect("without a key it is not taken", ok, why);
            } else {
                expect("the last scrypt block still passes as scrypt", as_scrypt.is_ok(), String::new());
            }
        }
        if Some(h) == first_control {
            let decoded = block::decode_block(bytes, &network)?;
            let item = decoded.bridge[0].clone();
            println!("Block {h}: the opening resume (bridge control 0)");
            let mut entry = chain.tip().clone();
            entry.height = h;
            let try_item = |it: Item| chain.clone().apply_with(&mut entry.clone(), &[], &[it]);
            expect("the real control passes", try_item(item.clone()).is_ok(), String::new());
            for (what, pos) in [("a changed ML-DSA signature", 100usize), ("a changed SLH-DSA signature", 3309 + 5000)] {
                let mut it = item.clone();
                if let Item::Control { pairs, .. } = &mut it {
                    if pos < 3309 { pairs[2].lattice[pos] ^= 1 } else { pairs[2].hash[pos - 3309] ^= 1 }
                }
                let r = try_item(it);
                expect(&format!("control with {what} is refused"), r.is_err(), r.err().unwrap_or_default());
            }
            let mut it = item.clone();
            if let Item::Control { void_from, message, .. } = &mut it {
                *void_from = 1;
                *message = bridge::control_message(&network, &rule, 2, 0, 1);
            }
            let r = try_item(it);
            expect("an opening resume below the first lock (voidFrom 1) is refused", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Control { void_from, message, .. } = &mut it {
                *void_from = 3;
                *message = bridge::control_message(&network, &rule, 2, 0, 3);
            }
            let r = try_item(it);
            expect("the same resume with voidFrom changed (3, not 4) is refused: not what was signed", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Control { sequence, .. } = &mut it {
                *sequence = 1;
            }
            let r = try_item(it);
            expect("a control with the wrong sequence is refused", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Control { pairs, signers, .. } = &mut it {
                for p in pairs.iter_mut() {
                    p.index = (p.index + 7) % 8; // each signature now said to be from the signer before
                }
                *signers = signers.rotate_right(1);
            }
            let r = try_item(it);
            expect("the same signatures under other signers' names are refused", r.is_err(), r.err().unwrap_or_default());
            let r = block::decode_block(bytes, &rules::network("rehearsal").unwrap());
            expect("a block holding a bridge item is refused on a network without a bridge", r.is_err(), r.err().unwrap_or_default());
        }
        if Some(h) == first_release {
            let decoded = block::decode_block(bytes, &network)?;
            let item = decoded.bridge[0].clone();
            release_item = Some(item.clone());
            release_height = h;
            println!("Block {h}: the first release batch");
            let mut entry = chain.tip().clone();
            entry.height = h;
            let try_at = |it: Item, height: u64| {
                let mut e = entry.clone();
                e.height = height;
                chain.clone().apply_with(&mut e, &[], &[it])
            };
            expect("the real release passes", try_at(item.clone(), h).is_ok(), String::new());
            let r = chain.clone().apply_with(&mut entry.clone(), &[], &[item.clone(), item.clone()]);
            expect("the same batch twice in a block is refused", r.is_err(), r.err().unwrap_or_default());
            for (what, pos) in [("a changed ML-DSA signature", 7usize), ("a changed SLH-DSA signature", 3309 + 7000)] {
                for signer in [0usize, 5] {
                    let mut it = item.clone();
                    if let Item::Release { pairs, .. } = &mut it {
                        if pos < 3309 { pairs[signer].lattice[pos] ^= 1 } else { pairs[signer].hash[pos - 3309] ^= 1 }
                    }
                    let r = try_at(it, h);
                    expect(&format!("release with {what} (signer {signer}) is refused"), r.is_err(), r.err().unwrap_or_default());
                }
            }
            let mut it = item.clone();
            if let Item::Release { entries, total, message, first, epoch, .. } = &mut it {
                entries[0].1 += 1;
                *total += 1;
                *message = bridge::release_message(&network, &rule, *first, *epoch, entries);
            }
            let r = try_at(it, h);
            expect("release with its amount raised by one unit is refused (not what was signed)", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Release { entries, message, first, epoch, .. } = &mut it {
                entries[0].0[31] ^= 1;
                *message = bridge::release_message(&network, &rule, *first, *epoch, entries);
            }
            let r = try_at(it, h);
            expect("release to another address is refused (not what was signed)", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Release { first, .. } = &mut it {
                *first += 1;
            }
            let r = try_at(it, h);
            expect("release for the wrong lock number is refused", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Release { epoch, .. } = &mut it {
                *epoch = 0;
            }
            let r = try_at(it, h);
            expect("release signed for epoch 0 (before the resume) is refused", r.is_err(), r.err().unwrap_or_default());
            let r = try_at(item.clone(), rule.from - 1);
            expect("the release one block before the bridge's start is refused", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Release { entries, total, .. } = &mut it {
                entries[0].1 = rule.min_amount - 1;
                *total = rule.min_amount - 1;
            }
            let r = try_at(it, h);
            expect("a lock below the vault's minimum is refused", r.is_err(), r.err().unwrap_or_default());
            let mut it = item.clone();
            if let Item::Release { entries, .. } = &mut it {
                entries[0].0[..12].fill(0);
            }
            let r = try_at(it, h);
            expect("an address starting with 12 zero bytes is refused", r.is_err(), r.err().unwrap_or_default());
            let mut paused = chain.clone();
            paused.bridge.paused = true;
            let r = paused.apply_with(&mut entry.clone(), &[], &[item.clone()]);
            expect("a release while the bridge is paused is refused", r.is_err(), r.err().unwrap_or_default());
            let mut full = chain.clone();
            full.bridge.recent.push((h - 1, rule.limit));
            let r = full.apply_with(&mut entry.clone(), &[], &[item.clone()]);
            expect("a release past the window's 50 M limit is refused", r.is_err(), r.err().unwrap_or_default());
        }
        if release_item.is_some() && (h == release_height + rule.wait - 1 || h == release_height + rule.wait) {
            chain.add(bytes, now()).map_err(|e| format!("saved block {h} refused: {e}"))?;
            let credits = chain.tip().credits.len();
            let due = h == release_height + rule.wait;
            expect(&format!("the batch of block {release_height} is paid at block {h}: {}", if due { "yes" } else { "not yet" }), (credits > 0) == due, format!("{credits} credits"));
            continue;
        }
        chain.add(bytes, now()).map_err(|e| format!("saved block {h} refused: {e}"))?;
    }
    // A chain change is first judged by its headers alone (peer.rs): from a fork below two key changes, the headers of
    // our own newest blocks must give exactly our work, with keys from our chain and from the branch itself.
    let tip = chain.tip().height;
    if tip > rx.from + 2 * period {
        let fork = (tip - 2 * period).max(rx.from);
        let headers: Vec<block::Header> = blocks[fork as usize..].iter().map(|b| header_at(b)).collect();
        println!("Headers {}-{tip} as another node's branch after block {fork}:", fork + 1);
        let work = chain.branch_work(fork, &headers, now());
        expect("their work, from the headers alone, equals our chain's", work.as_ref().is_ok_and(|w| *w == chain.tip().work), work.err().unwrap_or_default());
        let mut bad = headers.clone();
        let last = bad.len() - 1;
        let mut bytes = bad[last].bytes;
        bytes[116] ^= 1;
        bad[last] = header_at(&bytes);
        let r = chain.branch_work(fork, &bad, now());
        expect("the same branch with a changed nonce in its last header is refused", r.is_err(), r.err().unwrap_or_default());
    }
    let (builds, hashes) = randomx::counts();
    println!("Mainnet test over {} blocks: {passed} checks passed, {failed} failed ({hashes} RandomX hashes, {builds} caches built)", blocks.len());
    if failed > 0 {
        Err("mainnet test failed".into())
    } else {
        Ok(())
    }
}

// The height of the first block holding a bridge release (or control), from the saved blocks.
fn chain_first(blocks: &[Vec<u8>], network: &rules::Network, release: bool) -> Option<u64> {
    let from = network.bridge.as_ref()?.from as usize;
    blocks.iter().enumerate().skip(from.saturating_sub(1)).find_map(|(i, b)| {
        let d = block::decode_block(b, network).ok()?;
        d.bridge.iter().any(|it| matches!(it, bridge::Item::Release { .. }) == release).then_some(i as u64 + 1)
    })
}
