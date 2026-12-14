// nostra-rs: a second Nostra node, written in Rust. For now it is a verifier: it downloads every block from one
// node as a plain peer, checks each block and payment with the chain's rules, and compares its results with the
// JavaScript node's web API. It never mines, never sends a payment, and keeps no keys.
//
//   nostra-rs acvp [vectors folder]
//   nostra-rs sync --network mainnet --peer seed1.nostra.sh:4200 [--api URL] [--follow MINUTES]   (or testnet, rehearsal)
//   nostra-rs file --network testnet <blocks.dat> [--api URL] [--then-api]
//   nostra-rs selftest [blocks.dat]
//   nostra-rs fuzz-make [payments] [blocks.dat]
mod api;
mod block;
mod bytes;
mod chain;
mod difficulty;
mod peer;
mod rules;
mod sig;
mod store;

use std::collections::HashMap;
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

// data/ and out/ are made in the folder it runs from.
fn here() -> PathBuf {
    PathBuf::from(".")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("acvp") => acvp(args.get(1).map(PathBuf::from).unwrap_or_else(|| here().join("vectors"))),
        Some("sync") => sync(&args),
        Some("file") => file(&args),
        Some("selftest") => selftest(args.get(1).map(PathBuf::from)),
        Some("fuzz-make") => fuzz_make(args.get(1).and_then(|n| n.parse().ok()).unwrap_or(60), args.get(2).map(PathBuf::from)),
        _ => Err("usage: nostra-rs acvp [folder] | sync --network mainnet|testnet|rehearsal --peer host:port [--api URL] [--follow MINUTES] | file --network testnet <blocks.dat> [--api URL] [--then-api] | selftest [blocks.dat] | fuzz-make [payments] [blocks.dat]".into()),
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
    Ok(network)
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
            let field = |k: &str| unhex(c[k].as_str().unwrap_or("")).unwrap_or_default();
            let (pk, message, signature, context) = (field("pk"), field("message"), field("signature"), field("context"));
            let internal = c["internal"].as_bool().unwrap_or(false);
            let expected = c["passed"].as_bool().unwrap_or(false);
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
    let network = network_from(args)?;
    let peer_address = option(args, "--peer").ok_or("--peer host:port is needed")?;
    let folder = option(args, "--data").map(PathBuf::from).unwrap_or_else(|| here().join("data").join(network.key));
    let api = option(args, "--api");
    let follow: u64 = option(args, "--follow").and_then(|m| m.parse().ok()).unwrap_or(0);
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
    store.keep(kept)?;
    println!("Connecting to {peer_address} as a plain peer (no mining, nothing sent but requests) ...");
    let mut peer = peer::Peer::connect(&peer_address, &chain)?;
    let added = peer.sync(&mut chain, &mut store, |c| progress(c, started))?;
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
    if let Some(api) = &api {
        // The state compare needs both at the same tip: catch up again, then ask, up to a few times.
        let mut matched = false;
        for _ in 0..6 {
            peer.sync(&mut chain, &mut store, |c| progress(c, started))?;
            if api::compare_state(&chain, api, &mut report)? {
                matched = true;
                break;
            }
            println!("  the API's tip moved while comparing; waiting for the next block and trying again");
            peer.wait_for_more(Duration::from_secs(90), &chain, &mut store)?;
        }
        if !matched {
            report.differences.push("could not compare the state: the API's tip kept moving or differs from the peer's".into());
        }
        let upto = chain.tip().height;
        api::compare_blocks(&chain, api, 1, upto, &mut report)?;
    }
    // Keep following the chain for a while: every new block is checked, and the state compared again.
    let until = Instant::now() + Duration::from_secs(follow * 60);
    while Instant::now() < until {
        if peer.wait_for_more(until.saturating_duration_since(Instant::now()).min(Duration::from_secs(120)), &chain, &mut store)? {
            let before = chain.tip().height;
            peer.sync(&mut chain, &mut store, |_| {})?;
            println!("  followed to block {} (+{})", chain.tip().height, chain.tip().height - before);
            if let Some(api) = &api {
                std::thread::sleep(Duration::from_secs(2));
                api::compare_blocks(&chain, api, before + 1, chain.tip().height, &mut report)?;
                if !api::compare_state(&chain, api, &mut report)? {
                    println!("  (state not compared this time: the API's tip moved)");
                }
            }
        }
    }
    println!("Payments the peer passed on while we were connected (not kept): {}", peer.payments_seen);
    finish(&chain, &report)
}

fn finish(chain: &Chain, report: &api::Report) -> Result<(), String> {
    let tip = chain.tip();
    println!();
    println!("chain-rs result for {}:", chain.network.name);
    println!("  blocks checked: {} (tip {})", tip.height, hex(&tip.id));
    println!("  signatures checked: {}", chain.signatures_checked);
    println!("  total work: {}", tip.work);
    println!("  rewards paid: {}  burned: {}  accounts: {}", chain.rewards_paid, chain.burned_total, chain.accounts.len());
    for line in &report.checked {
        println!("  compared: {line}");
    }
    println!("  differences: {}", report.differences.len());
    for d in report.differences.iter().take(50) {
        println!("    {d}");
    }
    let out = here().join("out");
    std::fs::create_dir_all(&out).ok();
    let path = out.join(format!("{}-{}.txt", chain.network.key, tip.height));
    let mut text = format!(
        "network {}\nblocks {}\ntip {}\nsignatures {}\nwork {}\nrewards {}\nburned {}\naccounts {}\n",
        chain.network.name,
        tip.height,
        hex(&tip.id),
        chain.signatures_checked,
        tip.work,
        chain.rewards_paid,
        chain.burned_total,
        chain.accounts.len()
    );
    for line in &report.checked {
        text.push_str(&format!("compared: {line}\n"));
    }
    text.push_str(&format!("differences: {}\n", report.differences.len()));
    for d in &report.differences {
        text.push_str(&format!("  {d}\n"));
    }
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    println!("  written to {}", path.display());
    Ok(())
}

// Checks a blocks.dat the JavaScript node wrote, following the chain the API calls best (a JS file can also hold
// blocks of a branch that lost). Compares every block it checks with the API.
fn file(args: &[String]) -> Result<(), String> {
    let network = network_from(args)?;
    let path = args.iter().skip(1).find(|a| !a.starts_with("--") && !args.iter().any(|b| b.starts_with("--") && option(args, b).as_ref() == Some(*a))).ok_or("give the blocks.dat to check")?;
    let api = option(args, "--api");
    let records = store::read_records(&PathBuf::from(path))?;
    println!("{} blocks in {path}", records.len());
    let mut by_parent: HashMap<Hash, Vec<&Vec<u8>>> = HashMap::new();
    for r in &records {
        if r.len() >= block::HEADER_SIZE {
            by_parent.entry(r[5..37].try_into().unwrap()).or_default().push(r);
        }
    }
    // The ids the API has on its best chain, so we follow the same branch.
    let mut best_ids: HashMap<u64, String> = HashMap::new();
    if let Some(api) = &api {
        let top = records.len() as u64 + 200;
        let mut before = top;
        while before > 1 {
            let page = api::get(&format!("{api}/blocks?before={before}&limit=100"))?;
            for row in page.as_array().cloned().unwrap_or_default() {
                best_ids.insert(row["height"].as_u64().unwrap_or(0), row["id"].as_str().unwrap_or("").to_string());
            }
            before = before.saturating_sub(100);
        }
    }
    let mut chain = Chain::new(network);
    let started = Instant::now();
    let mut skipped_branches = 0;
    loop {
        let tip_id = chain.tip().id;
        let Some(children) = by_parent.get(&tip_id) else { break };
        let next_height = chain.tip().height + 1;
        let pick = match best_ids.get(&next_height) {
            Some(id) => children.iter().find(|c| hex(&block::block_id(&c[..block::HEADER_SIZE])) == *id),
            None => children.first(),
        };
        skipped_branches += children.len() - pick.is_some() as usize;
        let Some(bytes) = pick else { break };
        chain.add(bytes, now()).map_err(|e| format!("block {next_height} refused: {e}"))?;
        progress(&chain, started);
    }
    println!(
        "Checked {} blocks from the file in {:.0}s ({} block(s) of other branches left aside)",
        chain.tip().height,
        started.elapsed().as_secs_f64(),
        skipped_branches
    );
    let from_file = chain.tip().height;
    let mut report = api::Report::new();
    if let Some(api) = &api {
        if args.iter().any(|a| a == "--then-api") {
            continue_from_api(&mut chain, api, &mut report)?;
        }
        let upto = chain.tip().height;
        api::compare_blocks(&chain, api, 1, upto, &mut report)?;
        if chain.tip().height > from_file {
            report.checked.push(format!("blocks 1-{from_file} in full from the file (signatures too); blocks {}-{upto} from the API: headers, proof of work, difficulty, counters, balances, fees and rewards, but not signatures", from_file + 1));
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

// Goes on from our tip with blocks rebuilt from the API, up to its tip.
fn continue_from_api(chain: &mut Chain, api: &str, report: &mut api::Report) -> Result<(), String> {
    let status = api::get(&format!("{api}/status"))?;
    let top = status["height"].as_u64().ok_or("no height")?;
    let started = Instant::now();
    let first = chain.tip().height + 1;
    println!("Continuing from block {first} to {top} with headers and payments from the API (4 at a time) ...");
    let mut h = first;
    while h <= top {
        let last = (h + 199).min(top);
        // Blocks more than 30 below the API's tip don't change any more: they are kept in data/<network>-api/.
        let cache = here().join("data").join(format!("{}-api", chain.network.key));
        std::fs::create_dir_all(&cache).ok();
        let cached = |x: u64| std::fs::read(cache.join(format!("{x}.json"))).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let missing: Vec<u64> = (h..=last).filter(|x| cached(*x).is_none()).collect();
        let urls: Vec<String> = missing.iter().map(|x| format!("{api}/blocks/{x}")).collect();
        let mut fetched: HashMap<u64, serde_json::Value> = HashMap::new();
        for (x, answer) in missing.iter().zip(api::get_many(&urls, 4)) {
            let value = answer?;
            if *x + 30 <= top {
                std::fs::write(cache.join(format!("{x}.json")), value.to_string()).ok();
            }
            fetched.insert(*x, value);
        }
        for x in h..=last {
            let view = fetched.remove(&x).or_else(|| cached(x)).ok_or(format!("block {x} missing"))?;
            let (header, views) = api::block_from_view(&view)?;
            chain.add_from_api(&header, &views, now()).map_err(|e| format!("block {x} refused: {e}"))?;
            progress(chain, started);
        }
        h = last + 1;
    }
    let _ = report;
    println!("Reached block {} in {:.0}s", chain.tip().height, started.elapsed().as_secs_f64());
    Ok(())
}

// Proof that the checks refuse what they must: tampered blocks, tampered signatures, payments out of order or
// expired. Uses the rehearsal blocks saved by `sync`. Nothing is sent anywhere.
fn selftest(path: Option<PathBuf>) -> Result<(), String> {
    let network = rules::network("rehearsal").unwrap();
    let blocks = store::read_records(&path.unwrap_or_else(|| here().join("data/rehearsal/blocks.dat")))?;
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
            for (i, p) in decoded.payments.iter().enumerate().take(3) {
                let keys = match &p.carried { Some(k) => k.clone(), None => chain.accounts[&p.from].keys.last().unwrap().clone() };
                expect(&format!("payment {i} verifies"), sig::check_payment(p, &keys));
                let mut q = p.clone();
                q.lattice_sig[100] ^= 1;
                expect(&format!("payment {i}: a changed ML-DSA signature is refused"), !sig::check_payment(&q, &keys));
                let mut q = p.clone();
                q.hash_sig[5000] ^= 1;
                expect(&format!("payment {i}: a changed SLH-DSA signature is refused"), !sig::check_payment(&q, &keys));
                let mut q = p.clone();
                let at = q.message.len() - 20;
                q.message[at] ^= 1;
                expect(&format!("payment {i}: a changed amount or fee is refused"), !sig::check_payment(&q, &keys));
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
            let keys = match &p.carried { Some(k) => k.clone(), None => chain.accounts[&p.from].keys.last().unwrap().clone() };
            expect("a rehearsal payment is refused on the testnet (signatures name the network)", !sig::check_payment(p, &keys));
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
    if failed > 0 { Err("self-test failed".into()) } else { Ok(()) }
}

// Writes valid and broken signatures, taken from real payments, with this program's verdict for each. The script
// fuzz/check.mjs runs the JavaScript node's own library on the same cases and lists every case where they disagree.
fn fuzz_make(count: usize, path: Option<PathBuf>) -> Result<(), String> {
    let network = rules::network("rehearsal").unwrap();
    let blocks = store::read_records(&path.unwrap_or_else(|| here().join("data/rehearsal/blocks.dat")))?;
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
        for p in decoded.payments.iter() {
            if taken >= count {
                break;
            }
            let keys = match &p.carried { Some(k) => k.clone(), None => chain.accounts[&p.from].keys.last().unwrap().clone() };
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
    std::fs::create_dir_all(here().join("out")).ok();
    let path = here().join("out/fuzz-cases.jsonl");
    std::fs::write(&path, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    println!("{} cases from {taken} real payments written to {}", lines.len(), path.display());
    Ok(())
}
