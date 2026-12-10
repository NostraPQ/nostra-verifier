// Reads the JavaScript node's web API (read only, GET requests) and compares what it says with what this program
// worked out by itself from the raw blocks. Uses curl, so this program needs no TLS library of its own.
use std::collections::{BTreeSet, HashMap};
use std::process::Command;

use serde_json::Value;

use crate::bytes::{address, hex, Hash};
use crate::chain::Chain;
use crate::difficulty::work_of;
use crate::rules::REWARD_WAIT;

pub fn get(url: &str) -> Result<Value, String> {
    let mut last = String::new();
    for attempt in 0..4 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(800 * attempt));
        }
        let out = Command::new("curl").args(["-s", "--max-time", "30", "-H", "accept: application/json", url]).output(); // a 404 still answers in JSON
        match out {
            Ok(out) if out.status.success() => match serde_json::from_slice(&out.stdout) {
                Ok(value) => return Ok(value),
                Err(e) => last = format!("{url}: not JSON: {e}"),
            },
            Ok(out) => last = format!("{url}: curl exit {}", out.status),
            Err(e) => last = format!("curl: {e}"),
        }
    }
    Err(last)
}

// Several GETs at once, answers in the same order.
pub fn get_many(urls: &[String], threads: usize) -> Vec<Result<Value, String>> {
    let mut results: Vec<Option<Result<Value, String>>> = (0..urls.len()).map(|_| None).collect();
    let chunk = urls.len().div_ceil(threads.max(1)).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = urls.chunks(chunk).map(|part| scope.spawn(move || part.iter().map(|u| get(u)).collect::<Vec<_>>())).collect();
        let mut at = 0;
        for handle in handles {
            for result in handle.join().unwrap() {
                results[at] = Some(result);
                at += 1;
            }
        }
    });
    results.into_iter().map(|r| r.unwrap()).collect()
}

fn text(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

pub struct Report {
    pub checked: Vec<String>, // what was compared, for people
    pub differences: Vec<String>,
}

impl Report {
    pub fn new() -> Report {
        Report { checked: vec![], differences: vec![] }
    }
    fn same(&mut self, what: &str, ours: impl ToString, theirs: impl ToString) -> bool {
        let (ours, theirs) = (ours.to_string(), theirs.to_string());
        if ours != theirs {
            self.differences.push(format!("{what}: chain-rs {ours}, JS node {theirs}"));
            return false;
        }
        true
    }
}

// Every block up to `upto`: id, time, miner, payment count, size, difficulty, reward with fees. In full (previous,
// payments hash, nonce, cumulative work and every payment) for blocks with payments, every 50th and the last.
pub fn compare_blocks(chain: &Chain, api: &str, from: u64, upto: u64, report: &mut Report) -> Result<(), String> {
    let mut listed: HashMap<u64, Value> = HashMap::new();
    let mut before = upto + 1;
    while before > from.max(1) {
        let page = get(&format!("{api}/blocks?before={before}&limit=100"))?;
        let rows = page.as_array().ok_or("blocks list is not a list")?.clone();
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let h = row["height"].as_u64().ok_or("block without height")?;
            listed.insert(h, row);
        }
        before = before.saturating_sub(100);
    }
    let mut full = vec![];
    for h in from.max(1)..=upto {
        let ours = &chain.best[h as usize];
        let Some(row) = listed.get(&h) else {
            report.differences.push(format!("block {h}: missing from the JS node's list"));
            continue;
        };
        let w = format!("block {h}");
        report.same(&format!("{w} id"), hex(&ours.id), text(row, "id"));
        report.same(&format!("{w} time"), ours.time, text(row, "time"));
        report.same(&format!("{w} miner"), address(&ours.miner), text(row, "miner"));
        report.same(&format!("{w} payments"), ours.records.len(), text(row, "payments"));
        if ours.size > 0 {
            // 0: a block rebuilt from the API, whose byte size we can't know
            report.same(&format!("{w} size"), ours.size, text(row, "size"));
        }
        report.same(&format!("{w} difficulty"), &ours.difficulty, text(row, "difficulty"));
        report.same(&format!("{w} reward+fees"), ours.reward + ours.fees, text(row, "reward"));
        if !ours.records.is_empty() || h % 50 == 0 || h == upto {
            full.push(h);
        }
    }
    report.checked.push(format!("blocks {}-{upto} from the list: id, time, miner, payment count, size, difficulty, reward with fees", from.max(1)));
    let urls: Vec<String> = full.iter().map(|h| format!("{api}/blocks/{h}")).collect();
    let mut payments = 0;
    for (h, answer) in full.iter().zip(get_many(&urls, 8)) {
        let detail = answer?;
        let ours = &chain.best[*h as usize];
        let w = format!("block {h}");
        report.same(&format!("{w} previous"), hex(&ours.previous), text(&detail, "previous"));
        report.same(&format!("{w} payments hash"), hex(&ours.payments_hash), text(&detail, "paymentsHash"));
        report.same(&format!("{w} nonce"), ours.nonce, text(&detail, "number"));
        if !detail["work"].is_null() {
            // older nodes (the testnet's 0.3.4) don't show it
            report.same(&format!("{w} total work"), &ours.work, text(&detail, "work"));
        }
        let list = detail["payments"].as_array().cloned().unwrap_or_default();
        if report.same(&format!("{w} payment list length"), ours.records.len(), list.len()) {
            for (i, (r, p)) in ours.records.iter().zip(list.iter()).enumerate() {
                let w = format!("block {h} payment {i}");
                report.same(&format!("{w} id"), hex(&r.id), text(p, "id"));
                report.same(&format!("{w} kind"), if r.kind == crate::block::Kind::Payment { "payment" } else { "keyChange" }, text(p, "kind"));
                report.same(&format!("{w} from"), address(&r.from), text(p, "from"));
                report.same(&format!("{w} to"), address(&r.to), text(p, "to"));
                report.same(&format!("{w} amount"), r.amount, text(p, "amount"));
                report.same(&format!("{w} fee"), r.fee, text(p, "fee"));
                report.same(&format!("{w} counter"), r.nonce, text(p, "nonce"));
                report.same(&format!("{w} key generation"), r.generation, text(p, "generation"));
                payments += 1;
            }
        }
    }
    report.checked.push(format!("{} blocks in full (previous, payments hash, nonce, total work, payment list), {payments} payments field by field", full.len()));
    Ok(())
}

// The state at the tip: status, supply and every account. Only meaningful when both are at the same tip.
pub fn compare_state(chain: &Chain, api: &str, report: &mut Report) -> Result<bool, String> {
    let n = &chain.network;
    let tip = chain.tip();
    let status = get(&format!("{api}/status"))?;
    if status["height"].as_u64() != Some(tip.height) || text(&status, "tip") != hex(&tip.id) {
        return Ok(false); // not at the same tip: try again later
    }
    let mut r = Report::new();
    r.same("status genesis", hex(&n.genesis), text(&status, "genesis"));
    r.same("status network", n.name, text(&status, "network"));
    r.same("status difficulty of the next block", work_of(&chain.next_target(None)), text(&status, "difficulty"));
    r.same("status total work", &tip.work, text(&status["sync"], "work"));

    let supply = get(&format!("{api}/supply"))?;
    let h = tip.height;
    let waiting = chain.waiting();
    let has_supply = supply.get("error").is_none(); // older nodes (the testnet's 0.3.4) have no /supply
    if has_supply {
        r.same("supply mined (formula)", n.mined(h), text(&supply, "mined"));
        r.same("supply mined (added up block by block)", chain.rewards_paid, text(&supply, "mined"));
        r.same("supply burned (formula)", n.burned(h), text(&supply, "burned"));
        r.same("supply burned (added up block by block)", chain.burned_total, text(&supply, "burned"));
        r.same("supply waiting", waiting, text(&supply, "waiting"));
        r.same("supply circulating", n.mined(h) - waiting, text(&supply, "circulating"));
        r.same("supply reserve", n.reserve, text(&supply["reserve"], "set"));
        r.same("supply total", n.mined(h) + n.reserve, text(&supply, "total"));
        r.same("supply limit", n.supply_limit().map(|l| l.to_string()).unwrap_or("null".into()), text(&supply, "limit"));
    }
    r.same("mined added up block by block = the schedule's formula", chain.rewards_paid, n.mined(h));
    r.same("burned added up block by block = the schedule's formula", chain.burned_total, n.burned(h));
    // Nothing is made out of thin air: all balances, with what waits, add up to every reward paid.
    let held: u128 = chain.accounts.values().map(|a| a.balance).sum::<u128>() + waiting;
    r.same("all balances + waiting rewards = rewards paid", held, chain.rewards_paid);

    // Every account the JS node lists, and every one we know.
    let mut ours: BTreeSet<Hash> = chain.accounts.keys().copied().collect();
    let start = (chain.best.len() as i64 - REWARD_WAIT as i64 + 1).max(1) as usize;
    for e in &chain.best[start..] {
        ours.insert(e.miner);
    }
    let first = get(&format!("{api}/accounts?page=1&limit=100"))?;
    let total = first["total"].as_u64().unwrap_or(0);
    r.same("account count", ours.len(), total);
    let mut theirs: Vec<Value> = first["accounts"].as_array().cloned().unwrap_or_default();
    let pages = total.div_ceil(100);
    let urls: Vec<String> = (2..=pages).map(|p| format!("{api}/accounts?page={p}&limit=100")).collect();
    for page in get_many(&urls, 4) {
        theirs.extend(page?["accounts"].as_array().cloned().unwrap_or_default());
    }
    let mined_by = |a: &Hash| chain.best[1..].iter().filter(|e| &e.miner == a).count();
    let mut listed = BTreeSet::new();
    for row in &theirs {
        let a = text(row, "address");
        listed.insert(a.clone());
        let Some(key) = crate::bytes::hash_from_hex(a.trim_start_matches("0x")) else { continue };
        if !ours.contains(&key) {
            r.differences.push(format!("account {a}: listed by the JS node, unknown to chain-rs"));
        }
    }
    for a in &ours {
        if !listed.contains(&address(a)) {
            r.differences.push(format!("account {}: known to chain-rs, not listed by the JS node", address(a)));
        }
    }
    let urls: Vec<String> = ours.iter().map(|a| format!("{api}/accounts/{}", address(a))).collect();
    for (a, answer) in ours.iter().zip(get_many(&urls, 8)) {
        let v = answer?;
        let account = chain.accounts.get(a).cloned().unwrap_or_default();
        let w = format!("account {}", address(a));
        let mut field = |label: &str, ours: String, theirs: &Value| {
            if !theirs.is_null() {
                let shown = match theirs { Value::String(t) => t.clone(), other => other.to_string() };
                r.same(&format!("{w} {label}"), ours, shown);
            }
        };
        field("balance", (account.balance + chain.waiting_for(a)).to_string(), &v["balance"]);
        field("spendable", account.balance.to_string(), &v["spendable"]);
        field("counter", account.nonce.to_string(), &v["nonce"]);
        field("keys stored", (!account.keys.is_empty()).to_string(), &v["keysStored"]);
        field("key generation", account.keys.len().saturating_sub(1).to_string(), &v["generation"]);
        field("payment count", chain.history.get(a).copied().unwrap_or(0).to_string(), &v["count"]);
        field("sent", chain.sent.get(a).copied().unwrap_or(0).to_string(), &v["sent"]); // not on 0.3.4
        field("blocks mined", mined_by(a).to_string(), &v["mined"]["count"]);
    }
    // The tip may have moved while we asked. Then the answers mix two tips: try again.
    let after = get(&format!("{api}/status"))?;
    if text(&after, "tip") != hex(&tip.id) {
        return Ok(false);
    }
    report.checked.push(format!(
        "state at block {h} (tip {}): status, {}{} accounts with {} fields each",
        hex(&tip.id),
        if has_supply { "supply (9 numbers), " } else { "" },
        ours.len(),
        if has_supply { 8 } else { 7 }
    ));
    report.differences.extend(r.differences);
    Ok(true)
}

// A block header rebuilt from the API's fields, and the payments as the API shows them.
pub fn block_from_view(v: &Value) -> Result<(Vec<u8>, Vec<crate::chain::Record>), String> {
    let field = |k: &str| crate::bytes::unhex(text(v, k).trim_start_matches("0x")).ok_or(format!("bad field {k}"));
    let number = |x: &Value, k: &str| text(x, k).parse::<u128>().map_err(|_| format!("bad number {k}"));
    let height = v["height"].as_u64().ok_or("no height")?;
    let mut header = vec![1u8];
    header.extend_from_slice(&(height as u32).to_be_bytes());
    header.extend(field("previous")?);
    header.extend(field("paymentsHash")?);
    header.extend(field("miner")?);
    header.extend_from_slice(&(number(v, "time")? as u64).to_be_bytes());
    header.extend_from_slice(&(number(v, "number")? as u64).to_be_bytes());
    if hex(&crate::block::block_id(&header)) != text(v, "id") {
        return Err(format!("block {height}: the header rebuilt from the API doesn't give the API's id"));
    }
    let mut views = vec![];
    for p in v["payments"].as_array().cloned().unwrap_or_default() {
        let hash = |k: &str| crate::bytes::hash_from_hex(text(&p, k).trim_start_matches("0x")).ok_or(format!("bad {k}"));
        views.push(crate::chain::Record {
            id: hash("id")?,
            kind: if text(&p, "kind") == "keyChange" { crate::block::Kind::KeyChange } else { crate::block::Kind::Payment },
            from: hash("from")?,
            to: hash("to")?,
            amount: number(&p, "amount")?,
            fee: number(&p, "fee")?,
            nonce: number(&p, "nonce")?,
            generation: number(&p, "generation")? as u64,
            height,
        });
    }
    Ok((header, views))
}

pub fn block_from_api(api: &str, height: u64) -> Result<(Vec<u8>, Vec<crate::chain::Record>), String> {
    block_from_view(&get(&format!("{api}/blocks/{height}"))?)
}
