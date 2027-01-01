// Reads the JavaScript node's web API (read only, GET requests) and compares what it says with what this program
// worked out by itself from the raw blocks. Uses curl, so this program needs no TLS library of its own.
use std::collections::{BTreeSet, HashMap};
use std::process::Command;
use std::sync::Mutex;

use serde_json::Value;

use crate::bytes::{address, hex, Hash};
use crate::chain::Chain;
use crate::difficulty::work_of;
use crate::rules::REWARD_WAIT;

// The JSON at a URL. Any answer but 200 is an error, never data.
pub fn get(url: &str) -> Result<Value, String> {
    find(url)?.ok_or(format!("{url}: not there (404)"))
}

// The same, with None for a 404.
fn find(url: &str) -> Result<Option<Value>, String> {
    let mut last = String::new();
    let mut busy = false;
    for attempt in 0..4 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(if busy { 5000 } else { 800 } * attempt));
        }
        busy = false;
        let out = Command::new("curl").args(["-s", "--max-time", "30", "-w", "\n%{http_code}", "-H", "accept: application/json", url]).output();
        match out {
            Ok(out) if out.status.success() => {
                // the answer, then a line with its HTTP status
                let split = out.stdout.iter().rposition(|b| *b == b'\n').unwrap_or(0);
                let (body, status) = out.stdout.split_at(split);
                match String::from_utf8_lossy(status).trim() {
                    "200" => match serde_json::from_slice(body) {
                        Ok(value) => return Ok(Some(value)),
                        Err(e) => last = format!("{url}: not JSON: {e}"),
                    },
                    "404" => return Ok(None),
                    status => {
                        busy = status == "429" || status == "503";
                        last = format!("{url}: answered {status}");
                    }
                }
            }
            Ok(out) => last = format!("{url}: curl exit {}", out.status),
            Err(e) => last = format!("curl: {e}"),
        }
    }
    Err(last)
}

// Several GETs at once, answers in the same order. The first one that fails ends them all.
pub fn get_many(urls: &[String], threads: usize) -> Result<Vec<Value>, String> {
    let chunk = urls.len().div_ceil(threads.max(1)).max(1);
    let failed = Mutex::new(None);
    let parts: Vec<Vec<Value>> = std::thread::scope(|scope| {
        let ask = |part: &[String]| {
            let mut answers = vec![];
            for url in part {
                if failed.lock().unwrap().is_some() {
                    break;
                }
                match get(url) {
                    Ok(value) => answers.push(value),
                    Err(e) => {
                        failed.lock().unwrap().get_or_insert(e);
                    }
                }
            }
            answers
        };
        let handles: Vec<_> = urls.chunks(chunk).map(|part| scope.spawn(move || ask(part))).collect();
        handles.into_iter().map(|handle| handle.join().unwrap()).collect()
    });
    match failed.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(parts.into_iter().flatten().collect()),
    }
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
    pub missing: Vec<String>, // what an older API doesn't show, so it wasn't compared
    pub differences: Vec<String>,
}

impl Report {
    pub fn new() -> Report {
        Report { checked: vec![], missing: vec![], differences: vec![] }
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

// The testnet once ran node 0.3.4, whose API has no /supply, no `work` in a block and no `sent` in an account. Only
// there may these be missing, and then the report says so. Anywhere else a missing field is a difference.
fn older_api(chain: &Chain) -> bool {
    chain.network.key == "testnet"
}

// Every block up to `upto`: id, time, miner, payment count, size, difficulty, reward with fees. In full (previous,
// payments hash, nonce, cumulative work and every payment) for blocks with payments, every 50th and the last.
pub fn compare_blocks(chain: &Chain, api: &str, from: u64, upto: u64, report: &mut Report) -> Result<(), String> {
    if from.max(1) > upto {
        return Err(format!("there are no blocks {from}-{upto} to compare"));
    }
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
        // the list counts bridge items too (the block's own payment list doesn't show them)
        report.same(&format!("{w} payments"), ours.records.len() + ours.bridge_items, text(row, "payments"));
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
    let mut without_work = 0;
    for (h, detail) in full.iter().zip(get_many(&urls, 8)?) {
        let ours = &chain.best[*h as usize];
        let w = format!("block {h}");
        report.same(&format!("{w} previous"), hex(&ours.previous), text(&detail, "previous"));
        report.same(&format!("{w} payments hash"), hex(&ours.payments_hash), text(&detail, "paymentsHash"));
        report.same(&format!("{w} nonce"), ours.nonce, text(&detail, "number"));
        if detail["work"].is_null() && older_api(chain) {
            without_work += 1;
        } else {
            report.same(&format!("{w} total work"), &ours.work, text(&detail, "work"));
        }
        let Some(list) = detail["payments"].as_array() else {
            report.differences.push(format!("{w}: the JS node shows no payment list"));
            continue;
        };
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
    if without_work > 0 {
        report.missing.push(format!("the total work of {without_work} blocks: this API doesn't show it"));
    }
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

    let supply = find(&format!("{api}/supply"))?;
    let h = tip.height;
    let waiting = chain.waiting();
    let claimed = chain.bridge.claimed; // paid out by the bridge, from the reserve
    let has_supply = supply.is_some() || !older_api(chain);
    if has_supply {
        let supply = supply.unwrap_or_default();
        r.same("supply mined (formula)", n.mined(h), text(&supply, "mined"));
        r.same("supply mined (added up block by block)", chain.rewards_paid, text(&supply, "mined"));
        r.same("supply burned (formula)", n.burned(h), text(&supply, "burned"));
        r.same("supply burned (added up block by block)", chain.burned_total, text(&supply, "burned"));
        r.same("supply waiting", waiting, text(&supply, "waiting"));
        r.same("supply circulating (mined - waiting + paid by the bridge)", n.mined(h) - waiting + claimed, text(&supply, "circulating"));
        r.same("supply reserve", n.reserve, text(&supply["reserve"], "set"));
        if n.bridge.is_some() {
            let b = &chain.bridge;
            r.same("supply reserve claimed", b.claimed, text(&supply["reserve"], "claimed"));
            r.same("supply reserve pending", b.pending_amount, text(&supply["reserve"], "pending"));
            r.same("supply reserve left", b.reserve_left(n), text(&supply["reserve"], "left"));
            r.same("supply reserve voided", b.voided, text(&supply["reserve"], "voided"));
        }
        r.same("supply total", n.mined(h) + n.reserve, text(&supply, "total"));
        r.same("supply limit", n.supply_limit().map(|l| l.to_string()).unwrap_or("null".into()), text(&supply, "limit"));
    }
    r.same("mined added up block by block = the schedule's formula", chain.rewards_paid, n.mined(h));
    r.same("burned added up block by block = the schedule's formula", chain.burned_total, n.burned(h));
    // Nothing is made out of thin air: all balances, with what waits, add up to every reward paid plus what the
    // bridge paid out of the reserve.
    let held: u128 = chain.accounts.values().map(|a| a.balance).sum::<u128>() + waiting;
    r.same("all balances + waiting rewards = rewards paid + bridge payouts", held, chain.rewards_paid + claimed);
    let mut bridge_note = String::new();
    if let Some(rule) = &n.bridge {
        bridge_note = compare_bridge(chain, rule, api, &mut r)?;
    }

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
    // A total far above ours is a difference already (above): don't ask for all those pages.
    let pages = total.min(ours.len() as u64 + 1000).div_ceil(100);
    let urls: Vec<String> = (2..=pages).map(|p| format!("{api}/accounts?page={p}&limit=100")).collect();
    for page in get_many(&urls, 4)? {
        theirs.extend(page["accounts"].as_array().cloned().unwrap_or_default());
    }
    let mut mined: HashMap<Hash, u64> = HashMap::new();
    for e in &chain.best[1..] {
        *mined.entry(e.miner).or_default() += 1;
    }
    let mut listed = BTreeSet::new();
    for row in &theirs {
        let a = text(row, "address");
        listed.insert(a.clone());
        let Some(key) = crate::bytes::hash_from_hex(a.trim_start_matches("0x")) else {
            r.differences.push(format!("account {a:?}: listed by the JS node, not an address"));
            continue;
        };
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
    let mut without_sent = 0;
    for (a, v) in ours.iter().zip(get_many(&urls, 8)?) {
        let account = chain.accounts.get(a).cloned().unwrap_or_default();
        let w = format!("account {}", address(a));
        let mut field = |label: &str, ours: String, theirs: &Value| {
            let shown = match theirs { Value::String(t) => t.clone(), other => other.to_string() };
            r.same(&format!("{w} {label}"), ours, shown);
        };
        field("balance", (account.balance + chain.waiting_for(a)).to_string(), &v["balance"]);
        field("spendable", account.balance.to_string(), &v["spendable"]);
        field("counter", account.nonce.to_string(), &v["nonce"]);
        field("keys stored", (!account.keys.is_empty()).to_string(), &v["keysStored"]);
        field("key generation", account.keys.len().saturating_sub(1).to_string(), &v["generation"]);
        field("payment count", chain.history.get(a).copied().unwrap_or(0).to_string(), &v["count"]);
        field("blocks mined", mined.get(a).copied().unwrap_or(0).to_string(), &v["mined"]["count"]);
        if v["sent"].is_null() && older_api(chain) {
            without_sent += 1;
        } else {
            field("sent", chain.sent.get(a).copied().unwrap_or(0).to_string(), &v["sent"]);
        }
    }
    // The tip may have moved while we asked. Then the answers mix two tips: try again.
    let after = get(&format!("{api}/status"))?;
    if text(&after, "tip") != hex(&tip.id) {
        return Ok(false);
    }
    report.checked.push(format!(
        "state at block {h} (tip {}): status, {}{bridge_note}{} accounts with {} fields each",
        hex(&tip.id),
        if has_supply { if n.bridge.is_some() { "supply (13 numbers), " } else { "supply (9 numbers), " } } else { "" },
        ours.len(),
        if without_sent == 0 { 8 } else { 7 }
    ));
    if !has_supply {
        report.missing.push(format!("the supply at block {h}: this API has no /supply"));
    }
    if without_sent > 0 {
        report.missing.push(format!("the amount sent of {without_sent} accounts at block {h}: this API doesn't show it"));
    }
    report.differences.extend(r.differences);
    Ok(true)
}

// A block header rebuilt from the API's fields, and the payments as the API shows them.
pub fn block_from_view(v: &Value) -> Result<(Vec<u8>, Vec<crate::chain::Record>), String> {
    let field = |k: &str| crate::bytes::unhex(text(v, k).trim_start_matches("0x")).ok_or(format!("bad field {k}"));
    // In a block these are 8-byte fields, the height and the key generation 4: a bigger number can't be real.
    let number = |x: &Value, k: &str| text(x, k).parse::<u64>().map_err(|_| format!("bad number {k}"));
    let height = v["height"].as_u64().filter(|h| *h <= u32::MAX as u64).ok_or("no height")?;
    let mut header = vec![1u8];
    header.extend_from_slice(&(height as u32).to_be_bytes());
    header.extend(field("previous")?);
    header.extend(field("paymentsHash")?);
    header.extend(field("miner")?);
    header.extend_from_slice(&number(v, "time")?.to_be_bytes());
    header.extend_from_slice(&number(v, "number")?.to_be_bytes());
    if hex(&crate::block::block_id(&header)) != text(v, "id") {
        return Err(format!("block {height}: the header rebuilt from the API doesn't give the API's id"));
    }
    let mut views = vec![];
    for p in v["payments"].as_array().cloned().ok_or(format!("block {height}: no payment list"))? {
        let hash = |k: &str| crate::bytes::hash_from_hex(text(&p, k).trim_start_matches("0x")).ok_or(format!("bad {k}"));
        let kind = match text(&p, "kind").as_str() {
            "payment" => crate::block::Kind::Payment,
            "keyChange" => crate::block::Kind::KeyChange,
            other => return Err(format!("block {height}: a payment of an unknown kind ({other})")),
        };
        let view = crate::chain::Record {
            id: hash("id")?,
            kind,
            from: hash("from")?,
            to: hash("to")?,
            amount: number(&p, "amount")? as u128,
            fee: number(&p, "fee")? as u128,
            nonce: number(&p, "nonce")? as u128,
            generation: number(&p, "generation").ok().filter(|g| *g <= u32::MAX as u64).ok_or("bad number generation")?,
            height,
        };
        // What no block can hold: a payment of nothing, or a key change that moves coins.
        if kind == crate::block::Kind::Payment && view.amount == 0 {
            return Err(format!("block {height}: a payment of nothing"));
        }
        if kind == crate::block::Kind::KeyChange && (view.amount != 0 || view.to != view.from) {
            return Err(format!("block {height}: a key change that moves coins"));
        }
        views.push(view);
    }
    // The header says whether the block has payments at all.
    if views.is_empty() != (header[37..69] == crate::block::payments_hash(&[])) {
        return Err(format!("block {height}: the API's payment list doesn't fit the block's payments hash"));
    }
    Ok((header, views))
}

pub fn block_from_api(api: &str, height: u64) -> Result<(Vec<u8>, Vec<crate::chain::Record>), String> {
    block_from_view(&get(&format!("{api}/blocks/{height}"))?)
}

// The bridge at the tip against the JS node's /bridge and /bridge/releases: the rule's settings, its state, and every
// release and control on the chain. Gives a short note for the report.
fn compare_bridge(chain: &Chain, rule: &crate::bridge::Rule, api: &str, r: &mut Report) -> Result<String, String> {
    let b = &chain.bridge;
    let h = chain.tip().height;
    let v = get(&format!("{api}/bridge"))?;
    r.same("bridge height", h, text(&v, "height"));
    r.same("bridge from", rule.from, text(&v, "from"));
    r.same("bridge set id", hex(&rule.set_id), text(&v, "setId"));
    let prints: Vec<String> = rule.fingerprints().iter().map(|f| hex(f)).collect();
    let theirs: Vec<String> = v["signers"].as_array().cloned().unwrap_or_default().iter().map(|x| x.as_str().unwrap_or("").to_string()).collect();
    r.same("bridge signer fingerprints", prints.join(","), theirs.join(","));
    r.same("bridge threshold/pause/resume", format!("{}/{}/{}", rule.threshold, rule.pause, rule.resume), format!("{}/{}/{}", text(&v, "threshold"), text(&v, "pause"), text(&v, "resume")));
    r.same("bridge source chain", rule.chain_id, text(&v["source"], "chainId"));
    r.same("bridge source vault", format!("0x{}", hex(&rule.vault)), text(&v["source"], "vault"));
    r.same("bridge wait", rule.wait, text(&v, "wait"));
    r.same("bridge first lock", rule.first_lock, text(&v, "firstLock"));
    r.same("bridge window limit", rule.limit, text(&v["window"], "limit"));
    r.same("bridge next lock", b.next, text(&v, "next"));
    r.same("bridge credited", b.credited, text(&v, "credited"));
    r.same("bridge paused", b.paused, text(&v, "paused"));
    r.same("bridge controls", b.controls, text(&v, "controls"));
    r.same("bridge window used (for the next block)", b.window_used(h + 1, rule), text(&v["window"], "used"));
    r.same("bridge reserve claimed", b.claimed, text(&v["reserve"], "claimed"));
    r.same("bridge reserve pending", b.pending_amount, text(&v["reserve"], "pending"));
    r.same("bridge reserve voided", b.voided, text(&v["reserve"], "voided"));
    let pending: Vec<String> = b.pending.iter().map(|p| format!("{}:{}:{}:{}", p.first, p.entries.len(), p.total, p.at)).collect();
    let theirs: Vec<String> = v["pending"].as_array().cloned().unwrap_or_default().iter().map(|p| format!("{}:{}:{}:{}", text(p, "first"), text(p, "count"), text(p, "total"), text(p, "at"))).collect();
    r.same("bridge pending batches", pending.join(","), theirs.join(","));
    // Every item on the chain.
    let list = get(&format!("{api}/bridge/releases?limit=10000"))?;
    let batches = list["batches"].as_array().cloned().unwrap_or_default();
    let controls = list["controls"].as_array().cloned().unwrap_or_default();
    let ours_releases: Vec<_> = chain.bridge_log.iter().filter(|l| l.release).collect();
    let ours_controls: Vec<_> = chain.bridge_log.iter().filter(|l| !l.release).collect();
    r.same("bridge release batches on the chain", ours_releases.len(), batches.len());
    r.same("bridge controls on the chain", ours_controls.len(), controls.len());
    let bits = |x: u8| (0..8).filter(|i| x >> i & 1 == 1).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let list_bits = |x: &Value| x["signers"].as_array().cloned().unwrap_or_default().iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let mut paid_entries = 0;
    for (ours, theirs) in ours_releases.iter().zip(batches.iter()) {
        let w = format!("bridge release at block {}", ours.height);
        r.same(&format!("{w} height"), ours.height, text(theirs, "height"));
        r.same(&format!("{w} id"), hex(&ours.id), text(theirs, "id"));
        r.same(&format!("{w} first lock"), ours.first, text(theirs, "first"));
        r.same(&format!("{w} count"), ours.count, text(theirs, "count"));
        r.same(&format!("{w} signers"), bits(ours.signers), list_bits(theirs));
        let entries = theirs["entries"].as_array().cloned().unwrap_or_default();
        let total: u128 = entries.iter().map(|e| text(e, "amount").parse::<u128>().unwrap_or(0)).sum();
        r.same(&format!("{w} total"), ours.amount, total);
        for e in &entries {
            let lock: u64 = text(e, "lock").parse().unwrap_or(0);
            let status = if lock < b.credited { "paid" } else { "pending" }; // no resume after the opening one voids anything here
            r.same(&format!("{w} lock {lock} status"), status, text(e, "status"));
            paid_entries += (status == "paid") as usize;
        }
    }
    for (ours, theirs) in ours_controls.iter().zip(controls.iter()) {
        let w = format!("bridge control at block {}", ours.height);
        r.same(&format!("{w} height"), ours.height, text(theirs, "height"));
        r.same(&format!("{w} id"), hex(&ours.id), text(theirs, "id"));
        r.same(&format!("{w} sequence"), ours.first, text(theirs, "sequence"));
        r.same(&format!("{w} action"), if ours.count == 1 { "pause" } else { "resume" }, text(theirs, "action"));
        r.same(&format!("{w} voidFrom"), ours.amount, text(theirs, "voidFrom"));
        r.same(&format!("{w} signers"), bits(ours.signers), list_bits(theirs));
    }
    Ok(format!("the bridge (settings, state, {} releases with {paid_entries} locks paid, {} controls), ", ours_releases.len(), ours_controls.len()))
}
