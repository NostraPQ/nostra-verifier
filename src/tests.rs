// Small tests of the parts that can go wrong without anybody seeing it. `cargo test` runs them; the program's own
// proof on real blocks is `selftest`.
use serde_json::json;

use crate::block::{self, Keys, Kind, Payment};
use crate::bytes::hex;
use crate::chain::{Account, Chain};
use crate::{api, rules, signers, words};

fn keys(n: u8) -> Keys {
    Keys { lattice: vec![n; block::LATTICE_KEY], hash: vec![n; block::HASH_KEY] }
}

fn payment(from: u8, carried: Option<Keys>, new_keys: Option<Keys>) -> Payment {
    Payment {
        version: 0,
        kind: if new_keys.is_some() { Kind::KeyChange } else { Kind::Payment },
        id: [0; 32],
        message: vec![],
        from: [from; 32],
        to: [9; 32],
        amount: 1,
        fee: 1,
        nonce: 0,
        expires: 0,
        carried,
        generation: None,
        new_keys,
        lattice_sig: vec![],
        hash_sig: vec![],
    }
}

#[test]
fn a_payment_can_use_keys_an_earlier_one_in_its_block_stored() {
    let mut chain = Chain::new(rules::network("rehearsal").unwrap());
    chain.accounts.insert([2; 32], Account { balance: 9, nonce: 0, keys: vec![keys(20), keys(21)] });
    let block = [
        payment(1, Some(keys(10)), None), // a new account stores its keys
        payment(1, None, None),           // ... and uses them
        payment(2, None, Some(keys(22))), // an account changes its keys: signed with the old ones
        payment(2, None, None),           // ... and the next one with the new ones
    ];
    assert_eq!(signers(&chain, &block).unwrap(), [keys(10), keys(10), keys(21), keys(22)]);
    assert!(signers(&chain, &[payment(3, None, None)]).is_err());
}

// A block as the API shows it, with one payment.
fn view(change: impl Fn(&mut serde_json::Value)) -> Result<(), String> {
    let hash = |n: u8| hex(&[n; 32]);
    let mut header = vec![1u8, 0, 0, 0, 7];
    for n in [4, 5, 6] {
        header.extend([n; 32]);
    }
    header.extend(1000u64.to_be_bytes());
    header.extend(1u64.to_be_bytes());
    let mut v = json!({
        "height": 7, "id": hex(&block::block_id(&header)), "previous": hash(4), "paymentsHash": hash(5), "miner": format!("0x{}", hash(6)),
        "time": 1000, "number": "1",
        "payments": [{ "id": hash(1), "kind": "payment", "from": hash(2), "to": hash(3), "amount": "5", "fee": "1", "nonce": "0", "generation": 0 }]
    });
    change(&mut v);
    api::block_from_view(&v).map(|_| ())
}

#[test]
fn an_api_block_no_real_block_could_hold_is_refused() {
    view(|_| {}).unwrap();
    let huge = u128::MAX.to_string();
    for (what, change) in [
        ("an amount over 8 bytes", ("amount", json!(huge))),
        ("a fee over 8 bytes", ("fee", json!(huge))),
        ("a counter over 8 bytes", ("nonce", json!(huge))),
        ("a key generation over 4 bytes", ("generation", json!(1u64 << 33))),
        ("a payment of nothing", ("amount", json!("0"))),
        ("an unknown kind", ("kind", json!("bridge"))),
        ("a key change that moves coins", ("kind", json!("keyChange"))),
    ] {
        assert!(view(|v| v["payments"][0][change.0] = change.1.clone()).is_err(), "{what}");
    }
    assert!(view(|v| v["payments"] = json!([])).is_err(), "payments left out");
    assert!(view(|v| v["payments"] = json!(null)).is_err(), "no payment list");
    assert!(view(|v| v["height"] = json!((1u64 << 32) + 7)).is_err(), "a height over 4 bytes");
}

#[test]
fn options_nobody_knows_are_refused() {
    let read = |line: &str| words(&line.split(' ').map(String::from).collect::<Vec<_>>(), &["--api", "--network"], &["--then-api"], 1);
    assert_eq!(read("file --network testnet blocks.dat --api http://x --then-api").unwrap(), ["blocks.dat"]);
    assert_eq!(read("file testnet --network testnet").unwrap(), ["testnet"]); // the same word as a value and as the file
    for bad in ["file a --apii x", "file a --api", "file a --api --then-api", "file a b", "file a -x", "file a --api x --api y"] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

// A branch judged by its headers alone (peer.rs) must get the same work as the chain those blocks make.
#[test]
fn branch_work_from_headers_equals_the_chain() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/rehearsal-1316.dat");
    let blocks = crate::store::read_records(&path).unwrap().blocks;
    let mut chain = Chain::new(rules::network("rehearsal").unwrap());
    for b in &blocks[..1000] {
        chain.add(b, 2_000_000_000).unwrap();
    }
    let mut full = chain.clone();
    for b in &blocks[1000..] {
        full.add(b, 2_000_000_000).unwrap();
    }
    let headers: Vec<_> = blocks[1000..].iter().map(|b| block::decode_header(&b[..block::HEADER_SIZE]).unwrap()).collect();
    assert_eq!(full.branch_work(1000, &headers, 2_000_000_000).unwrap(), full.tip().work);
    assert_eq!(chain.branch_work(1000, &headers, 2_000_000_000).unwrap(), full.tip().work);
    let mut bad = headers.clone();
    let mut bytes = bad[10].bytes;
    bytes[116] ^= 1;
    bad[10] = block::decode_header(&bytes).unwrap();
    assert!(chain.branch_work(1000, &bad, 2_000_000_000).is_err());
}
