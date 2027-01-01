// Blocks and payments: their one valid byte form, their ids, and the checks that need no chain.
//
//   header: version 1 | height 4 | previous 32 | payments 32 | miner 32 | time 8 | nonce 8   (117 bytes)
//   then the payments, one after another, each sized by its first byte:
//   1  payment, keys included:    version | ML-DSA key 1952 | SLH-DSA key 32 | to 32 | amount 8 | fee 8 | counter 8 | expires 4
//   2  payment, keys on chain:    version | from 32 | to 32 | amount 8 | fee 8 | counter 8 | expires 4
//   3  key change, keys on chain: version | from 32 | generation 4 | new ML-DSA key 1952 | new SLH-DSA key 32 | fee 8 | counter 8 | expires 4
//   4  key change, keys included: version | ML-DSA key 1952 | SLH-DSA key 32 | generation 4 | new ML-DSA key | new SLH-DSA key | fee 8 | counter 8 | expires 4
//   then, for every form:         ML-DSA-65 signature 3309 | SLH-DSA-SHA2-128s signature 7856
use crate::bytes::{be, sha256, Hash};
use crate::rules::Network;
use num_bigint::BigUint;

pub const HEADER_SIZE: usize = 117;
const VERSION: u8 = 1;
const MAX_SAFE_INTEGER: u128 = (1 << 53) - 1;
pub const LATTICE_KEY: usize = 1952;
pub const HASH_KEY: usize = 32;
pub const LATTICE_SIG: usize = 3309;
pub const HASH_SIG: usize = 7856;

#[derive(Clone, Debug)]
pub struct Header {
    pub id: Hash,
    pub bytes: [u8; HEADER_SIZE],
    pub height: u64,
    pub previous: Hash,
    pub payments: Hash,
    pub miner: Hash,
    pub time: i64,
    pub nonce: u64,
}

pub fn block_id(header: &[u8]) -> Hash {
    sha256(&[b"Nostra block v1\n", header])
}

pub fn payments_hash(body: &[u8]) -> Hash {
    sha256(&[b"Nostra block payments v1\n", body])
}

// scrypt N=4096 r=8 p=1, the header as password and salt, 32 bytes, read as a number biggest byte first.
pub fn pow_hash(header: &[u8]) -> BigUint {
    let params = scrypt::Params::new(12, 8, 1, 32).expect("scrypt parameters");
    let mut out = [0u8; 32];
    scrypt::scrypt(header, header, &params, &mut out).expect("scrypt output length");
    BigUint::from_bytes_be(&out)
}

pub fn decode_header(bytes: &[u8]) -> Result<Header, String> {
    if bytes.len() != HEADER_SIZE {
        return Err("header has the wrong size".into());
    }
    if bytes[0] != VERSION {
        return Err("unknown block version".into());
    }
    let time = be(&bytes[101..109]);
    if time > MAX_SAFE_INTEGER {
        return Err("impossible block time".into());
    }
    Ok(Header {
        id: block_id(bytes),
        bytes: bytes.try_into().unwrap(),
        height: be(&bytes[1..5]) as u64,
        previous: bytes[5..37].try_into().unwrap(),
        payments: bytes[37..69].try_into().unwrap(),
        miner: bytes[69..101].try_into().unwrap(),
        time: time as i64,
        nonce: be(&bytes[109..117]) as u64,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Payment,
    KeyChange,
}

struct Form {
    kind: Kind,
    label: &'static str,
    fields: &'static [(&'static str, usize)],
}

const FORMS: [Form; 4] = [
    Form { kind: Kind::Payment, label: "Nostra payment v1", fields: &[("version", 1), ("lk", LATTICE_KEY), ("hk", HASH_KEY), ("to", 32), ("amount", 8), ("fee", 8), ("nonce", 8), ("expires", 4)] },
    Form { kind: Kind::Payment, label: "Nostra payment v2", fields: &[("version", 1), ("from", 32), ("to", 32), ("amount", 8), ("fee", 8), ("nonce", 8), ("expires", 4)] },
    Form { kind: Kind::KeyChange, label: "Nostra key change v1", fields: &[("version", 1), ("from", 32), ("generation", 4), ("nlk", LATTICE_KEY), ("nhk", HASH_KEY), ("fee", 8), ("nonce", 8), ("expires", 4)] },
    Form { kind: Kind::KeyChange, label: "Nostra key change v1", fields: &[("version", 1), ("lk", LATTICE_KEY), ("hk", HASH_KEY), ("generation", 4), ("nlk", LATTICE_KEY), ("nhk", HASH_KEY), ("fee", 8), ("nonce", 8), ("expires", 4)] },
];

fn form(version: u8) -> Option<&'static Form> {
    if (1..=4).contains(&version) {
        Some(&FORMS[version as usize - 1])
    } else {
        None
    }
}
fn signed_size(form: &Form) -> usize {
    form.fields.iter().map(|(_, size)| size).sum()
}
pub fn size_of(version: u8) -> Option<usize> {
    form(version).map(|f| signed_size(f) + LATTICE_SIG + HASH_SIG)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub lattice: Vec<u8>,
    pub hash: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Payment {
    pub version: u8,
    pub kind: Kind,
    pub id: Hash,
    pub message: Vec<u8>, // what both signatures cover
    pub from: Hash,
    pub to: Hash,
    pub amount: u128,
    pub fee: u128,
    pub nonce: u128,
    pub expires: u64, // last block height it may go into, 0: never
    pub carried: Option<Keys>, // forms 1 and 4
    pub generation: Option<u64>, // key changes only
    pub new_keys: Option<Keys>,
    pub lattice_sig: Vec<u8>,
    pub hash_sig: Vec<u8>,
}

pub fn address_of(keys: &Keys) -> Hash {
    sha256(&[b"Nostra address v1\n", &keys.lattice, &keys.hash])
}

pub fn decode_payment(bytes: &[u8], network: &Network) -> Result<Payment, String> {
    let version = *bytes.first().ok_or("empty payment")?;
    let form = form(version).ok_or("unknown payment version")?;
    let signed = signed_size(form);
    if bytes.len() != signed + LATTICE_SIG + HASH_SIG {
        return Err("payment has the wrong size".into());
    }
    let mut at = 0;
    let mut field = std::collections::HashMap::new();
    for (name, size) in form.fields {
        field.insert(*name, &bytes[at..at + size]);
        at += size;
    }
    let lattice_sig = bytes[at..at + LATTICE_SIG].to_vec();
    let hash_sig = bytes[at + LATTICE_SIG..].to_vec();
    let mut message = format!("{}\n{}\n", form.label, network.name).into_bytes();
    message.extend_from_slice(&network.genesis);
    message.extend_from_slice(&bytes[..signed]);
    let carried = field.get("lk").map(|lk| Keys { lattice: lk.to_vec(), hash: field["hk"].to_vec() });
    let from: Hash = match field.get("from") {
        Some(f) => (*f).try_into().unwrap(),
        None => address_of(carried.as_ref().unwrap()),
    };
    let payment = Payment {
        version,
        kind: form.kind,
        id: sha256(&[&message]),
        from,
        to: field.get("to").map(|t| (*t).try_into().unwrap()).unwrap_or(from),
        amount: field.get("amount").map(|a| be(a)).unwrap_or(0),
        fee: be(field["fee"]),
        nonce: be(field["nonce"]),
        expires: be(field["expires"]) as u64,
        generation: field.get("generation").map(|g| be(g) as u64),
        new_keys: field.get("nlk").map(|nlk| Keys { lattice: nlk.to_vec(), hash: field["nhk"].to_vec() }),
        carried,
        message,
        lattice_sig,
        hash_sig,
    };
    if payment.kind == Kind::Payment && payment.amount == 0 {
        return Err("payment amount is zero".into());
    }
    if payment.kind == Kind::KeyChange {
        if version == 4 && payment.generation != Some(0) {
            return Err("a key change that carries its keys must be the first one".into());
        }
        if let (Some(new), Some(own)) = (&payment.new_keys, &payment.carried) {
            if new == own {
                return Err("a key change must bring new keys".into());
            }
        }
    }
    Ok(payment)
}

pub struct Block {
    pub header: Header,
    pub payments: Vec<Payment>,
    // Bridge items (forms 5 and 6, bridge.rs), in body order. They change only the bridge's state, and a release's coins
    // are paid at the start of a later block, so where they sit among the payments changes nothing.
    pub bridge: Vec<crate::bridge::Item>,
    pub size: usize,
}

// Size first, then that the payments fill the body exactly, then the header, then that the body matches the header.
pub fn decode_block(bytes: &[u8], network: &Network) -> Result<Block, String> {
    if bytes.len() < HEADER_SIZE || bytes.len() > network.max_block_size {
        return Err(format!("block has the wrong size ({} bytes)", bytes.len()));
    }
    let body = &bytes[HEADER_SIZE..];
    let mut at = 0usize;
    let mut sizes = vec![];
    while at < body.len() {
        // A payment (forms 1-4), or on a network with a bridge, a bridge item (forms 5-6, sized by their content).
        let size = size_of(body[at]).or_else(|| crate::bridge::size_at(body, at, network));
        match size {
            Some(size) if at + size <= body.len() => {
                sizes.push((at, size));
                at += size;
            }
            _ => return Err("payments don't fill the block body exactly".into()),
        }
    }
    let header = decode_header(&bytes[..HEADER_SIZE])?;
    if payments_hash(body) != header.payments {
        return Err("payments don't match the header".into());
    }
    let mut payments = vec![];
    let mut bridge = vec![];
    for (at, size) in sizes {
        let one = &body[at..at + size];
        if size_of(one[0]).is_some() {
            payments.push(decode_payment(one, network)?);
        } else {
            bridge.push(crate::bridge::decode_item(one, network)?);
        }
    }
    Ok(Block { header, payments, bridge, size: bytes.len() })
}
