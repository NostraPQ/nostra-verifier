// Talks to one Nostra node as a plain peer (no protected link), the way an older node would: it says hello, asks for
// headers and blocks, and answers what it is asked. It never mines and never sends a block or a payment of its own.
//
// A message is: type 1 | length 4 | content.
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::block::{block_id, HEADER_SIZE};
use crate::bytes::{hex, Hash};
use crate::chain::Chain;
use crate::store::Store;

pub const HELLO: u8 = 1;
pub const GET_HEADERS: u8 = 2;
pub const HEADERS: u8 = 3;
pub const GET_BLOCK: u8 = 4;
pub const BLOCK: u8 = 5;
pub const PAYMENT: u8 = 6;
pub const TIP: u8 = 7;
pub const ABOUT: u8 = 8;

const MAX_HEADERS: usize = 500;
const AHEAD: usize = 16; // blocks asked for ahead of the one being checked
const KEEPALIVE: Duration = Duration::from_secs(30);
const PATIENCE: Duration = Duration::from_secs(60);

fn limit(kind: u8, max_block: usize) -> Option<usize> {
    Some(match kind {
        HELLO => 72,
        GET_HEADERS => 64 * 32,
        HEADERS => MAX_HEADERS * HEADER_SIZE,
        GET_BLOCK => 32,
        BLOCK => max_block,
        PAYMENT => 15_158,
        TIP => 32,
        ABOUT => 36,
        _ => return None,
    })
}

pub struct Peer {
    writer: TcpStream,
    inbox: Receiver<Result<(u8, Vec<u8>), String>>,
    pub their_work: num_bigint::BigUint,
    last_sent: Instant,
    pub payments_seen: u64,
}

fn random8() -> [u8; 8] {
    let mut bytes = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut bytes);
    }
    // Not "NST": we say we are a node of level 0, which knows types 1 to 7 and sets up no protected link.
    if &bytes[..3] == b"NST" {
        bytes[0] = 0;
    }
    bytes
}

fn work_bytes(work: &num_bigint::BigUint) -> [u8; 32] {
    let raw = work.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - raw.len()..].copy_from_slice(&raw);
    out
}

impl Peer {
    pub fn connect(address: &str, chain: &Chain) -> Result<Peer, String> {
        let target = address.to_socket_addrs().map_err(|e| format!("{address}: {e}"))?.next().ok_or("no address")?;
        let stream = TcpStream::connect_timeout(&target, Duration::from_secs(15)).map_err(|e| format!("{address}: {e}"))?;
        stream.set_nodelay(true).ok();
        let mut reader = stream.try_clone().map_err(|e| e.to_string())?;
        let max_block = chain.network.max_block_size;
        let (tx, inbox) = channel();
        std::thread::spawn(move || loop {
            let mut head = [0u8; 5];
            if let Err(e) = reader.read_exact(&mut head) {
                let _ = tx.send(Err(format!("connection closed: {e}")));
                return;
            }
            let length = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
            match limit(head[0], max_block) {
                Some(most) if length <= most => {}
                _ => {
                    let _ = tx.send(Err(format!("message type {} of {length} bytes is not allowed", head[0])));
                    return;
                }
            }
            let mut body = vec![0u8; length];
            if let Err(e) = reader.read_exact(&mut body) {
                let _ = tx.send(Err(format!("connection closed: {e}")));
                return;
            }
            if tx.send(Ok((head[0], body))).is_err() {
                return;
            }
        });
        let mut peer = Peer { writer: stream, inbox, their_work: Default::default(), last_sent: Instant::now(), payments_seen: 0 };
        let mut hello = chain.network.genesis.to_vec();
        hello.extend_from_slice(&work_bytes(&chain.tip().work));
        hello.extend_from_slice(&random8());
        peer.send(HELLO, &hello)?;
        let (kind, body) = peer.next(PATIENCE)?.ok_or("no hello from the other node")?;
        if kind != HELLO || body.len() != 72 {
            return Err(format!("expected hello, got type {kind}"));
        }
        if body[..32] != chain.network.genesis {
            return Err(format!("the other node is on another blockchain (genesis {})", hex(&body[..32])));
        }
        peer.their_work = num_bigint::BigUint::from_bytes_be(&body[32..64]);
        Ok(peer)
    }

    pub fn send(&mut self, kind: u8, body: &[u8]) -> Result<(), String> {
        let mut message = Vec::with_capacity(5 + body.len());
        message.push(kind);
        message.extend_from_slice(&(body.len() as u32).to_be_bytes());
        message.extend_from_slice(body);
        self.last_sent = Instant::now();
        self.writer.write_all(&message).map_err(|e| e.to_string())
    }

    fn next(&mut self, wait: Duration) -> Result<Option<(u8, Vec<u8>)>, String> {
        match self.inbox.recv_timeout(wait) {
            Ok(message) => message.map(Some),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err("connection closed".into()),
        }
    }

    // Waits for a message of `wanted`, answering anything else that comes meanwhile.
    fn expect(&mut self, wanted: u8, chain: &Chain, store: &mut Store) -> Result<Vec<u8>, String> {
        let start = Instant::now();
        loop {
            let left = PATIENCE.checked_sub(start.elapsed()).ok_or_else(|| format!("no answer of type {wanted} in time"))?;
            let Some((kind, body)) = self.next(left)? else { continue };
            if kind == wanted {
                return Ok(body);
            }
            self.other(kind, body, chain, store)?;
        }
    }

    // What the other node may send at any time.
    fn other(&mut self, kind: u8, body: Vec<u8>, chain: &Chain, store: &mut Store) -> Result<(), String> {
        match kind {
            TIP if body.len() == 32 => self.their_work = num_bigint::BigUint::from_bytes_be(&body),
            PAYMENT => self.payments_seen += 1, // waiting payments: a verifier doesn't keep a queue yet
            ABOUT => {}
            GET_HEADERS => {
                // The same answer a JavaScript node gives: our headers after the first id we have on our chain.
                let mut from = 0u64;
                for id in body.chunks(32) {
                    if let Some(h) = chain.height_of(&id.try_into().unwrap_or([0; 32])) {
                        from = h;
                        break;
                    }
                }
                let headers: Vec<u8> = chain.best.iter().skip(from as usize + 1).take(MAX_HEADERS).flat_map(|e| e.header).collect();
                self.send(HEADERS, &headers)?;
            }
            GET_BLOCK => {
                let id: Hash = body.as_slice().try_into().unwrap_or([0; 32]);
                let bytes = chain.height_of(&id).filter(|h| *h > 0).and_then(|h| store.read(h)).unwrap_or_default();
                self.send(BLOCK, &bytes)?;
            }
            _ => return Err(format!("unexpected message type {kind}")),
        }
        Ok(())
    }

    pub fn keepalive(&mut self, chain: &Chain) -> Result<(), String> {
        if self.last_sent.elapsed() >= KEEPALIVE {
            self.send(TIP, &work_bytes(&chain.tip().work))?;
        }
        Ok(())
    }

    // Waits up to `wait` for the other node to announce more work than ours.
    pub fn wait_for_more(&mut self, wait: Duration, chain: &Chain, store: &mut Store) -> Result<bool, String> {
        let start = Instant::now();
        while start.elapsed() < wait {
            self.keepalive(chain)?;
            if self.their_work > chain.tip().work {
                return Ok(true);
            }
            if let Some((kind, body)) = self.next(Duration::from_secs(1))? {
                self.other(kind, body, chain, store)?;
            }
        }
        Ok(self.their_work > chain.tip().work)
    }

    // Catches up with the other node's chain. Every block is checked by `chain.add` before the next is asked for
    // beyond the window. Returns how many blocks were added. On a chain change, our newest blocks are undone first.
    pub fn sync(&mut self, chain: &mut Chain, store: &mut Store, mut on_block: impl FnMut(&Chain)) -> Result<u64, String> {
        let mut added = 0;
        loop {
            // Some of our newest blocks, then fewer and fewer, back to the start.
            let mut locator = vec![];
            let mut height = chain.tip().height as i64;
            let mut step = 1;
            while height > 0 {
                locator.extend_from_slice(&chain.best[height as usize].id);
                if locator.len() / 32 > 10 {
                    step *= 2;
                }
                height -= step;
            }
            locator.extend_from_slice(&chain.network.genesis);
            self.send(GET_HEADERS, &locator)?;
            let body = self.expect(HEADERS, chain, store)?;
            if body.len() % HEADER_SIZE != 0 {
                return Err("headers of the wrong size".into());
            }
            if body.is_empty() {
                return Ok(added);
            }
            let ids: Vec<Hash> = body.chunks(HEADER_SIZE).map(block_id).collect();
            let first_previous: Hash = body[5..37].try_into().unwrap();
            let fork = chain.height_of(&first_previous).ok_or("headers that don't connect to our chain")?;
            if fork < chain.tip().height {
                eprintln!("Chain change: the other node's chain leaves ours after block {fork}; undoing {} block(s).", chain.tip().height - fork);
                while chain.tip().height > fork {
                    chain.undo();
                }
                store.keep(fork as usize)?;
            }
            let mut asked = 0usize;
            let mut next = 0usize;
            while next < ids.len() {
                while asked < ids.len() && asked < next + AHEAD {
                    self.send(GET_BLOCK, &ids[asked])?;
                    asked += 1;
                }
                let block = self.expect(BLOCK, chain, store)?;
                if block.len() < HEADER_SIZE || block_id(&block[..HEADER_SIZE]) != ids[next] {
                    return Err(format!("the other node sent a block we didn't ask for (wanted {})", hex(&ids[next])));
                }
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
                let height = chain.tip().height + 1;
                if let Err(e) = chain.add(&block, now) {
                    return Err(format!("block {height} ({}) refused: {e}", hex(&ids[next])));
                }
                store.append(&block)?;
                added += 1;
                next += 1;
                on_block(chain);
            }
        }
    }
}
