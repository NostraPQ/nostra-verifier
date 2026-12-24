// Talks to one Nostra node as a plain peer (no protected link), the way an older node would: it says hello, asks for
// headers and blocks, and answers what it is asked. It never mines and never sends a block or a payment of its own.
//
// A message is: type 1 | length 4 | content.
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::block::{block_id, decode_header, Header, HEADER_SIZE};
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
const SILENCE: Duration = Duration::from_secs(90); // a node announces its tip every 30 s: after this it is gone
const MAX_WAITING: usize = 64_000_000; // bytes of messages kept for later. Past it, reading waits, and so does the sender
const MAX_BRANCH_PAGES: usize = 4; // pages of headers read of a branch before it must show more work than our chain

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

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
    heard: Arc<Mutex<Instant>>,      // when the last whole message came
    waiting: Arc<AtomicUsize>,       // bytes in `inbox`
    pub uncompared: Option<u64>,     // the lowest block that changed since the last comparison with the API
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(5 + body.len());
    message.push(kind);
    message.extend_from_slice(&(body.len() as u32).to_be_bytes());
    message.extend_from_slice(body);
    message
}
// What a message counts for in `waiting`: its content, and a little for an empty one.
fn weight(body: &[u8]) -> usize {
    body.len() + 64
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
        // A name can have several addresses: the first that answers is used.
        let mut connected = Err(format!("{address}: no address"));
        for target in address.to_socket_addrs().map_err(|e| format!("{address}: {e}"))? {
            connected = TcpStream::connect_timeout(&target, Duration::from_secs(15)).map_err(|e| format!("{address}: {e}"));
            if connected.is_ok() {
                break;
            }
        }
        let stream = connected?;
        stream.set_nodelay(true).ok();
        stream.set_write_timeout(Some(PATIENCE)).map_err(|e| e.to_string())?; // a node that stops reading can't hold us
        let mut reader = stream.try_clone().map_err(|e| e.to_string())?;
        let max_block = chain.network.max_block_size;
        let (tx, inbox) = channel();
        let heard = Arc::new(Mutex::new(Instant::now()));
        let waiting = Arc::new(AtomicUsize::new(0));
        let (heard_now, queued) = (heard.clone(), waiting.clone());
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
            *heard_now.lock().unwrap() = Instant::now();
            while queued.load(Ordering::Relaxed) > MAX_WAITING {
                if Arc::strong_count(&queued) == 1 {
                    return; // nobody reads the inbox any more
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            queued.fetch_add(weight(&body), Ordering::Relaxed);
            if tx.send(Ok((head[0], body))).is_err() {
                return;
            }
        });
        let mut peer = Peer { writer: stream, inbox, their_work: Default::default(), last_sent: Instant::now(), payments_seen: 0, heard, waiting, uncompared: None };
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
        self.last_sent = Instant::now();
        self.writer.write_all(&message(kind, body)).map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => "the other node stopped reading".to_string(),
            _ => e.to_string(),
        })
    }

    fn next(&mut self, wait: Duration) -> Result<Option<(u8, Vec<u8>)>, String> {
        match self.inbox.recv_timeout(wait) {
            Ok(message) => {
                if let Ok((_, body)) = &message {
                    self.waiting.fetch_sub(weight(body), Ordering::Relaxed);
                }
                message.map(Some)
            }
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
            _ => {} // an answer nobody waits for: it changes nothing
        }
        Ok(())
    }

    pub fn keepalive(&mut self, chain: &Chain) -> Result<(), String> {
        if self.last_sent.elapsed() >= KEEPALIVE {
            self.send(TIP, &work_bytes(&chain.tip().work))?;
        }
        Ok(())
    }

    // Does something long that doesn't use the connection, such as asking the API about every block. Our tip is announced
    // meanwhile: a node drops one it has heard nothing from for 90 s.
    pub fn alive_during<T>(&mut self, chain: &Chain, job: impl FnOnce() -> T) -> T {
        let tip = message(TIP, &work_bytes(&chain.tip().work));
        self.last_sent = Instant::now();
        let writer = &mut self.writer;
        std::thread::scope(|scope| {
            let (done, wait) = channel::<()>();
            scope.spawn(move || {
                // once at the start: the last message can be up to KEEPALIVE old
                while writer.write_all(&tip).is_ok() && wait.recv_timeout(KEEPALIVE) == Err(RecvTimeoutError::Timeout) {}
            });
            let result = job();
            drop(done);
            result
        })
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
            } else if self.heard.lock().unwrap().elapsed() > SILENCE {
                return Err(format!("nothing heard from the other node for {} s", SILENCE.as_secs()));
            }
        }
        Ok(self.their_work > chain.tip().work)
    }

    // Asks for the headers after the newest block both chains share. `start`: where on our chain the search begins.
    fn headers_from(&mut self, start: u64, chain: &Chain, store: &mut Store) -> Result<Vec<Header>, String> {
        // Some of our newest blocks, then fewer and fewer, back to the start.
        let mut locator = vec![];
        let mut height = start as i64;
        let mut step = 1;
        while height > 0 {
            locator.extend_from_slice(&chain.best[height as usize].id);
            if locator.len() / 32 > 10 {
                step *= 2;
            }
            height -= step;
        }
        locator.extend_from_slice(&chain.network.genesis);
        self.headers_after(&locator, chain, store)
    }

    fn headers_after(&mut self, locator: &[u8], chain: &Chain, store: &mut Store) -> Result<Vec<Header>, String> {
        self.send(GET_HEADERS, locator)?;
        let body = self.expect(HEADERS, chain, store)?;
        if body.len() % HEADER_SIZE != 0 {
            return Err("headers of the wrong size".into());
        }
        let headers = body.chunks(HEADER_SIZE).map(decode_header).collect::<Result<Vec<_>, _>>()?;
        if headers.windows(2).any(|pair| pair[1].previous != pair[0].id) {
            return Err("headers that don't follow each other".into());
        }
        Ok(headers)
    }

    // The other node has nothing for us, whatever it announced: its claim doesn't count until it makes a new one.
    fn drop_claim(&mut self, chain: &Chain) {
        if self.their_work > chain.tip().work {
            self.their_work = chain.tip().work.clone();
        }
    }

    // Catches up with the other node's chain. Every block is checked by `chain.add` before the next is asked for
    // beyond the window. Returns how many blocks were added. On a chain change, our own blocks (in memory and on disk)
    // stay until the other branch is checked and has more work.
    pub fn sync(&mut self, chain: &mut Chain, store: &mut Store, mut on_block: impl FnMut(&Chain)) -> Result<u64, String> {
        let mut added = 0;
        let mut start = chain.tip().height;
        let mut reached = None; // the newest block of ours that a whole page of headers ended at
        loop {
            let mut headers = self.headers_from(start, chain, store)?;
            let Some(first) = headers.first() else {
                self.drop_claim(chain);
                return Ok(added);
            };
            let mut full = headers.len() >= MAX_HEADERS;
            let mut fork = chain.height_of(&first.previous).ok_or("headers that don't connect to our chain")?;
            // Blocks we have already: the search goes back in steps, so an answer can start below the real fork.
            let ours = headers.iter().zip(&chain.best[fork as usize + 1..]).take_while(|(theirs, ours)| theirs.id == ours.id).count();
            headers.drain(..ours);
            fork += ours as u64;
            if headers.is_empty() {
                if full && reached.is_none_or(|r| fork > r) {
                    reached = Some(fork);
                    start = fork;
                    continue;
                }
                self.drop_claim(chain);
                return Ok(added);
            }
            let height = chain.tip().height;
            let mut branch = None;
            if fork < height {
                // A chain change. First the headers alone must show more work than ours.
                let mut pages = 1;
                while chain.branch_work(fork, &headers, now()).map_err(|e| format!("the other node's chain after block {fork} refused: {e}"))? <= chain.tip().work {
                    if !full || pages >= MAX_BRANCH_PAGES {
                        eprintln!("The other node's chain leaves ours after block {fork} and doesn't show more work than ours: keeping our blocks.");
                        self.drop_claim(chain);
                        return Ok(added);
                    }
                    let last = headers.last().unwrap().id;
                    let more = self.headers_after(&last, chain, store)?;
                    if more.first().is_some_and(|h| h.previous != last) {
                        return Err("headers that don't follow each other".into());
                    }
                    full = more.len() >= MAX_HEADERS;
                    headers.extend(more);
                    pages += 1;
                }
                eprintln!("Chain change: the other node's chain leaves ours after block {fork}; undoing {} block(s).", height - fork);
                let mut copy = chain.clone();
                while copy.tip().height > fork {
                    copy.undo();
                }
                branch = Some((copy, vec![]));
            }
            let mut asked = 0usize;
            let mut next = 0usize;
            while next < headers.len() {
                while asked < headers.len() && asked < next + AHEAD {
                    self.send(GET_BLOCK, &headers[asked].id)?;
                    asked += 1;
                }
                let wanted = headers[next].id;
                let block = self.expect(BLOCK, chain, store)?;
                if block.len() < HEADER_SIZE || block_id(&block[..HEADER_SIZE]) != wanted {
                    return Err(format!("the other node sent a block we didn't ask for (wanted {})", hex(&wanted)));
                }
                next += 1;
                let on = branch.as_mut().map(|(copy, _)| copy).unwrap_or(&mut *chain);
                let height = on.tip().height + 1;
                if let Err(e) = on.add(&block, now()) {
                    return Err(format!("block {height} ({}) refused: {e}", hex(&wanted)));
                }
                on_block(on);
                let Some((copy, mut blocks)) = branch.take() else {
                    store.append(&block)?;
                    added += 1;
                    self.changed(height);
                    continue;
                };
                blocks.push(block);
                if copy.tip().work <= chain.tip().work {
                    branch = Some((copy, blocks));
                    continue;
                }
                // The branch is checked and has more work: now it replaces our blocks.
                *chain = copy;
                self.changed(fork + 1);
                added += blocks.len() as u64;
                store.keep(fork as usize)?;
                for block in &blocks {
                    store.append(block)?;
                }
            }
            start = chain.tip().height;
        }
    }

    fn changed(&mut self, height: u64) {
        self.uncompared = Some(self.uncompared.map_or(height, |h| h.min(height)));
    }
}
