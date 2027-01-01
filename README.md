<p align="center"><img src="banner.png" alt="nostra-verifier: a second implementation of the rules, in Rust" width="100%"></p>

# nostra-verifier

A second implementation of the Nostra rules, written in Rust by our own team.

Nostra is a proof-of-work blockchain where every payment carries two post-quantum signatures, ML-DSA-65 (FIPS 204)
and SLH-DSA-SHA2-128s (FIPS 205). Its main node is written in JavaScript. This program is a second implementation of
the same rules, written again from the rules rather than translated from the JavaScript. It downloads blocks from a
node, checks every block and every payment by itself, and compares what it worked out with the node's public API.
It covers the mainnet's rules today: scrypt blocks, RandomX blocks from block 17,180, and the bridge from block 7,369.
If the two ever disagree, one of them has a consensus bug.

The signatures are checked with the `fips204` and `fips205` crates, which share no code with the signature library
the JavaScript node uses. So a signature accepted by both has been checked by two separate implementations.

**This is not a full node yet.** It never mines, never sends a payment or a block, and holds no keys. See the
roadmap below.

## Build

Rust 1.85 or later, and a C and C++ compiler (Xcode's command line tools on a Mac, `build-essential` on Linux):
`build.rs` compiles RandomX v1.2.1 from `vendor/RandomX-1.2.1` with the `cc` crate, so no cmake is needed.

```bash
cargo build --release
```

## Run

Check the signature libraries against NIST's ACVP known answers (in `vectors/`):

```bash
./target/release/nostra-rs acvp
```

Check that the RandomX build gives RandomX's own test-vector hashes on this machine (about a second, 256 MiB of memory):

```bash
./target/release/nostra-rs randomx
```

Download a chain from a public seed, check every block, and compare with the public API. On the mainnet this is the
whole chain, RandomX blocks and bridge items included:

```bash
./target/release/nostra-rs sync --network mainnet --peer seed1.nostra.sh:4200 --api https://explorer.nostra.sh/api
```

It first works out the mainnet's genesis id from the rules, `cb1732f5204bf3b933d01f6a96f822279ccd11bceceb9ca20cd7baae2af72967`,
and stops if the node is on another chain. On the mainnet it also runs RandomX's test vectors and checks that the bridge
signer set gives the set id the network publishes. If the seed closes the link (a busy node makes room that way), it
dials again and goes on from its own tip. If the node offers another branch, our own blocks are replaced only once that
branch is checked and has more work.

Add `--follow 60` to keep following new blocks for 60 minutes, checking and comparing each one. Blocks are saved in
`data/<network>/blocks.dat`, in the JavaScript node's own file format, so a second run only fetches what is new.
The comparison with the API uses `curl`.

If `blocks.dat` has a damaged record, or a block that doesn't follow, everything from there on is moved to a
`damaged-….dat` file beside it, and the program says so. `--data FOLDER` saves somewhere else; don't point it at a
JavaScript node's own folder: the `file` command below only reads.

**Exit code:** 0 only when everything it was asked to check was checked and is the same. A difference, a part it couldn't
check or compare, or any error ends with 1. "Differences" counts what couldn't be compared too.

Check a `blocks.dat` written by a JavaScript node, then go on to the API's tip with headers and payments rebuilt
from the API (that part can't check signatures, because the API doesn't give the signed bytes):

```bash
./target/release/nostra-rs file --network testnet path/to/blocks.dat --api https://testnet.nostra.sh/api --then-api
```

Without `--api` it follows the longest branch in the file. A file with a damaged part or a missing block ends with
exit code 1 and says how much was not checked. The API's older blocks are kept in `data/<network>-api/` once they pass
the checks, so a second run asks for less.

The testnet mines with RandomX from block 16,100, and its RandomX rules are not in this program, so on the testnet it
checks blocks up to 16,099. On the mainnet, `--then-api` stops at block 7,369: the web API doesn't show bridge items,
so those blocks can't be rebuilt from it. Use `sync` there.

Prove that the checks refuse what they must. This needs no network: `vectors/rehearsal-1316.dat` holds the first 1,316 blocks of
the mainnet rehearsal, which had the mainnet's rules and test coins, with 144 real payments. It takes about 10 seconds:

```bash
./target/release/nostra-rs selftest vectors/rehearsal-1316.dat
```

Compare the Rust signature libraries with the JavaScript node's, on valid and deliberately broken signatures taken
from 120 payments in the same file (needs Node.js and the folder `vendor/post-quantum` of nostra-chain):

```bash
./target/release/nostra-rs fuzz-make 120 vectors/rehearsal-1316.dat
node fuzz/check.mjs out/fuzz-cases.jsonl path/to/nostra-chain/vendor/post-quantum
```

Prove that the RandomX and bridge checks refuse what they must, on real mainnet blocks. This needs the mainnet saved by
`sync --network mainnet` first (about 400 MB in `data/mainnet/blocks.dat`; or give the path of a `blocks.dat`). Nothing is
sent anywhere:

```bash
./target/release/nostra-rs mainnet-test
```

`cargo test` runs the small unit tests, one of them on `vectors/rehearsal-1316.dat`.

## How it talks to a node

It connects as a plain peer of the oldest protocol level: it says hello, asks for headers and blocks, and answers
the headers and blocks it is asked for. It sets up no protected link and announces nothing about itself. Every block
must pass all the checks below before the next one is applied; a refused block stops the run and is reported.

## What it checks

- **Block form:** the 117-byte header, version, size limit (4 MB on mainnet's rules, 1 MB on the testnet), payments filling the body exactly, the payments hash.
- **Chain:** block id, parent and height; time not older than the middle of the last 11 blocks (and, on mainnet's rules, not more than 600 s behind the newest of them); not more than 600 s ahead of the clock; checkpoints.
- **Proof of work:** scrypt (N=4096, r=8, p=1) at or below the target; on the mainnet from block 17,180, RandomX (below).
- **Difficulty:** LWMA over the last 60 blocks (90 on the testnet), each wait capped at 20 block times (6 on the testnet), at most 10 times harder, plus the emergency easing after a long wait. At the RandomX switch it starts again (below).
- **RandomX (mainnet, from block 17,180):** the block's work is RandomX v1.2.1 of its 117-byte header, read as a 256-bit number, at or below the target. The key is the id of the block at the key height on the block's own branch: it changes every 2,048 blocks and is fixed 64 blocks before it is used (keys so far: blocks 16,384, 18,432, 20,480, 22,528 and 24,576). The difficulty starts again at the switch at 1,200,000 tries a block, then LWMA over the blocks since the switch only. Block 17,179 is still scrypt.
- **Bridge (mainnet, from block 7,369):** the release and control items in block bodies. Every release and every resume needs both signatures (ML-DSA-65 and SLH-DSA-SHA2-128s) of 6 of the 8 signers, a pause those of 2, over exactly what is released or changed; the 8 public keys are in `src/mainnet-bridge-signers.txt` and must give the set id the network publishes. Releases: locks in order with no gap or repeat, the signing epoch, at most 4 batches a block, 50 to 500,000 N a lock, at most 50 million N in the window, never more than the reserve, no payout to an address starting with 12 zero bytes, nothing while paused. Controls: the sequence, pause and resume, and on a resume which locks are voided. A batch is paid 30 blocks later, out of the reserve, before that block's payments.
- **Payments:** the four byte forms, no zero amounts, counters in order, expiry, enough balance for amount and fee, the key rules (the first payment stores the keys, key generations, no reused keys), and **both** signatures over label, network name and genesis id.
- **Rewards:** the halving schedule with no tail, 25 % of each block's scheduled reward burned, the 500 million reserve and the 1 billion limit; fees paid whole to the miner; rewards spendable 20 blocks later.
- **Genesis:** the genesis id is worked out from the rules and must match the network's, so a wrong rule shows at once.

Against the API it compares, for every block: id, time, miner, payment count, size, difficulty, and reward with
fees. For blocks with payments: previous id, payments hash, nonce, total work, and every payment field by field.
At the tip: the status, the supply (mined, burned, waiting, circulating, reserve, total, limit, and on the mainnet what
the bridge claimed, has pending, left and voided) and every account (balance, spendable, counter, keys stored, key
generation, payment count, amount sent, blocks mined). On the mainnet also the bridge: its settings, its state, and every
release and control on the chain, field by field. It also checks that all balances plus the rewards still waiting add
up exactly to the rewards paid plus what the bridge paid out.

## Results so far

### Mainnet, RandomX and the bridge (1 January 2027)

| | |
|---|---|
| Blocks checked | **1 to 25,741**, all of the mainnet at the time, every rule, both signatures of every payment (71,114 signatures) |
| RandomX blocks | **17,180 to 25,741: 8,562 blocks**, each RandomX hash checked against its target |
| Bridge | **36 release batches and 1 control** (the opening resume at block 7,393), 444 signer signatures checked |
| Compared with the public API | the state at block 25,741 (status, 13 supply numbers, the bridge's settings and state, all 36 releases and the control field by field, all 324 accounts with 8 fields each); blocks 1 to 25,741 from the list; 8,317 blocks in full with 35,557 payments field by field |
| Differences with the JavaScript node | **0** |
| Tampered blocks (`mainnet-test`) | **119 of 119 refused as they must be**, each made from a real mainnet block: RandomX headers with a changed nonce, another miner's address on the same work, the wrong key (the one before, the next one, the parent's id), no key, or checked as scrypt instead, at the switch and on both sides of every key change; the bridge's opening resume and first release with changed signatures of either kind, changed amounts, addresses, lock numbers, epoch or sequence, signatures under other signers' names, a lock under the minimum, while paused, past the window's limit, before the bridge's start, and the payout 30 blocks later, not 29. Two more checks: a branch judged by its headers alone (RandomX keys from our chain and from the branch itself) gets exactly our chain's work, and is refused with one changed nonce: 121 of 121 checks in all |

Run again with the code in this repository the same day, from the saved file plus 58 new blocks from the public seed:
blocks 1 to 25,799, 71,178 signatures, 8,323 blocks in full with 35,589 payments compared, **0 differences**.

The older checks still pass after the change: self-test 25 of 25, ACVP 30 of 30 and 14 of 14, and `cargo test` 4 of 4.

### Limits, honestly

- **The RandomX hashing is the same library as the node's:** tevador's RandomX v1.2.1, the release the JavaScript node's
  addon uses. So this is a second check of the rules around RandomX (the switch height, the key schedule, the target and
  the difficulty restart), not a second implementation of RandomX itself.
- **Only the ordinary bridge paths ran on the mainnet.** There was no pause and no resume after the opening one (so no
  voided locks), no batch over 2 locks, no block with more than one bridge item, and no window or reserve limit was
  reached. Those rules are covered only by the tampered tests, not by real blocks.
- A new block's time may be up to 600 s ahead of the clock here; nodes from 1.1.0 use 180 s. That is a rule for new
  blocks, not for the chain's old ones, and it made no difference above.
- Only the ARM64 Mac build was run; the x86-64 build is described in `build.rs` but not yet run.

### Before the mainnet

From before the mainnet started, so before the RandomX switch (testnet block 16,100) and before the bridge rule:

| | |
|---|---|
| Rehearsal network (mainnet's rules) | **1,404 blocks** with **7,470 payments**, and **15,292 signatures** checked (those payments, plus 176 in 2 blocks the network later replaced), including 25 minutes of live blocks during a full-block spam test. State compared at 19 different tips. |
| Testnet | **6,102 blocks**: the first 1,500 in full from a saved `blocks.dat`, the rest as headers and ledger from the API. All 204 balances compared at the tip. |
| Signatures | NIST ACVP: ML-DSA-65 30 of 30, SLH-DSA-SHA2-128s 14 of 14 plain-form cases. **1,918 differential cases** from 120 real payments: the Rust and JavaScript libraries agree on every one. |
| Self-test | **25 of 25** checks refuse what they must. |
| Differences with the JavaScript node | **0** |

## Roadmap

In this order:

1. **Catch up with today's rules:** done for the mainnet (RandomX from block 17,180, the bridge, the checkpoint at block 5,820). Left: the testnet's RandomX from block 16,100.
2. **Watcher:** accept connections from other nodes, talk to several peers, keep side branches and follow the one with the most work, with the reorganisation limit and checkpoints. Run beside a JavaScript node and raise an alarm if they ever disagree.
3. **Peer protocol in full:** protected links (ML-KEM-768 and node keys) and finding other nodes.
4. **Waiting payments and the web API**, with the same answers as the JavaScript node.
5. **Wallet:** the same 24 words giving the same keys and address as the JavaScript wallet, and signing.
6. **Mining**, last.

Once it has run beside the JavaScript node long enough with no difference, it can become a full node of its own,
and a miner would no longer need Node.js.

## Licence

MIT. See `LICENSE`.

`vendor/RandomX-1.2.1` is tevador's RandomX v1.2.1, unchanged (only the source files a verifier needs), under its own
BSD 3-Clause licence: see `vendor/RandomX-1.2.1/LICENSE` and `THIRD-PARTY-NOTICES`.
