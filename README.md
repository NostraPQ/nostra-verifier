<p align="center"><img src="banner.png" alt="nostra-verifier: a second implementation of the rules, in Rust" width="100%"></p>

# nostra-verifier

A second implementation of the Nostra rules, written in Rust by our own team.

Nostra is a proof-of-work blockchain where every payment carries two post-quantum signatures, ML-DSA-65 (FIPS 204)
and SLH-DSA-SHA2-128s (FIPS 205). Its main node is written in JavaScript. This program is a second implementation of
the same rules, written again from the rules rather than translated from the JavaScript. It downloads blocks from a
node, checks every block and every payment by itself, and compares what it worked out with the node's public API.
It covers the rules up to node 1.0.x: scrypt blocks, no bridge items. RandomX and the bridge rule are being added.
Within the rules it covers, if the two ever disagree, one of them has a consensus bug. A block it doesn't cover yet
stops the run: it is not a bug in the node.

The signatures are checked with the `fips204` and `fips205` crates, which share no code with the signature library
the JavaScript node uses. So a signature accepted by both has been checked by two separate implementations.

**This is not a full node yet.** It never mines, never sends a payment or a block, and holds no keys. See the
roadmap below.

## Build

Rust 1.85 or later.

```bash
cargo build --release
```

## Run

Check the signature libraries against NIST's ACVP known answers (in `vectors/`):

```bash
./target/release/nostra-rs acvp
```

Download a chain from a public seed, check every block, and compare with the public API. On the mainnet today it stops at
the first block with a bridge item, and in any case at block 17,180, the first RandomX block:

```bash
./target/release/nostra-rs sync --network mainnet --peer seed1.nostra.sh:4200 --api https://explorer.nostra.sh/api
```

It first works out the mainnet's genesis id from the rules, `cb1732f5204bf3b933d01f6a96f822279ccd11bceceb9ca20cd7baae2af72967`,
and stops if the node is on another chain. If the node offers another branch, our own blocks are replaced only once that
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

The testnet mines with RandomX from block 16,100, so on the testnet it checks blocks up to 16,099.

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

## How it talks to a node

It connects as a plain peer of the oldest protocol level: it says hello, asks for headers and blocks, and answers
the headers and blocks it is asked for. It sets up no protected link and announces nothing about itself. Every block
must pass all the checks below before the next one is applied; a refused block stops the run and is reported.

## What it checks

> **Covers the rules before node 1.1.0.** From mainnet block 17,180 the chain mines with RandomX, and node 1.1.0 and 1.2.0 add bridge items and the bridge rule. This verifier doesn't check those yet; it will be updated.

- **Block form:** the 117-byte header, version, size limit (4 MB on mainnet's rules, 1 MB on the testnet), payments filling the body exactly, the payments hash.
- **Chain:** block id, parent and height; time not older than the middle of the last 11 blocks (and, on mainnet's rules, not more than 600 s behind the newest of them); not more than 600 s ahead of the clock; checkpoints.
- **Proof of work:** scrypt (N=4096, r=8, p=1) at or below the target.
- **Difficulty:** LWMA over the last 60 blocks (90 on the testnet), each wait capped at 20 block times (6 on the testnet), at most 10 times harder, plus the emergency easing after a long wait.
- **Payments:** the four byte forms, no zero amounts, counters in order, expiry, enough balance for amount and fee, the key rules (the first payment stores the keys, key generations, no reused keys), and **both** signatures over label, network name and genesis id.
- **Rewards:** the halving schedule with no tail, 25 % of each block's scheduled reward burned, the 500 million reserve and the 1 billion limit; fees paid whole to the miner; rewards spendable 20 blocks later.
- **Genesis:** the genesis id is worked out from the rules and must match the network's, so a wrong rule shows at once.

Against the API it compares, for every block: id, time, miner, payment count, size, difficulty, and reward with
fees. For blocks with payments: previous id, payments hash, nonce, total work, and every payment field by field.
At the tip: the status, the supply (mined, burned, waiting, circulating, reserve, total, limit) and every account
(balance, spendable, counter, keys stored, key generation, payment count, amount sent, blocks mined). It also checks
that all balances plus the rewards still waiting add up exactly to the rewards paid.

## Results so far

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

1. **Catch up with today's rules:** RandomX (the testnet from block 16,100, the mainnet from block 17,180), the bridge items of node 1.1.0 and the bridge rule of node 1.2.0, and the newer checkpoints.
2. **Watcher:** accept connections from other nodes, talk to several peers, keep side branches and follow the one with the most work, with the reorganisation limit and checkpoints. Run beside a JavaScript node and raise an alarm if they ever disagree.
3. **Peer protocol in full:** protected links (ML-KEM-768 and node keys) and finding other nodes.
4. **Waiting payments and the web API**, with the same answers as the JavaScript node.
5. **Wallet:** the same 24 words giving the same keys and address as the JavaScript wallet, and signing.
6. **Mining**, last.

Once it has run beside the JavaScript node long enough with no difference, it can become a full node of its own,
and a miner would no longer need Node.js.

## Licence

MIT. See `LICENSE`.
