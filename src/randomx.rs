// RandomX, the proof of work on mainnet from block 17,180 on (and on the testnet from 16,100). Below that height a block's
// work is scrypt (block.rs).
//
// The rule, as the node's rules state it:
//   - the work of a block at or above the switch is RandomX v1.2.1 (tevador's, the Monero parameters) of its 117-byte
//     header, with a key, read as a 256-bit number biggest byte first; it must be at or below the target, as with scrypt;
//   - the key for the block at height h is the 32-byte id of the block at key_height(h) on the same branch: the key
//     changes every 2,048 blocks and is fixed 64 blocks before it is first used, so no miner picks it;
//   - the difficulty starts again at the switch (difficulty.rs).
//
// The hashing itself is tevador's reference code (vendor/RandomX-1.2.1, built by build.rs), in light mode: 256 MiB a key,
// no 2 GiB dataset. A verifier never needs fast mode.
use std::sync::{Mutex, OnceLock};

use num_bigint::BigUint;

use crate::bytes::{hex, Hash};

pub const KEY_EVERY: u64 = 2048;
pub const KEY_LAG: u64 = 64;

// The height of the block whose id is the key for the block at `height`.
pub fn key_height(height: u64) -> u64 {
    if height <= KEY_EVERY + KEY_LAG {
        0
    } else {
        (height - KEY_LAG - 1) / KEY_EVERY * KEY_EVERY
    }
}

#[derive(Clone, Debug)]
pub struct Switch {
    pub from: u64,        // the first block whose work is RandomX
    pub start: BigUint,   // the target the difficulty starts again from: 2^256 / start_work - 1
    pub start_work: u64,
}

#[allow(non_camel_case_types)]
type randomx_flags = std::os::raw::c_int;
#[repr(C)]
struct Cache {
    _private: [u8; 0],
}
#[repr(C)]
struct Vm {
    _private: [u8; 0],
}
const FLAG_JIT: randomx_flags = 8;
#[cfg(target_os = "macos")]
const FLAG_SECURE: randomx_flags = 16; // macOS on Apple silicon allows no page both writable and executable

extern "C" {
    fn randomx_get_flags() -> randomx_flags;
    fn randomx_alloc_cache(flags: randomx_flags) -> *mut Cache;
    fn randomx_init_cache(cache: *mut Cache, key: *const u8, key_size: usize);
    fn randomx_release_cache(cache: *mut Cache);
    fn randomx_create_vm(flags: randomx_flags, cache: *mut Cache, dataset: *mut u8) -> *mut Vm;
    fn randomx_vm_set_cache(vm: *mut Vm, cache: *mut Cache);
    fn randomx_destroy_vm(vm: *mut Vm);
    fn randomx_calculate_hash(vm: *mut Vm, input: *const u8, input_size: usize, output: *mut u8);
}

fn flags() -> randomx_flags {
    #[allow(unused_mut)]
    let mut f = unsafe { randomx_get_flags() };
    if cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        f |= FLAG_JIT;
    }
    #[cfg(target_os = "macos")]
    {
        f |= FLAG_SECURE;
    }
    f
}

// One light cache and one machine for it. A verifier mostly walks forward, so one key at a time is enough: a new key
// rebuilds the cache (about half a second), which happens once every 2,048 blocks.
struct Hasher {
    cache: *mut Cache,
    vm: *mut Vm,
    key: Vec<u8>,
    pub builds: u64,
    pub hashes: u64,
}
unsafe impl Send for Hasher {}

impl Drop for Hasher {
    fn drop(&mut self) {
        unsafe {
            if !self.vm.is_null() {
                randomx_destroy_vm(self.vm);
            }
            if !self.cache.is_null() {
                randomx_release_cache(self.cache);
            }
        }
    }
}

impl Hasher {
    fn new() -> Result<Hasher, String> {
        let cache = unsafe { randomx_alloc_cache(flags()) };
        if cache.is_null() {
            return Err("RandomX: could not set aside 256 MiB for a cache".into());
        }
        Ok(Hasher { cache, vm: std::ptr::null_mut(), key: vec![], builds: 0, hashes: 0 })
    }
    fn hash(&mut self, key: &[u8], input: &[u8]) -> Result<[u8; 32], String> {
        if key.is_empty() || key.len() > 64 {
            return Err("RandomX: a key is 1 to 64 bytes".into());
        }
        if self.vm.is_null() || self.key != key {
            unsafe { randomx_init_cache(self.cache, key.as_ptr(), key.len()) };
            self.key = key.to_vec();
            self.builds += 1;
            if self.vm.is_null() {
                self.vm = unsafe { randomx_create_vm(flags(), self.cache, std::ptr::null_mut()) };
                if self.vm.is_null() {
                    return Err("RandomX: could not make a machine".into());
                }
            } else {
                unsafe { randomx_vm_set_cache(self.vm, self.cache) };
            }
        }
        let mut out = [0u8; 32];
        unsafe { randomx_calculate_hash(self.vm, input.as_ptr(), input.len(), out.as_mut_ptr()) };
        self.hashes += 1;
        Ok(out)
    }
}

fn hasher() -> &'static Mutex<Option<Hasher>> {
    static ONE: OnceLock<Mutex<Option<Hasher>>> = OnceLock::new();
    ONE.get_or_init(|| Mutex::new(None))
}

// RandomX of `input` with `key`, the 32 raw bytes.
pub fn raw_hash(key: &[u8], input: &[u8]) -> Result<[u8; 32], String> {
    let mut guard = hasher().lock().map_err(|_| "RandomX lock poisoned")?;
    if guard.is_none() {
        *guard = Some(Hasher::new()?);
    }
    guard.as_mut().unwrap().hash(key, input)
}

// A block's RandomX work: the hash of its header with the key, as a number.
pub fn work_hash(key: &Hash, header: &[u8]) -> Result<BigUint, String> {
    Ok(BigUint::from_bytes_be(&raw_hash(key, header)?))
}

// (caches built, hashes made) so far, for the report.
pub fn counts() -> (u64, u64) {
    hasher().lock().ok().and_then(|g| g.as_ref().map(|h| (h.builds, h.hashes))).unwrap_or((0, 0))
}

// RandomX's own test vectors (vendor/RandomX-1.2.1's tests.cpp, tests 24 to 28; the first is also the one the JavaScript
// node checks at start): proof this build hashes right, with the JIT, on this machine.
pub const VECTORS: [(&str, &str, &str); 4] = [
    ("test key 000", "This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"),
    ("test key 000", "Lorem ipsum dolor sit amet", "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969"),
    ("test key 000", "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua", "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8"),
    ("test key 001", "sed do eiusmod tempor incididunt ut labore et dolore magna aliqua", "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc"),
];
const HEX_VECTOR: (&str, &str, &str) = (
    "test key 001",
    "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416",
    "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1",
);

pub fn self_check() -> Result<usize, String> {
    let mut n = 0;
    for (key, input, want) in VECTORS {
        let got = hex(&raw_hash(key.as_bytes(), input.as_bytes())?);
        if got != want {
            return Err(format!("RandomX gives {got} for \"{input}\" with \"{key}\", not {want}"));
        }
        n += 1;
    }
    let (key, input, want) = HEX_VECTOR;
    let got = hex(&raw_hash(key.as_bytes(), &crate::bytes::unhex(input).unwrap())?);
    if got != want {
        return Err(format!("RandomX gives {got} for the hex test vector, not {want}"));
    }
    Ok(n + 1)
}
