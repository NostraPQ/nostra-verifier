// Every block on our chain in one file, in order, in the JavaScript node's own format, so this program can also read
// a blocks.dat that the JavaScript node wrote. Each record: length 4 | SHA-256 of the block 32 | block.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::bytes::sha256;

pub struct Store {
    file: File,
    pub path: PathBuf,
    pub ends: Vec<u64>, // where each record ends, block 1 first
}

// What a file holds: the good blocks from its start, and where they end.
pub struct Records {
    pub blocks: Vec<Vec<u8>>,
    good: u64,                 // bytes the good blocks take
    size: u64,                 // bytes in the file
    why: Option<&'static str>, // what is wrong right after them, if anything
}

impl Records {
    // What was not read, in words. None: the whole file was read.
    pub fn damage(&self) -> Option<String> {
        let why = self.why?;
        Some(format!("record {} (at byte {}) {why}, so the last {} of {} bytes were not read", self.blocks.len() + 1, self.good, self.size - self.good, self.size))
    }
}

pub fn read_records(path: &Path) -> Result<Records, String> {
    let mut data = vec![];
    File::open(path).and_then(|mut f| f.read_to_end(&mut data)).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut blocks = vec![];
    let mut at = 0usize;
    let mut why = None;
    while at < data.len() {
        if at + 36 > data.len() {
            why = Some("is cut off");
            break;
        }
        let length = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        if at + 36 + length > data.len() {
            why = Some("is cut off or has a damaged length"); // a cut-off end, as after a crash
            break;
        }
        let block = &data[at + 36..at + 36 + length];
        if sha256(&[block]) != data[at + 4..at + 36] {
            why = Some("is damaged (its SHA-256 is wrong)");
            break;
        }
        blocks.push(block.to_vec());
        at += 36 + length;
    }
    Ok(Records { blocks, good: at as u64, size: data.len() as u64, why })
}

impl Store {
    pub fn open(folder: &Path) -> Result<(Store, Vec<Vec<u8>>), String> {
        fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        if folder.join("lock").exists() {
            // only a JavaScript node makes this file, and this program would write into that node's blocks
            return Err(format!("{} is a node's own folder (it has a file named lock). Use another --data folder, or check its blocks.dat with the file command, which only reads", folder.display()));
        }
        let path = folder.join("blocks.dat");
        let (blocks, damage) = if path.exists() {
            let records = read_records(&path)?;
            let damage = records.damage();
            (records.blocks, damage)
        } else {
            (vec![], None)
        };
        let file = OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&path).map_err(|e| e.to_string())?;
        let mut store = Store { file, path, ends: vec![] };
        let mut end = 0u64;
        for block in &blocks {
            end += 36 + block.len() as u64;
            store.ends.push(end);
        }
        if let Some(damage) = damage {
            println!("{}: {damage}.", store.path.display());
            store.set_aside(blocks.len())?;
        }
        Ok((store, blocks))
    }

    // Keeps only the first `count` blocks, and moves everything after them to a file of its own beside blocks.dat.
    pub fn set_aside(&mut self, count: usize) -> Result<(), String> {
        let from = if count == 0 { 0 } else { self.ends[count - 1] };
        let size = self.file.metadata().map_err(|e| e.to_string())?.len();
        if size > from {
            let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
            let aside = self.path.with_file_name(format!("damaged-{from}-{time}.dat"));
            let failed = |e: std::io::Error| format!("{}: {e}; blocks.dat was not changed", aside.display());
            let mut copy = OpenOptions::new().write(true).create_new(true).open(&aside).map_err(failed)?;
            self.file.seek(SeekFrom::Start(from)).map_err(failed)?;
            let copied = std::io::copy(&mut self.file, &mut copy).map_err(failed)?;
            copy.sync_all().map_err(failed)?;
            if copied != size - from {
                return Err(format!("{}: only {copied} of {} bytes were copied; blocks.dat was not changed", aside.display(), size - from));
            }
            println!("  Kept the first {count} block(s). The other {} bytes were moved to {}.", size - from, aside.display());
        }
        self.keep(count)
    }

    // Keeps only the first `count` blocks, so it can be loaded again block by block.
    pub fn keep(&mut self, count: usize) -> Result<(), String> {
        self.ends.truncate(count);
        let end = self.ends.last().copied().unwrap_or(0);
        self.file.set_len(end).map_err(|e| e.to_string())
    }

    pub fn append(&mut self, block: &[u8]) -> Result<(), String> {
        let end = self.ends.last().copied().unwrap_or(0);
        self.file.seek(SeekFrom::Start(end)).map_err(|e| e.to_string())?;
        let mut record = Vec::with_capacity(36 + block.len());
        record.extend_from_slice(&(block.len() as u32).to_be_bytes());
        record.extend_from_slice(&sha256(&[block]));
        record.extend_from_slice(block);
        self.file.write_all(&record).map_err(|e| e.to_string())?;
        self.ends.push(end + record.len() as u64);
        Ok(())
    }

    pub fn read(&mut self, height: u64) -> Option<Vec<u8>> {
        let index = height.checked_sub(1)? as usize;
        let end = *self.ends.get(index)?;
        let start = if index == 0 { 0 } else { self.ends[index - 1] };
        let mut record = vec![0u8; (end - start) as usize];
        self.file.seek(SeekFrom::Start(start)).ok()?;
        self.file.read_exact(&mut record).ok()?;
        Some(record[36..].to_vec())
    }
}
