//! The family's block world: one shared map everyone in the family walks
//! and builds in at the same time, from a browser.
//!
//! Block Builder (Will, Dec 27 2026): everyone in the family shares one
//! world, fully multiplayer, on a fixed size map so there are no storage
//! worries, with a limited set of blocks. Our own look and sounds only.
//!
//! The box owns the world. A browser signed in for the household asks for
//! a one-time ticket (`POST /world/ticket`, signed as every request is),
//! then opens a WebSocket at `/world/ws?ticket=…`: a browser cannot sign a
//! WebSocket's opening request, so the ticket stands for that signature,
//! once, for a few seconds. On the socket the box sends the whole map
//! (run-length coded, about 0.1 MB), then only changes; it checks every
//! change (map edges, block kind, the bottom layer, reach, how fast, not
//! inside anyone) before it keeps it and passes it on. Where people are
//! is passed on about ten times a second and never stored.
//!
//! Messages (JSON text; the map is the one binary message). Another
//! program (the native iPhone app) speaks these too, so they only grow:
//! new fields are optional and old ones keep their meaning.
//! - From a person: `{"t":"pos","p":[x,y,z,yaw,pitch]}` about ten times
//!   a second; `{"t":"set","x","y","z","b","p"}` to place kind `b` (1..8)
//!   or break (`b` 0). `p`, where they are at that moment, is optional
//!   but should be sent: the "not inside anyone" and reach checks use it.
//! - From the box: `hello` {you, name, spawn, players, size, reach}, then
//!   the map (binary: a 1, then (kind, run as LEB128) pairs, x fastest,
//!   then z, then y), then `join`, `leave`, `pos` {id, p}, `set`
//!   {x, y, z, b, by} or, refused, `set` {x, y, z, b: what is really
//!   there, no: why}, and `full` {why}.
//! - `GET /world` (signed like any request) says whether this box has
//!   Block Builder: 200 `{"game":"block-builder","protocol":1,...}`.
//!   Boxes without it answer 404.
//!
//! The map is saved at most once a second, to a checksummed file written
//! beside the old one and renamed over it, so a crash or a restart leaves
//! the last save whole (and the one before it as a fallback).
//!
//! The connection is served on the thread the box gave it, as every
//! request is: it reads with a short timeout and, between reads, writes
//! what others did. No async runtime.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tungstenite::protocol::{Role, WebSocketConfig};
use tungstenite::{Message, WebSocket};

use crate::api::http::{Request, Response};
use crate::api::{hex_encode, ApiState};
use crate::store::Store;

/// Blocks east to west.
pub const WIDTH: usize = 256;
/// Blocks north to south.
pub const DEPTH: usize = 256;
/// Blocks from the bottom layer up.
pub const HEIGHT: usize = 64;
const CELLS: usize = WIDTH * DEPTH * HEIGHT;

pub const AIR: u8 = 0;
pub const GRASS: u8 = 1;
pub const DIRT: u8 = 2;
pub const STONE: u8 = 3;
pub const SAND: u8 = 4;
pub const WOOD: u8 = 5;
pub const LEAVES: u8 = 6;
pub const PLANKS: u8 = 7;
pub const GLASS: u8 = 8;
/// The bottom layer: nobody places or breaks it.
pub const BEDROCK: u8 = 9;
/// The kinds a person may place: grass through glass.
pub const PLACEABLE: std::ops::RangeInclusive<u8> = GRASS..=GLASS;

/// How long a ticket lasts.
pub const TICKET_SECONDS: u64 = 30;
/// How far from someone's eyes they may place or break, in blocks (the
/// page lets them reach 6; this allows for where they were a moment ago).
pub const REACH: f32 = 8.0;
/// The socket's message set (see the top of this file). Raised only if an
/// old program could no longer play; new optional fields keep it.
pub const PROTOCOL: u32 = 1;
/// Block changes a second one person may make, and how many at once.
const EDITS_PER_SECOND: f32 = 12.0;
const EDIT_BURST: f32 = 24.0;
/// Position updates a second the box passes on for one person.
const MOVES_PER_SECOND: f32 = 30.0;
/// People in one world at once.
pub const MAX_PLAYERS: usize = 16;
/// Messages waiting for one person; past this they are too far behind
/// and are let go (they reconnect and get the map again).
const QUEUE: usize = 1024;
/// How often the box pings an open socket. Cloudflare closes one that is
/// quiet for 100 seconds.
const PING_EVERY: Duration = Duration::from_secs(20);
/// A socket that has sent nothing for this long is closed.
const QUIET_LIMIT: Duration = Duration::from_secs(70);
/// How long one read waits before the thread writes what others did.
const READ_WAIT: Duration = Duration::from_millis(20);
const SAVE_EVERY: Duration = Duration::from_secs(1);
const FILE_MAGIC: &[u8; 8] = b"TWBW0001";

fn index(x: usize, y: usize, z: usize) -> usize {
    (y * DEPTH + z) * WIDTH + x
}

// ---- The map ----

/// Run-length coding: (kind, run as a LEB128 varint) pairs.
pub fn rle_encode(blocks: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 * 1024);
    let mut i = 0;
    while i < blocks.len() {
        let kind = blocks[i];
        let mut run = 1usize;
        while i + run < blocks.len() && blocks[i + run] == kind {
            run += 1;
        }
        out.push(kind);
        let mut n = run;
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
        i += run;
    }
    out
}

/// The blocks back, or None when the coding is broken or the wrong size.
pub fn rle_decode(data: &[u8], cells: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(cells);
    let mut i = 0;
    while i < data.len() {
        let kind = data[i];
        i += 1;
        let mut run = 0usize;
        let mut shift = 0;
        loop {
            let byte = *data.get(i)?;
            i += 1;
            run |= ((byte & 0x7f) as usize) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 35 {
                return None;
            }
        }
        if run == 0 || out.len() + run > cells {
            return None;
        }
        out.resize(out.len() + run, kind);
    }
    (out.len() == cells).then_some(out)
}

/// A small fixed hash, so the same map comes out every time.
fn hash2(x: i64, z: i64, salt: u64) -> f32 {
    let mut h = (x as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (z as u64).wrapping_mul(0xC2B2_AE3D_27D4_EB4F)
        ^ salt.wrapping_mul(0x1656_67B1_9E37_79F9);
    h ^= h >> 31;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 29;
    (h % 10_000) as f32 / 10_000.0
}

fn smooth_noise(x: f32, z: f32, cell: f32, salt: u64) -> f32 {
    let (fx, fz) = (x / cell, z / cell);
    let (x0, z0) = (fx.floor() as i64, fz.floor() as i64);
    let (tx, tz) = (fx - x0 as f32, fz - z0 as f32);
    let (sx, sz) = (tx * tx * (3.0 - 2.0 * tx), tz * tz * (3.0 - 2.0 * tz));
    let a = hash2(x0, z0, salt);
    let b = hash2(x0 + 1, z0, salt);
    let c = hash2(x0, z0 + 1, salt);
    let d = hash2(x0 + 1, z0 + 1, salt);
    let top = a + (b - a) * sx;
    let bottom = c + (d - c) * sx;
    top + (bottom - top) * sz
}

/// The first map: rolling hills of grass over dirt and stone, sandy low
/// ground, scattered trees, and the bottom layer.
pub fn generate() -> Vec<u8> {
    let mut blocks = vec![AIR; CELLS];
    let mut heights = vec![0usize; WIDTH * DEPTH];
    for z in 0..DEPTH {
        for x in 0..WIDTH {
            let (fx, fz) = (x as f32, z as f32);
            let h = 20.0
                + 10.0 * smooth_noise(fx, fz, 48.0, 1)
                + 4.0 * smooth_noise(fx, fz, 16.0, 2)
                + 1.5 * smooth_noise(fx, fz, 6.0, 3);
            let top = (h as usize).clamp(4, HEIGHT - 12);
            heights[z * WIDTH + x] = top;
            blocks[index(x, 0, z)] = BEDROCK;
            for y in 1..=top {
                let kind = if y + 3 < top {
                    STONE
                } else if top < 23 {
                    SAND
                } else if y == top {
                    GRASS
                } else {
                    DIRT
                };
                blocks[index(x, y, z)] = kind;
            }
        }
    }
    // Trees on grass, not too close to the edge or to each other.
    for z in (4..DEPTH - 4).step_by(3) {
        for x in (4..WIDTH - 4).step_by(3) {
            let top = heights[z * WIDTH + x];
            if blocks[index(x, top, z)] != GRASS || hash2(x as i64, z as i64, 7) > 0.06 {
                continue;
            }
            let trunk = 4 + (hash2(x as i64, z as i64, 8) * 2.0) as usize;
            for y in top + 1..=top + trunk {
                blocks[index(x, y, z)] = WOOD;
            }
            let crown = top + trunk;
            for dy in 0..3usize {
                let r: i64 = if dy == 2 { 1 } else { 2 };
                for dz in -r..=r {
                    for dx in -r..=r {
                        if dx.abs() == r && dz.abs() == r && dy < 2 {
                            continue;
                        }
                        let (lx, ly, lz) = (x as i64 + dx, (crown - 1 + dy) as i64, z as i64 + dz);
                        let cell = index(lx as usize, ly as usize, lz as usize);
                        if blocks[cell] == AIR {
                            blocks[cell] = LEAVES;
                        }
                    }
                }
            }
        }
    }
    blocks
}

/// The highest solid block at (x, z), for where someone first stands.
fn ground(blocks: &[u8], x: usize, z: usize) -> usize {
    (0..HEIGHT).rev().find(|&y| blocks[index(x, y, z)] != AIR).unwrap_or(0)
}

fn file_bytes(blocks: &[u8], version: u64) -> Vec<u8> {
    let payload = rle_encode(blocks);
    let mut out = Vec::with_capacity(payload.len() + 64);
    out.extend_from_slice(FILE_MAGIC);
    for d in [WIDTH, DEPTH, HEIGHT] {
        out.extend_from_slice(&(d as u16).to_le_bytes());
    }
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    out
}

/// The blocks and version in a saved file, or None if it is not whole.
fn read_file(bytes: &[u8]) -> Option<(Vec<u8>, u64)> {
    if bytes.len() < 8 + 6 + 8 + 4 + 32 || &bytes[..8] != FILE_MAGIC {
        return None;
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != sum {
        return None;
    }
    let dims: Vec<usize> = (0..3).map(|i| u16::from_le_bytes([body[8 + 2 * i], body[9 + 2 * i]]) as usize).collect();
    if dims != [WIDTH, DEPTH, HEIGHT] {
        return None;
    }
    let version = u64::from_le_bytes(body[14..22].try_into().ok()?);
    let len = u32::from_le_bytes(body[22..26].try_into().ok()?) as usize;
    let payload = body.get(26..26 + len)?;
    if 26 + len != body.len() {
        return None;
    }
    Some((rle_decode(payload, CELLS)?, version))
}

/// Writes the save so that a crash at any moment leaves a whole one: the
/// new file is written and flushed beside the old, the old becomes the
/// fallback, and the new one is renamed into place.
fn save_file(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("world.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let live = dir.join("world.bin");
    if live.exists() {
        std::fs::rename(&live, dir.join("world.prev"))?;
    }
    std::fs::rename(&tmp, &live)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The saved map, the fallback if the last save is not whole, or a new one.
fn load_or_generate(dir: &Path) -> (Vec<u8>, u64, &'static str) {
    for (name, what) in [("world.bin", "saved"), ("world.prev", "the save before")] {
        if let Ok(bytes) = std::fs::read(dir.join(name)) {
            match read_file(&bytes) {
                Some((blocks, version)) => return (blocks, version, what),
                None => eprintln!("world: {} in {} is not whole; trying the next", name, dir.display()),
            }
        }
    }
    (generate(), 0, "new")
}

// ---- People in the world ----

struct Bucket {
    tokens: f32,
    rate: f32,
    burst: f32,
    at: Instant,
}

impl Bucket {
    fn new(rate: f32, burst: f32) -> Self {
        Bucket { tokens: burst, rate, burst, at: Instant::now() }
    }
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f32() * self.rate).min(self.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Player {
    name: String,
    /// Feet position x, y, z, then where they look (yaw, pitch).
    pos: Option<[f32; 5]>,
    out: SyncSender<Message>,
    edits: Bucket,
    moves: Bucket,
    /// Set when they fell too far behind; their thread closes the socket.
    dropped: bool,
}

struct Inner {
    blocks: Vec<u8>,
    version: u64,
    saved: u64,
    players: HashMap<u32, Player>,
    next_id: u32,
}

/// One family's world, shared by every connection to it.
pub struct World {
    dir: PathBuf,
    inner: Mutex<Inner>,
}

static WORLDS: OnceLock<Mutex<HashMap<PathBuf, Arc<World>>>> = OnceLock::new();

/// Where a dataset's world is kept: beside its blobs (`state/world`).
pub fn world_dir(state: &ApiState) -> PathBuf {
    state.blob_dir.parent().map(|p| p.join("world")).unwrap_or_else(|| state.blob_dir.join("world"))
}

impl World {
    /// The world kept in `dir`, loaded once per process and saved from then on.
    pub fn open(dir: &Path) -> Arc<World> {
        let worlds = WORLDS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut worlds = worlds.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = worlds.get(dir) {
            return Arc::clone(w);
        }
        let (blocks, version, what) = load_or_generate(dir);
        println!("world: opened the {what} map in {} (version {version})", dir.display());
        let world = Arc::new(World {
            dir: dir.to_path_buf(),
            inner: Mutex::new(Inner { blocks, version, saved: if what == "new" { u64::MAX } else { version }, players: HashMap::new(), next_id: 1 }),
        });
        world.save_now();
        let weak = Arc::downgrade(&world);
        std::thread::spawn(move || loop {
            std::thread::sleep(SAVE_EVERY);
            match weak.upgrade() {
                Some(w) => w.save_now(),
                None => return,
            }
        });
        worlds.insert(dir.to_path_buf(), Arc::clone(&world));
        world
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Saves the map if it changed since the last save.
    pub fn save_now(&self) {
        let (bytes, version) = {
            let inner = self.lock();
            if inner.saved == inner.version {
                return;
            }
            (file_bytes(&inner.blocks, inner.version), inner.version)
        };
        match save_file(&self.dir, &bytes) {
            Ok(()) => self.lock().saved = version,
            Err(e) => eprintln!("world: could not save {}: {e}", self.dir.display()),
        }
    }

    /// The kind of block at a place, for tests.
    pub fn block(&self, x: usize, y: usize, z: usize) -> u8 {
        self.lock().blocks[index(x, y, z)]
    }

    /// People in the world now.
    pub fn player_count(&self) -> usize {
        self.lock().players.len()
    }

    fn join(&self, name: &str) -> Result<(u32, Receiver<Message>, Vec<Message>), &'static str> {
        let (tx, rx) = sync_channel(QUEUE);
        let mut inner = self.lock();
        if inner.players.len() >= MAX_PLAYERS {
            return Err("Block Builder is full right now.");
        }
        let id = inner.next_id;
        inner.next_id += 1;
        let (sx, sz) = (WIDTH / 2 + (id as usize % 5), DEPTH / 2 + (id as usize / 5 % 5));
        let spawn = [sx as f32 + 0.5, ground(&inner.blocks, sx, sz) as f32 + 1.0, sz as f32 + 0.5];
        let others: Vec<Value> = inner
            .players
            .iter()
            .map(|(pid, p)| json!({ "id": pid, "name": p.name, "p": p.pos.map(round) }))
            .collect();
        let hello = json!({
            "t": "hello", "you": id, "name": name, "spawn": spawn, "players": others,
            "size": [WIDTH, DEPTH, HEIGHT], "reach": 6,
        });
        let mut map = vec![1u8];
        map.extend_from_slice(&rle_encode(&inner.blocks));
        let first = vec![Message::text(hello.to_string()), Message::binary(map)];
        let joined = Message::text(json!({ "t": "join", "id": id, "name": name }).to_string());
        broadcast(&mut inner, None, &joined);
        inner.players.insert(id, Player {
            name: name.to_string(),
            pos: None,
            out: tx,
            edits: Bucket::new(EDITS_PER_SECOND, EDIT_BURST),
            moves: Bucket::new(MOVES_PER_SECOND, MOVES_PER_SECOND),
            dropped: false,
        });
        Ok((id, rx, first))
    }

    fn leave(&self, id: u32) {
        let mut inner = self.lock();
        if inner.players.remove(&id).is_some() {
            let left = Message::text(json!({ "t": "leave", "id": id }).to_string());
            broadcast(&mut inner, None, &left);
        }
    }

    fn dropped(&self, id: u32) -> bool {
        self.lock().players.get(&id).is_none_or(|p| p.dropped)
    }

    /// One message from a person: where they are, or a block change.
    /// Returns what to send back to them alone, if anything.
    fn handle(&self, id: u32, text: &str) -> Option<Message> {
        let msg: Value = serde_json::from_str(text).ok()?;
        match msg.get("t")?.as_str()? {
            "pos" => {
                let v = parse_pos(msg.get("p")?)?;
                let mut inner = self.lock();
                let player = inner.players.get_mut(&id)?;
                if !player.moves.take() {
                    return None;
                }
                player.pos = Some(v);
                let moved = Message::text(json!({ "t": "pos", "id": id, "p": round(v) }).to_string());
                broadcast(&mut inner, Some(id), &moved);
                None
            }
            "set" => {
                let coord = |k: &str| msg.get(k).and_then(Value::as_i64);
                let (x, y, z) = (coord("x")?, coord("y")?, coord("z")?);
                let kind = msg.get("b")?.as_u64()?;
                // Where they are as they make the change (optional, so older
                // pages still work): checked against that, not a position
                // up to a tenth of a second old. Mid-jump that is a block.
                let at = msg.get("p").and_then(parse_pos);
                let mut inner = self.lock();
                if let Some(v) = at {
                    if let Some(player) = inner.players.get_mut(&id) {
                        player.pos = Some(v);
                    }
                    let moved = Message::text(json!({ "t": "pos", "id": id, "p": round(v) }).to_string());
                    broadcast(&mut inner, Some(id), &moved);
                }
                match check_edit(&mut inner, id, x, y, z, kind) {
                    Ok(()) => {
                        let (ux, uy, uz) = (x as usize, y as usize, z as usize);
                        inner.blocks[index(ux, uy, uz)] = kind as u8;
                        inner.version += 1;
                        let set = Message::text(json!({ "t": "set", "x": x, "y": y, "z": z, "b": kind, "by": id }).to_string());
                        broadcast(&mut inner, None, &set);
                        None
                    }
                    Err(why) => {
                        // Put their copy back as the box has it.
                        let inside = (0..WIDTH as i64).contains(&x) && (0..HEIGHT as i64).contains(&y) && (0..DEPTH as i64).contains(&z);
                        let actual = if inside { inner.blocks[index(x as usize, y as usize, z as usize)] } else { AIR };
                        Some(Message::text(json!({ "t": "set", "x": x, "y": y, "z": z, "b": actual, "no": why }).to_string()))
                    }
                }
            }
            _ => None,
        }
    }
}

/// A position as people send it, `[x, y, z, yaw, pitch]`, kept to the map
/// (a little above and below it, for jumps and falls).
fn parse_pos(p: &Value) -> Option<[f32; 5]> {
    let p = p.as_array()?;
    if p.len() != 5 {
        return None;
    }
    let mut v = [0f32; 5];
    for (slot, n) in v.iter_mut().zip(p) {
        let f = n.as_f64()? as f32;
        if !f.is_finite() {
            return None;
        }
        *slot = f;
    }
    v[0] = v[0].clamp(0.0, WIDTH as f32);
    v[1] = v[1].clamp(-8.0, HEIGHT as f32 + 16.0);
    v[2] = v[2].clamp(0.0, DEPTH as f32);
    Some(v)
}

fn round(p: [f32; 5]) -> [f32; 5] {
    p.map(|v| (v * 100.0).round() / 100.0)
}

/// Whether one person may make this change now. The world's lock is held.
fn check_edit(inner: &mut Inner, id: u32, x: i64, y: i64, z: i64, kind: u64) -> Result<(), &'static str> {
    if !(0..WIDTH as i64).contains(&x) || !(0..HEIGHT as i64).contains(&y) || !(0..DEPTH as i64).contains(&z) {
        return Err("That is past the edge of the map.");
    }
    if kind != AIR as u64 && !PLACEABLE.contains(&(kind as u8)) {
        return Err("That kind of block can't be placed.");
    }
    let here = inner.blocks[index(x as usize, y as usize, z as usize)];
    if here == BEDROCK {
        return Err("The bottom layer can't be broken.");
    }
    if kind == AIR as u64 && here == AIR {
        return Err("There is nothing there to break.");
    }
    if kind != AIR as u64 && here != AIR {
        return Err("Something is already there.");
    }
    let (cx, cy, cz) = (x as f32 + 0.5, y as f32 + 0.5, z as f32 + 0.5);
    if kind != AIR as u64 {
        // Not inside anyone (each person is 0.6 wide and 1.8 tall).
        let inside = inner.players.values().filter_map(|p| p.pos).any(|p| {
            (cx - p[0]).abs() < 0.8 && (cz - p[2]).abs() < 0.8 && cy + 0.5 > p[1] && cy - 0.5 < p[1] + 1.8
        });
        if inside {
            return Err("Someone is standing there.");
        }
    }
    let player = inner.players.get_mut(&id).ok_or("You are not in Block Builder.")?;
    let Some(p) = player.pos else {
        return Err("Wait a moment, then try again.");
    };
    let (dx, dy, dz) = (cx - p[0], cy - (p[1] + 1.6), cz - p[2]);
    if (dx * dx + dy * dy + dz * dz).sqrt() > REACH {
        return Err("That is too far away.");
    }
    if !player.edits.take() {
        return Err("Slow down a little.");
    }
    Ok(())
}

/// Passes a message to everyone but `except`. Anyone too far behind is
/// marked to be let go; their own thread closes their socket.
fn broadcast(inner: &mut Inner, except: Option<u32>, msg: &Message) {
    for (pid, p) in inner.players.iter_mut() {
        if Some(*pid) == except || p.dropped {
            continue;
        }
        match p.out.try_send(msg.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => p.dropped = true,
        }
    }
}

// ---- Tickets ----

struct Ticket {
    dir: PathBuf,
    name: String,
    member: [u8; 32],
    expires: Instant,
    store: Arc<Mutex<Store>>,
    /// When it was given out, unix seconds.
    since: u64,
}

impl Ticket {
    /// Whether whoever holds it may still be in the world: they are in the
    /// family, and no phone was taken off them meanwhile. After that their
    /// other phones ask for a new ticket, and the one taken off gets none.
    fn still_holds(&self) -> bool {
        let store = crate::store::lock_store(&self.store);
        let here = store
            .active_users_list(true)
            .is_ok_and(|people| people.iter().any(|person| person.pubkey == self.member));
        here && store
            .device_list(&self.member)
            .is_ok_and(|phones| phones.iter().all(|phone| phone.taken_off_at().is_none_or(|at| at < self.since)))
    }
}

static TICKETS: OnceLock<Mutex<HashMap<String, Ticket>>> = OnceLock::new();

fn tickets() -> std::sync::MutexGuard<'static, HashMap<String, Ticket>> {
    TICKETS.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner())
}

/// `POST /world/ticket`: a member, or a browser signed in for the
/// household, gets a ticket to open the world's socket once.
/// `GET /world`: whether this box has Block Builder, for the apps to show
/// its tile or not. Signed like any request; a box without the game has
/// no such route and answers 404, as a neighborhood does here.
pub fn handle_info(state: &ApiState, request: &Request) -> Response {
    if request.method != "GET" {
        return Response::json_error(405, "Method Not Allowed");
    }
    if state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    if let Err(r) = crate::api::auth::authenticate_enrolled_or_web_pass(state, request, crate::webpass::Scope::Household, "world info") {
        return r;
    }
    Response::json(
        200,
        json!({
            "game": "block-builder",
            "name": "Block Builder",
            "protocol": PROTOCOL,
            "size": [WIDTH, DEPTH, HEIGHT],
            "reach": REACH,
            "kinds": [*PLACEABLE.start(), *PLACEABLE.end()],
        })
        .to_string(),
    )
}

pub fn handle_ticket(state: &ApiState, request: &Request) -> Response {
    if request.method != "POST" {
        return Response::json_error(405, "Method Not Allowed");
    }
    if state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let member = match crate::api::auth::authenticate_enrolled_or_web_pass(
        state,
        request,
        crate::webpass::Scope::Household,
        "world ticket",
    ) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let name = {
        let store = crate::store::lock_store(&state.store);
        match store.active_users_list(true) {
            Ok(rows) => rows.into_iter().find(|r| r.pubkey == member).map(|r| r.username),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let name: String = name.unwrap_or_default().chars().filter(|c| !c.is_control()).take(24).collect();
    let name = if name.trim().is_empty() { "Someone".to_string() } else { name };
    let dir = world_dir(state);
    World::open(&dir);
    let mut raw = [0u8; 16];
    if getrandom::getrandom(&mut raw).is_err() {
        return Response::json_error(500, "No randomness");
    }
    let ticket = hex_encode(&raw);
    {
        let mut all = tickets();
        let now = Instant::now();
        all.retain(|_, t| t.expires > now);
        all.insert(ticket.clone(), Ticket { dir, name: name.clone(), member, expires: now + Duration::from_secs(TICKET_SECONDS), store: Arc::clone(&state.store), since: crate::store::now_epoch() });
    }
    Response::json(200, json!({ "ticket": ticket, "expires_in": TICKET_SECONDS, "name": name }).to_string())
}

fn take_ticket(ticket: &str) -> Option<Ticket> {
    let mut all = tickets();
    let t = all.remove(ticket)?;
    (t.expires > Instant::now()).then_some(t)
}

// ---- The socket ----

/// Whether a request asks to open the world's socket (with or without
/// the web app's `/api` in front).
pub fn is_world_socket(request: &Request) -> bool {
    let path = request.path.strip_prefix("/api").unwrap_or(&request.path);
    path == "/world/ws"
        && request.header("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn refuse(stream: &mut impl Write, status: u16, message: &str) {
    let _ = crate::api::http::write_response(stream, &Response::json_error(status, message), true);
}

/// A stream the world can wait on briefly: TLS from the box, or a plain
/// socket in tests.
pub trait Waitable: Read + Write {
    fn set_wait(&self, wait: Option<Duration>);
}

impl Waitable for rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    fn set_wait(&self, wait: Option<Duration>) {
        let _ = self.sock.set_read_timeout(wait);
    }
}

impl Waitable for std::net::TcpStream {
    fn set_wait(&self, wait: Option<Duration>) {
        let _ = self.set_read_timeout(wait);
    }
}

/// Opens the world's socket for a ticket holder and serves it until it
/// closes. Anything else gets an HTTP refusal and the connection ends.
pub fn serve_socket<S: Waitable>(mut stream: S, request: &Request) {
    let key = request.header("sec-websocket-key").map(str::to_string);
    let version_ok = request.header("sec-websocket-version") == Some("13");
    let connection_ok = request
        .header("connection")
        .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    let (Some(key), true, true, true) = (key, version_ok, connection_ok, request.method == "GET") else {
        refuse(&mut stream, 400, "Not a WebSocket request");
        return;
    };
    let Some(ticket) = request.query_var("ticket").and_then(|t| take_ticket(&t)) else {
        eprintln!("world: refused a socket without a ticket in force");
        refuse(&mut stream, 401, "Sign in first, then open Block Builder.");
        return;
    };
    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).and_then(|_| stream.flush()).is_err() {
        return;
    }
    let world = World::open(&ticket.dir);
    let config = WebSocketConfig::default().max_message_size(Some(4096)).max_frame_size(Some(4096));
    let mut ws = WebSocket::from_raw_socket(stream, Role::Server, Some(config));
    let (id, rx, first) = match world.join(&ticket.name) {
        Ok(j) => j,
        Err(why) => {
            let _ = ws.send(Message::text(json!({ "t": "full", "why": why }).to_string()));
            let _ = ws.close(None);
            let _ = ws.flush();
            return;
        }
    };
    println!("world: {} joined as #{id} ({} here)", crate::enroll::routes::enroll_key_prefix(&ticket.member), world.player_count());
    for m in first {
        if ws.send(m).is_err() {
            world.leave(id);
            return;
        }
    }
    ws.get_ref().set_wait(Some(READ_WAIT));
    let mut last_heard = Instant::now();
    let mut last_ping = Instant::now();
    let reason = loop {
        match ws.read() {
            Ok(Message::Text(text)) => {
                last_heard = Instant::now();
                if let Some(reply) = world.handle(id, text.as_str()) {
                    if ws.write(reply).is_err() {
                        break "could not write";
                    }
                }
            }
            Ok(Message::Close(_)) => break "closed",
            Ok(_) => last_heard = Instant::now(),
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(tungstenite::Error::ConnectionClosed) | Err(tungstenite::Error::AlreadyClosed) => break "closed",
            Err(_) => break "broken",
        }
        if world.dropped(id) {
            break "too far behind";
        }
        let mut failed = false;
        while let Ok(m) = rx.try_recv() {
            if ws.write(m).is_err() {
                failed = true;
                break;
            }
        }
        if failed {
            break "could not write";
        }
        if last_ping.elapsed() >= PING_EVERY {
            last_ping = Instant::now();
            if !ticket.still_holds() {
                break "no longer theirs";
            }
            if ws.write(Message::Ping(Vec::new().into())).is_err() {
                break "could not ping";
            }
        }
        match ws.flush() {
            Ok(()) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break "could not write",
        }
        if last_heard.elapsed() >= QUIET_LIMIT {
            break "quiet too long";
        }
    };
    world.leave(id);
    println!("world: #{id} left ({reason}; {} here)", world.player_count());
    let _ = ws.close(None);
    let _ = ws.flush();
}

#[cfg(test)]
mod tests;
