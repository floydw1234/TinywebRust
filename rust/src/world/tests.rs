use super::*;
use std::net::{TcpListener, TcpStream};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tw-world-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn the_map_codes_and_decodes_exactly() {
    let blocks = generate();
    let coded = rle_encode(&blocks);
    assert_eq!(rle_decode(&coded, CELLS).as_deref(), Some(blocks.as_slice()));
    assert!(coded.len() < 400 * 1024, "the whole map is small to send: {} bytes", coded.len());
    // Broken codings are refused, never half-read.
    assert_eq!(rle_decode(&coded[..coded.len() - 1], CELLS), None);
    assert_eq!(rle_decode(&[GRASS, 0], 1), None);
    assert_eq!(rle_decode(&[GRASS, 2], 1), None);
}

#[test]
fn the_first_map_has_ground_trees_and_a_bottom_layer() {
    let blocks = generate();
    assert_eq!(blocks.len(), WIDTH * DEPTH * HEIGHT);
    for z in 0..DEPTH {
        for x in 0..WIDTH {
            assert_eq!(blocks[index(x, 0, z)], BEDROCK);
            assert_ne!(blocks[index(x, HEIGHT - 1, z)], BEDROCK);
        }
    }
    let count = |k: u8| blocks.iter().filter(|&&b| b == k).count();
    assert!(count(GRASS) > 10_000 && count(STONE) > 100_000 && count(WOOD) > 100 && count(LEAVES) > 1_000);
    assert_eq!(generate(), blocks, "the same map every time");
}

#[test]
fn a_save_survives_and_a_broken_one_falls_back() {
    let dir = scratch("save");
    let mut blocks = generate();
    blocks[index(10, 40, 10)] = GLASS;
    save_file(&dir, &file_bytes(&blocks, 7)).unwrap();
    blocks[index(11, 40, 10)] = PLANKS;
    save_file(&dir, &file_bytes(&blocks, 8)).unwrap();
    let (got, version, what) = load_or_generate(&dir);
    assert_eq!((version, what), (8, "saved"));
    assert_eq!(got[index(11, 40, 10)], PLANKS);
    // The newest save is torn (a crash mid-write that got renamed anyway):
    // the one before it is used.
    let live = std::fs::read(dir.join("world.bin")).unwrap();
    std::fs::write(dir.join("world.bin"), &live[..live.len() / 2]).unwrap();
    let (got, version, what) = load_or_generate(&dir);
    assert_eq!((version, what), (7, "the save before"));
    assert_eq!(got[index(10, 40, 10)], GLASS);
    assert_eq!(got[index(11, 40, 10)], AIR);
    // A flipped byte is caught by the checksum.
    let mut prev = std::fs::read(dir.join("world.prev")).unwrap();
    let mid = prev.len() / 2;
    prev[mid] ^= 1;
    std::fs::write(dir.join("world.prev"), &prev).unwrap();
    let (_, version, what) = load_or_generate(&dir);
    assert_eq!((version, what), (0, "new"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn text(m: &Message) -> Value {
    serde_json::from_str(m.to_text().unwrap()).unwrap()
}

#[test]
fn edits_are_checked_before_they_are_kept() {
    let dir = scratch("edits");
    let world = World::open(&dir);
    let (a, rx_a, first) = world.join("Ann").unwrap();
    let (b, rx_b, _) = world.join("Ben").unwrap();
    assert_eq!(text(&first[0])["t"], "hello");
    assert_eq!(first[1].clone().into_data()[0], 1, "then the whole map");
    let (x, z) = (100usize, 100usize);
    // Open air for the test, whatever hills the map has here.
    let top = 45usize;
    {
        let mut inner = world.lock();
        for y in top + 1..HEIGHT {
            for zz in z - 10..z + 10 {
                for xx in x - 10..x + 50 {
                    inner.blocks[index(xx, y, zz)] = AIR;
                }
            }
        }
    }
    let set = |id, x: i64, y: i64, z: i64, b: u8| world.handle(id, &json!({ "t": "set", "x": x, "y": y, "z": z, "b": b }).to_string());
    let why = |m: Option<Message>| m.map(|m| text(&m)["no"].as_str().unwrap_or("").to_string());
    // Nobody may edit before the box knows where they are.
    assert_eq!(why(set(a, x as i64, top as i64 + 1, z as i64, PLANKS)).as_deref(), Some("Wait a moment, then try again."));
    // Ann stands two blocks away from (x, z).
    world.handle(a, &json!({ "t": "pos", "p": [x as f32 + 2.5, top as f32 + 1.0, z as f32 + 0.5, 0, 0] }).to_string());
    let (px, py, pz) = (x as i64, top as i64 + 1, z as i64);
    assert_eq!(set(a, px, py, pz, PLANKS).map(|m| text(&m)), None, "a fair placement is kept");
    assert_eq!(world.block(x, top + 1, z), PLANKS);
    let seen: Vec<Value> = rx_b.try_iter().map(|m| text(&m)).collect();
    assert!(seen.iter().any(|v| v["t"] == "set" && v["b"] == PLANKS && v["by"] == a), "Ben sees it: {seen:?}");
    assert!(seen.iter().any(|v| v["t"] == "pos" && v["id"] == a), "and where Ann is");
    assert_eq!(why(set(a, px, py, pz, GLASS)).as_deref(), Some("Something is already there."));
    assert_eq!(why(set(a, px, 0, pz, AIR)).as_deref(), Some("The bottom layer can't be broken."));
    assert_eq!(why(set(a, px, py + 1, pz, BEDROCK)).as_deref(), Some("That kind of block can't be placed."));
    assert_eq!(why(set(a, px, py + 1, pz, 42)).as_deref(), Some("That kind of block can't be placed."));
    assert_eq!(why(set(a, -1, py, pz, PLANKS)).as_deref(), Some("That is past the edge of the map."));
    assert_eq!(why(set(a, px, HEIGHT as i64, pz, PLANKS)).as_deref(), Some("That is past the edge of the map."));
    assert_eq!(why(set(a, px + 40, py, pz, PLANKS)).as_deref(), Some("That is too far away."));
    assert_eq!(why(set(a, px + 2, py, pz, PLANKS)).as_deref(), Some("Someone is standing there."));
    assert_eq!(why(set(a, px, py + 5, pz, AIR)).as_deref(), Some("There is nothing there to break."));
    // A refusal puts the person's copy back as the box has it.
    let back = text(&set(a, px, py, pz, GLASS).unwrap());
    assert_eq!(back["b"], PLANKS);
    // Breaking is kept too.
    assert_eq!(set(a, px, py, pz, AIR).map(|m| text(&m)), None);
    assert_eq!(world.block(x, top + 1, z), AIR);
    // Too fast: the burst runs out.
    let mut refused = 0;
    for _ in 0..60 {
        if set(a, px, py, pz, if world.block(x, top + 1, z) == AIR { PLANKS } else { AIR }).is_some() {
            refused += 1;
        }
    }
    assert!(refused > 20, "most of 60 changes at once are refused: {refused}");
    // Leaving is passed on.
    world.leave(a);
    assert!(rx_b.try_iter().any(|m| text(&m)["t"] == "leave"));
    drop(rx_a);
    world.leave(b);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn towering_up_checks_where_you_are_as_you_place() {
    // Look straight down, jump, and place under your feet: mid-jump your
    // feet are a block up for only about 0.3 s, while the last position
    // you sent may be 0.1 s old. A change that says where you are is
    // checked against that; one that does not, against the old position.
    let dir = scratch("tower");
    let world = World::open(&dir);
    let (a, _rx_a, _) = world.join("Ann").unwrap();
    let (b, rx_b, _) = world.join("Ben").unwrap();
    let (x, z) = (120usize, 120usize);
    let floor = 30usize;
    {
        let mut inner = world.lock();
        for y in floor + 1..HEIGHT {
            for zz in z - 3..z + 3 {
                for xx in x - 3..x + 3 {
                    inner.blocks[index(xx, y, zz)] = AIR;
                }
            }
        }
        inner.blocks[index(x, floor, z)] = STONE;
    }
    let (fx, fz) = (x as f32 + 0.5, z as f32 + 0.5);
    let mut feet = floor as f32 + 1.0;
    // Standing on the floor, as last sent.
    world.handle(a, &json!({ "t": "pos", "p": [fx, feet, fz, 0, -1.55] }).to_string());
    let set = |y: usize, p: Option<f32>| {
        let mut m = json!({ "t": "set", "x": x, "y": y, "z": z, "b": PLANKS });
        if let Some(py) = p {
            m["p"] = json!([fx, py, fz, 0, -1.55]);
        }
        world.handle(a, &m.to_string()).map(|m| text(&m)["no"].as_str().unwrap_or("").to_string())
    };
    // Without a position: checked against the old one, so refused.
    assert_eq!(set(floor + 1, None).as_deref(), Some("Someone is standing there."));
    // Still refused when the position sent says the feet are in that block.
    assert_eq!(set(floor + 1, Some(feet + 0.6)).as_deref(), Some("Someone is standing there."));
    // Climb to the top of the map: each block placed mid-jump, 1.1 up.
    let mut placed = 0;
    for y in floor + 1..HEIGHT {
        assert_eq!(set(y, Some(feet + 1.1)), None, "block at height {y}");
        feet += 1.0;
        placed += 1;
        // Land on it (the next ordinary position), as the page does.
        world.handle(a, &json!({ "t": "pos", "p": [fx, feet, fz, 0, -1.55] }).to_string());
        // Let the edit allowance refill as a person's would (about 5 a second).
        let mut inner = world.lock();
        inner.players.get_mut(&a).unwrap().edits = Bucket::new(EDITS_PER_SECOND, EDIT_BURST);
    }
    assert!(placed >= 10, "climbed {placed}");
    for y in floor + 1..HEIGHT {
        assert_eq!(world.block(x, y, z), PLANKS);
    }
    // Ben saw Ann move up with each block.
    let ups = rx_b.try_iter().map(|m| text(&m)).filter(|v| v["t"] == "pos" && v["id"] == a).count();
    assert!(ups >= placed, "{ups} positions seen for {placed} blocks");
    world.leave(a);
    world.leave(b);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_world_is_saved_and_opened_again() {
    let dir = scratch("reopen");
    let world = World::open(&dir);
    let (a, _rx, _) = world.join("Ann").unwrap();
    let top = ground(&world.lock().blocks, 50, 50);
    world.handle(a, &json!({ "t": "pos", "p": [52.5, top as f32 + 1.0, 50.5, 0, 0] }).to_string());
    assert!(world.handle(a, &json!({ "t": "set", "x": 50, "y": top + 1, "z": 50, "b": GLASS }).to_string()).is_none());
    world.save_now();
    let (blocks, version, what) = load_or_generate(&dir);
    assert_eq!(what, "saved");
    assert!(version >= 1);
    assert_eq!(blocks[index(50, top + 1, 50)], GLASS);
    world.leave(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A box of one: each connection's request is read as the box reads it,
/// then handed to the world's socket.
fn socket_box() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                if let crate::api::http::ReadRequestResult::Ok(request) = crate::api::http::read_request(&mut stream) {
                    assert!(is_world_socket(&request));
                    serve_socket(stream, &request);
                }
            });
        }
    });
    port
}

/// A family of one, whose tickets these are.
fn family() -> Arc<Mutex<Store>> {
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    store.user_register(&[7; 32], "Someone").unwrap();
    Arc::new(Mutex::new(store))
}

fn ticket_for(dir: &Path, name: &str) -> String {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).unwrap();
    let t = hex_encode(&raw);
    tickets().insert(t.clone(), Ticket { dir: dir.to_path_buf(), name: name.into(), member: [7; 32], expires: Instant::now() + Duration::from_secs(5), store: family(), since: 100 });
    t
}

type Client = WebSocket<tungstenite::stream::MaybeTlsStream<TcpStream>>;

fn connect(port: u16, ticket: &str) -> Result<Client, String> {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let url = format!("ws://127.0.0.1:{port}/api/world/ws?ticket={ticket}");
    tungstenite::client(url, tungstenite::stream::MaybeTlsStream::Plain(stream)).map(|(ws, _)| ws).map_err(|e| e.to_string())
}

/// Reads until `want` matches, skipping other messages.
fn until(ws: &mut Client, want: impl Fn(&Value) -> bool) -> Value {
    loop {
        match ws.read().expect("a message") {
            Message::Text(t) => {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if want(&v) {
                    return v;
                }
            }
            _ => continue,
        }
    }
}

#[test]
fn two_people_share_the_world_over_the_socket_and_a_ticket_is_needed() {
    let dir = scratch("socket");
    let port = socket_box();
    // No ticket, a made-up one, or one used already: refused.
    assert!(connect(port, "nope").is_err());
    let used = ticket_for(&dir, "Ann");
    let mut ann = connect(port, &used).expect("Ann opens the world");
    assert!(connect(port, &used).is_err(), "a ticket opens the world once");
    let hello = until(&mut ann, |v| v["t"] == "hello");
    let map = loop {
        if let Message::Binary(b) = ann.read().unwrap() {
            break b;
        }
    };
    assert_eq!(map[0], 1);
    let blocks = rle_decode(&map[1..], CELLS).expect("the whole map");
    let mut ben = connect(port, &ticket_for(&dir, "Ben")).expect("Ben opens it too");
    let ben_hello = until(&mut ben, |v| v["t"] == "hello");
    assert!(ben_hello["players"].as_array().unwrap().iter().any(|p| p["name"] == "Ann"), "Ben sees Ann is there");
    assert_eq!(until(&mut ann, |v| v["t"] == "join")["name"], "Ben");
    let spawn: Vec<f64> = hello["spawn"].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
    ann.send(Message::text(json!({ "t": "pos", "p": [spawn[0], spawn[1], spawn[2], 1.0, 0.0] }).to_string())).unwrap();
    let moved = until(&mut ben, |v| v["t"] == "pos");
    assert_eq!(moved["id"], hello["you"]);
    let (x, z) = (spawn[0] as usize + 2, spawn[2] as usize);
    let y = ground(&blocks, x, z) + 1;
    ann.send(Message::text(json!({ "t": "set", "x": x, "y": y, "z": z, "b": GLASS }).to_string())).unwrap();
    let built = until(&mut ben, |v| v["t"] == "set");
    assert_eq!((built["x"].as_u64(), built["y"].as_u64(), built["b"].as_u64()), (Some(x as u64), Some(y as u64), Some(GLASS as u64)));
    assert_eq!(World::open(&dir).block(x, y, z), GLASS);
    drop(ann);
    assert_eq!(until(&mut ben, |v| v["t"] == "leave")["id"], hello["you"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A socket is open for hours: taking a phone off its person ends theirs,
/// and so does taking the person out of the family.
#[test]
fn the_world_closes_for_someone_who_was_taken_off() {
    let mut keys = crate::keystore::MemberKeystore::new();
    keys.generate_member_key().unwrap();
    let phone = keys.add_device_key("phone").unwrap();
    let cert = crate::identity::issue_device_certificate(&keys, "phone", 1000, 0).unwrap();
    let person = keys.member_public_key().unwrap();
    let store = family();
    let ticket = |since: u64| Ticket {
        dir: PathBuf::new(), name: "x".into(), member: person,
        expires: Instant::now(), store: Arc::clone(&store), since,
    };
    assert!(!ticket(100).still_holds(), "not in the family");
    store.lock().unwrap().user_register(&person, "Kid").unwrap();
    store.lock().unwrap().device_add(&cert, 1000).unwrap();
    assert!(ticket(2000).still_holds());
    store.lock().unwrap().device_revoke(&person, &phone, 2500).unwrap();
    assert!(!ticket(2000).still_holds());
    assert!(ticket(3000).still_holds(), "their other phone asked again");
}
