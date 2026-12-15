# TinyWeb

TinyWeb is a private communication network for one family. It runs on a small box in your home. Your family's messages, photos, and calls stay on that box, because no company cloud ever reads them.

Think of it as an open source, self-hosted answer to kids-phone services like Gabb. A Gabb-style phone gives a child calls, texts, and GPS, and it keeps the open web out. But the child's words still pass through a company's servers. TinyWeb keeps the same safety, and it moves the server into your house. The box is yours, the keys are yours, and the network ends at your front door unless you open it.

## Why TinyWeb?

Put a child in front of a modern phone and you put them in a library with every book in the world. New books arrive every day. Some of them are written to hold a child's attention and never let go. Parental controls lock a few shelves, but the library keeps growing, so the locks always miss something.

TinyWeb starts with an empty library. You put in a few books that you approve. Your child can message, share photos, play games, and watch family videos with people you know. Nothing else is on the shelves, because nothing else can get in. That is the whole idea: a small, closed, friendly network that a family runs for itself.

## What you get

One box in the home runs everything. The family uses it through phone apps.

- **Messages and group chats** for the family, end-to-end encrypted.
- **Photos** on a family photo wall, with comments and reactions.
- **Calls** between family members, with group calls.
- **Events** with replies, so a family can plan a day out or a party.
- **Chores and lists** for running the home.
- **Family videos** on the box, played back from the box itself. The box streams what it stores, byte for byte, with no outside media service.
- **Location** sharing inside the family, under parent control.
- **Games** that family members play together.
- **Parent controls** built into the box: contact rules, monitoring switches per child, and an automatic scan that flags worrying messages for parents. The scan runs on your box, not in a cloud.

## The shape of the product

TinyWeb is three pieces.

1. **The box server.** One native Rust program in [`rust/`](rust/). It holds the family's data in a local database, serves the phone apps over an encrypted connection, and talks to other boxes. There is no separate database server and no container stack to manage.
2. **The phone apps.** A native Swift app for iPhone and a native Kotlin app for Android. They live in their own repos:
   - [tinywebIosApp](https://github.com/floydw1234/tinywebIosApp)
   - [tinywebAndroidApp](https://github.com/floydw1234/tinywebAndroidApp)
3. **A web test bench.** A small web page and test scripts in this repo that let developers exercise a box from a browser. Families do not use the bench; the phone apps are the family face of TinyWeb.

## Families, the House, and Neighborhoods

A **family** (a household) is the basic unit. One person starts the family and becomes its **founder**. Other **parents** help run it. **Kids** join with fewer powers, and **guests** can be let in with the lowest powers of all. Parents decide who joins, and a parent approves each new phone.

The apps show the family as a **House**:

- The **Front Door** is where invitations arrive. A founder sees requests there and lets people in or turns them away.
- The **Living Room** is everyday family life: messages, photos, events, and games.
- The **Kitchen** is for running the home: chores and lists.
- The **Utility Room** holds settings and care of the box itself. It never opens to visitors.

Separate families can connect their boxes into a **Neighborhood**. A family founder founds a neighborhood, and other founders join only by their own choice. The founder of one family invites another family by that family's **box URL**, and the invited founder accepts or declines at their own Front Door. No family is added without its founder's clear yes.

Neighborhood families share a **bulletin board**: a common chat, a photo wall, announcements, events, and games. Private family life stays home. Chores, location, monitoring, and the Utility Room never cross into the neighborhood.

A member of one family can also **knock** on another family's door in the same neighborhood. A knock asks for a visit and grants nothing by itself. The host founder or a host parent lets the visitor in, and the visit lasts for the day. It ends on its own late that night. A visitor gets guest powers in the shared spaces only, and their own family's private life stays private.

## Honest status

Self-hosting is on the way, but it is **not ready**. The code is public, and the install is not finished. If you try to set TinyWeb up today, it will hand you errors. Please do not read anything below as a finished install guide.

Ready-to-go boxes from us are coming soon. A finished box will need no command line at all: you will plug it in and set it up from your phone.

For now, this repo is for developers and the curious. The steps below build the box server from source. They work on a developer machine, and they are not a public install path.

## Developer setup

You need a Rust toolchain. The server is one Cargo project in `rust/`.

```bash
cd rust
cargo build --release
cargo run --release -- --help
```

Useful first steps on a developer machine:

```bash
# Start the box server (HTTPS API on port 8000, gossip on UDP port 9000)
cargo run --release

# On a fresh, empty node only: create the founding member
cargo run --release -- bootstrap-founder --name "Founder"
```

Settings come from `TINYWEB_*` environment variables and the flags shown by `--help`. State lives under `state/` in the working directory. The file [`rust/SETUP_API.md`](rust/SETUP_API.md) describes the setup and enrollment API, and [`rust/DESIGN.md`](rust/DESIGN.md) describes the design.

The script [`install.sh`](install.sh) is an early one-command box installer for developer testing of the install flow. It is not a finished public installer.

Run the tests with:

```bash
cd rust
cargo test
```

## How it stays private

Each person holds their own keys on their own phone. The box checks a signature on every request, so a request counts only when the right key signed it. Messages travel encrypted, and boxes relay encrypted traffic that they cannot read. A small relay program in this repo can keep a family talking when its box is down, and it holds no reading keys, so it cannot read what it carries either.

## Old prototype

TinyWeb began as a C prototype. That code is retired. The Rust program above is the current product, and this repo still carries some files from the C era. They are leftovers, not part of the build.

## License

MIT. See [`rust/Cargo.toml`](rust/Cargo.toml).
