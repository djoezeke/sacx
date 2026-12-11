# sacx

Server-free, end-to-end encrypted, peer-to-peer chat for the terminal. Two people
connect directly over TCP, prove who they are to each other, and talk. There is no
server, no account and no cloud: keys and history live in an encrypted vault on
your own machine.

```
╭ ✻ sacx v0.1.0 ─────────────────────────────────────────────────────────────╮
│ listening on 127.0.0.1:9001                                                │
│ ● kofi  safety 722501-859446  ✓ verified  127.0.0.1:9000                   │
╰────────────────────────────────────────────────────────────────────────────╯
  ⎿ Secure session with 127.0.0.1:9000. Safety code 722501-859446.
  ⎿ This is your verified contact 'kofi'.

  ❯ You hello kofi

  ● kofi hi! this one will not be kept
  ◆ kofi [BURN 24s] psst

╭────────────────────────────────────────────────────────────────────────────╮
│ ❯ /ve                                                                      │
╰────────────────────────────────────────────────────────────────────────────╯
    /verify <alias>  Mark this peer's key as verified under a nickname
```

The interface follows the Claude CLI: a rounded banner, a transcript led by glyphs
instead of boxes, a rounded prompt, and slash-command suggestions underneath.
It sets no background colour, so your terminal theme shows through, and it honours
`NO_COLOR`.

## Quickstart (two terminals, one machine)

You need Rust 1.89 or newer (`rustup update`), a C compiler, `perl` and `make`
(see [Building](#building)).

Each instance needs **its own data directory**, because the data directory holds
the identity. Two instances sharing one identity refuse to talk to each other.

```sh
# terminal 1
cargo run -p chat-tui -- --bind 127.0.0.1:9000 --data-dir /tmp/sacx-a

# terminal 2
cargo run -p chat-tui -- --bind 127.0.0.1:9001 --data-dir /tmp/sacx-b
```

Each asks for a passphrase on first start (at least 8 characters, asked twice) and
creates an identity. On later starts it asks for the same passphrase to unlock it.
It cannot be recovered if forgotten.

In terminal 2:

```
/connect 127.0.0.1:9000
```

Both screens show the same **safety code**. Compare it over a channel you trust
(a call, in person). If it matches, run `/verify <name>` on each side. From then
on that person is a verified contact and the header shows `✓ verified`.

Type a message and press Enter. `/burn` switches to ephemeral messages.

## Using it over the internet (WireGuard or Tailscale)

sacx authenticates and encrypts the conversation itself, but it does not hide
*who is talking to whom*: the peer's IP address is visible to the network. For
anything beyond a LAN, put both machines on a private overlay and bind to it.

1. Join both machines to the same Tailscale tailnet, or set up a WireGuard tunnel.
2. Find each machine's overlay IP (`tailscale ip -4`, or the `Address` in your
   WireGuard config), for example `100.64.0.1` and `100.64.0.2`.
3. Listen on the overlay address only:
   ```sh
   p2p-chat --bind 100.64.0.1:7777      # on the first machine
   ```
4. Dial the other machine's overlay IP:
   ```
   /connect 100.64.0.1:7777             # typed on the second machine
   ```

`/connect` takes an IP address, not a hostname; resolve MagicDNS names first.
Avoid `--bind 0.0.0.0:...` unless a firewall limits who can reach the port. The
app warns when you do it.

The overlay is a second layer. Do not skip the safety-code check on the grounds
that the tunnel is already private.

## Commands

| Command | What it does |
| --- | --- |
| `/connect <ip:port>` | Dial a peer and start an authenticated, encrypted session. |
| `/verify <alias>` | Mark the connected peer's key as verified under a nickname, stored in the vault. Warns if the nickname already belongs to a different key. |
| `/burn` | Toggle ephemeral mode. Burn messages are never written to disk and are removed from the screen and the app's memory 30 seconds after they appear, on both sides. They are also left out of input recall. |
| `/wipe` | Delete every saved message from the vault and clear the screen. Contacts are kept. |
| `/disconnect` | End the session, or cancel a dial in progress. |
| `/fingerprint` | Show the full 256-bit key fingerprints, for high-assurance comparison. |
| `/help` | List commands and shortcuts. |
| `/quit` or `Esc` | Shut down cleanly and restore the terminal. |

Start a message with `//` to send text that begins with a slash. Anything else
that starts with `/` is treated as a mistyped command, never sent to your peer.

**Autocomplete.** Typing `/` opens the command list under the prompt. It narrows
as you type and forgives a skipped letter (`/cnt` finds `/connect`).
`Tab` completes the highlighted entry, `↑`/`↓` move the highlight, `Enter`
completes and runs it when it is ready to run, and `Esc` closes the list. After
`/connect ` it offers addresses you dialled earlier in this run (kept in memory
only). `/wipe` is never run by `Enter` on a partial name, and the forgiving
match never offers it: only typing its real beginning (`/w`, `/wi`) does, and
then a second `Enter` runs it.

| Key | Action |
| --- | --- |
| `Enter` | Send, or run the highlighted command |
| `Tab` / `Shift-Tab` | Complete / move the highlight back |
| `↑` / `↓` | Move the highlight, or recall earlier input from an empty line |
| `PgUp` / `PgDn` | Scroll the chat |
| `Ctrl-U` / `Ctrl-W` | Clear the line / delete a word |
| `Ctrl-C` | Clear the line, then quit |
| `Esc` | Close suggestions, then quit |

Recall never includes burn messages or `/wipe`.

## Building

```sh
cargo build --release -p chat-tui     # produces target/release/p2p-chat
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The vault uses SQLCipher, which needs OpenSSL's `libcrypto`. By default the build
compiles OpenSSL from source, so it needs a C compiler, `make` and `perl` (on
Windows, [Strawberry Perl](https://strawberryperl.com) plus the MSVC build tools).
If you would rather link OpenSSL that is already installed:

```sh
cargo build --release -p chat-tui --no-default-features
```

By default state lives in the platform data directory under `sacx`
(`~/.local/share/sacx`, `~/Library/Application Support/sacx`, `%APPDATA%\sacx`).
Override it with `--data-dir` or `SACX_DATA_DIR`. It holds two files:
`identity.key` and `vault.db`.

## Workspace layout

```
crates/
├─ chat-crypto    keys, handshake, framing, safety numbers. No I/O beyond the key file.
├─ chat-storage   SQLCipher vault: messages and contacts, nothing else.
├─ chat-net       TCP listener and dialer, session tasks, cover traffic.
└─ chat-tui       the p2p-chat binary: CLI, passphrase prompt, ratatui interface.
```

`chat-crypto` has no UI or database dependency. `chat-net` depends only on
`chat-crypto` and talks to the application through typed channels (`NetCommand` in,
`NetEvent` out). Errors are `thiserror` types in the libraries and `anyhow` in the
binary. Library code never calls `unwrap`, `expect` or `panic!` (enforced by lints).

## How it works

**Identity.** Each install has a long-term Ed25519 key. It is stored encrypted:
Argon2id (64 MiB, 3 passes) turns your passphrase into a key for
ChaCha20-Poly1305. The header is authenticated, the file is created with mode
`0600` on Unix, and an existing identity is never overwritten.

**Handshake.** Each side sends its Ed25519 public key and a fresh X25519 key. Each
then signs a transcript that contains its role, both ephemeral keys and both
identity keys, and verifies the other's signature before any key is derived.
Binding the role and both identities defeats reflection (talking to yourself) and
identity re-attribution. Traffic keys, one per direction, come from HKDF-SHA256
salted with the whole transcript. A first encrypted frame in each direction
confirms both sides derived the same keys before the session is announced.

**Frames.** Every frame on the wire is exactly 1024 bytes:

```
seq[8] | ChaCha20-Poly1305( type[1] | len[2] | UTF-8 payload | zero padding ) | tag[16]
```

The nonce is four zero bytes plus the big-endian sequence number. The receiver
accepts only the next expected sequence number, so a replayed, reordered, dropped
or forged frame ends the session. Frame types: `0x00` cover, `0x01` saved chat,
`0x02` burn. The longest message is 997 bytes of UTF-8.

**Cover traffic.** While connected, a dummy frame goes out every 5 to 15 seconds
on a schedule that does not depend on what you type.

**Storage.** Messages are `(id, peer_fingerprint, sender, body)` and contacts are
`(fingerprint, alias, verified)`. There are no timestamps, addresses or logs. The
vault key is derived from your identity secret, so the vault opens only after the
identity has been unlocked. Deletes are overwritten (`secure_delete`) and `/wipe`
compacts the file.

**Safety number.** `XXXXXX-XXXXXX`, derived with BLAKE3 from the two sorted
identity keys, the same on both sides.

## Threat model

**What sacx is built to resist**

- A passive observer of the network learns no message content, and sees only
  1024-byte frames, so message length is hidden.
- An active attacker who tampers with, replays, reorders or injects traffic is
  detected, and the session is dropped.
- A man-in-the-middle who substitutes their own keys is caught **if you compare
  safety codes** (or fingerprints). The code differs on the two ends.
- Forward secrecy for the network: keys come from per-session ephemeral keys, so
  recording traffic and stealing an identity key later does not decrypt it.
- A stolen disk or backup shows only an encrypted identity and an encrypted vault.
- A hostile peer cannot inject terminal escape sequences or bidirectional text
  tricks: control characters, direction overrides and invisible characters are
  replaced by a visible `�`, and stacked combining marks are capped.
- Secrets (passphrase, keys, plaintext frame buffers, message bodies, the input
  line) are zeroed when dropped, and memory the editor grows into is never
  reallocated and left behind. The copies that the screen is drawn from, and
  the terminal's own memory, are outside that: see the next list.

**What it does not protect against**

- **Unverified first contact.** Until you compare the safety code and `/verify`, a
  man-in-the-middle at connection time cannot be ruled out. The header says
  `✗ unverified` until you do.
- **A short code.** Twelve digits is about 40 bits. An attacker who knows both
  public keys in advance can search for look-alike keys that produce the same
  code on both ends; measured, that takes about a minute of CPU on a small VM.
  Anyone who can reach your port learns your public key (see below), so do not
  treat the code as proof against a determined attacker. When it matters,
  compare the full fingerprints (`/fingerprint`), which cannot be ground.
- **Who may connect.** There is no allow-list and no accept prompt. Anyone who
  can reach the port can complete a handshake with a throwaway key and becomes
  the session, if the slot is free. A stranger can therefore occupy the one slot
  and keep legitimate peers out for as long as they stay connected; the header
  says `✗ unverified` for them. Bind to a private overlay address, or firewall
  the port, to decide who can reach it. If someone connects while you are
  half-way through typing a line, the line is cleared so it cannot go to them.
  Messages from a connected peer are saved to the vault, verified or not.
- **A scan reveals your public key.** The listener answers any well-formed
  hello with its identity key and a signature. The key is not secret, but a
  scanner can use it to recognise your node across IP addresses.
- **Floods.** A peer that sends more than 100 frames at once, or more than 20 a
  second sustained, is disconnected. Connections that never finish a handshake
  can still hold the (eight) handshake slots for up to ten seconds each, and
  turned-away connections are mentioned at most once every ten seconds.
- **Truncation.** There is no authenticated close, so a network attacker who
  cuts the TCP stream looks the same as a peer who closed it.
- **Metadata.** IP addresses and the fact, timing and volume of a conversation are
  visible to the network. Use a VPN overlay, or Tor-style routing, for that.
- **Traffic analysis, only partly.** Cover frames follow their own schedule, so a
  real message is an *extra* frame. That blurs typing patterns but a patient
  observer can still estimate activity.
- **A compromised device.** Malware, a keylogger or someone watching your screen
  defeats everything here. The terminal emulator also holds what it draws, and
  text passes through rendering buffers in this program that are not wiped. The
  alternate screen keeps messages out of scrollback and is blanked on exit.
- **The other person.** A peer can copy, screenshot or log anything you send,
  including burn messages. Burn is a courtesy and a memory-hygiene feature, not
  enforcement.
- **Stored history.** Saved messages sit in the vault until you `/wipe`; they do
  not have forward secrecy. A copy on your peer's side is theirs to delete.
- **Windows file permissions.** The `0600` mode applies on Unix. On Windows the
  key files rely on your profile directory's permissions.

Not audited. Treat it as a careful implementation of a sound design, not as a
vetted messenger.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Tests cover the handshake (including tampered signatures, swapped ephemeral keys,
reflection and low-order keys), directional encryption, replay and reorder
rejection, framing at empty, short and maximum sizes, keyfile encryption and
wrong-passphrase rejection, vault creation, persistence and `/wipe`, a two-node
integration test over real localhost sockets (matching safety codes, two-way
delivery, cover traffic, a replay injected on the wire, a frame flood), and the
interface itself, including the key handling that used to type every character
twice on Windows (terminals there report a key release as well as a press),
sanitising of hostile text, and completion.

The design has had one independent review, by a reviewer who had not written
the code; its findings are fixed or listed under the threat model above.
