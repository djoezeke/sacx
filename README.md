# P2P Terminal Chat — basic MVP

Four-crate Cargo workspace: `chat-crypto` (fixed-size authenticated frames), `chat-storage` (repository API prototype), `chat-net` (Tokio TCP sessions), and `chat-tui` (Ratatui terminal client).

## Run
Install Rust stable, then:

```sh
cargo test --workspace
cargo run -p chat-tui -- --bind 127.0.0.1:9000
```

Open a second terminal with a different port, e.g. `cargo run -p chat-tui -- --bind 127.0.0.1:9001`, then enter `/connect 127.0.0.1:9000` in the second terminal. Type messages. `/burn` toggles the ephemeral frame type, `/wipe` clears the current view, and `/quit` exits.

## Important security status
This is a **basic functional scaffold, not production-ready encrypted messaging**. The network currently uses a hard-coded development key shared by every instance. There is no on-wire identity-authenticated handshake, so it is vulnerable to impersonation and must not be used for confidential messages or exposed to untrusted networks. The storage crate is an in-memory repository, not SQLCipher persistence. Identity-at-rest encryption, Argon2id, Ed25519/X25519 handshake negotiation, replay-protected bidirectional session key setup, cover traffic, `/verify`, and 30-second burn expiry are not implemented yet. The framing primitive itself uses ChaCha20-Poly1305, 1024-byte frames, sequence checks, and zeroizes its plaintext working buffer.

The intended deployment model is direct TCP over a trusted private overlay such as WireGuard or Tailscale. Do not treat the overlay as a replacement for authenticated end-to-end key establishment.
