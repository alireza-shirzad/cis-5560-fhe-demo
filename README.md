# Homomorphic ASCII Uppercase Demo in Rust with TFHE-rs

A small, classroom-friendly demo that converts a string to uppercase
**without the server ever seeing the plaintext**, using
[TFHE-rs](https://github.com/zama-ai/tfhe-rs) — Zama's Rust implementation
of the TFHE fully homomorphic encryption scheme.

## 1. What this demo shows

A client encrypts a short ASCII string. A "server" (just another function in
the same process, for clarity) takes those ciphertexts and computes the
**uppercase** version of the string entirely on encrypted data. The client
then decrypts and prints the result.

At no point does the server hold the secret key, and at no point does it see
any plaintext byte. The server can compute on the data, but it cannot read
the data — that is the core promise of FHE.

## 2. How it works

```text
        ┌─────────────────┐                       ┌─────────────────┐
        │     CLIENT      │                       │     SERVER      │
        │ holds client_key│                       │ holds server_key│
        └────────┬────────┘                       └────────┬────────┘
                 │ 1. generate_keys                        │
                 │   client_key (secret)                   │
                 │   server_key (public eval key) ───────► │
                 │                                         │
                 │ 2. encrypt each ASCII char              │
                 │   "Hello" → [c0, c1, c2, c3, c4]        │
                 │   ─────────────────────────────────────►│
                 │                                         │ 3. for each ci:
                 │                                         │      ge_a  = ci ≥ 'a'
                 │                                         │      le_z  = ci ≤ 'z'
                 │                                         │      flag  = ge_a AND le_z
                 │                                         │      upper = ci - 32
                 │                                         │      out_i = if flag then
                 │                                         │              upper else ci
                 │                                         │
                 │ ◄───────────────────────────────────────│  [o0, o1, o2, o3, o4]
                 │ 4. decrypt with client_key              │
                 │   → "HELLO"                             │
```

All comparisons (`ge`, `le`), the AND, the subtraction, and the conditional
selection (`if_then_else`) are FHE operations on ciphertexts. The server
never branches on a plaintext value, because it has no plaintext value to
branch on.

## 3. Requirements

- A recent **Rust toolchain** (rustc + cargo). 1.91 or newer is required by
  TFHE-rs 1.6. Install via [rustup.rs](https://rustup.rs).
- A normal CPU-only machine. macOS (Apple Silicon or Intel) and Linux work
  out of the box. No GPU, no Docker, no WASM.
- ~1 GB of free disk for the dependency build (TFHE-rs pulls in a fair
  amount of crypto/math code on first compile).

No extra system packages are needed beyond a working C compiler that
`rustc` already expects (Xcode Command Line Tools on macOS, `build-essential`
on Debian/Ubuntu).

## 4. Step-by-step run instructions

```bash
# 1. Get the code (or just cd into this directory if you already have it).
git clone <this-repo-url> fhe-uppercase-demo
cd fhe-uppercase-demo

# 2. Build in RELEASE mode. Always use --release for FHE — debug builds
#    are easily 50–100× slower.
cargo build --release

# 3. Run it.
cargo run --release
```

The first build takes a few minutes because TFHE-rs and its math
dependencies need to be compiled from source. Subsequent builds are
incremental and fast.

## 5. Expected output

You will see something like this (timings depend on your machine — these
are from an Apple Silicon laptop):

```text
================================================================
   Homomorphic ASCII Uppercase Demo  ---  TFHE-rs (Rust)
================================================================

[1] Generating FHE keys (this can take a few seconds)...
    keygen: 557 ms

--------------------------------------------------------
Input plaintext : "Hello, Ali! upenn 2026"  (22 chars)
What the server receives (encrypted input):
  ct[ 0]   64.3 KB  first 24 bytes: bd 91 e4 8b db 33 72 51 4a 09 3b 8e 28 6c 5b 87 49 f4 a8 1b 24 f2 37 81 ...
  ct[ 1]   64.3 KB  first 24 bytes: 9c c2 ef d5 85 04 77 4c e4 ca ad 29 da 2d 3c eb fd 83 d3 67 56 5a 28 cc ...
  ct[ 2]   64.3 KB  first 24 bytes: 47 77 de d8 f0 f2 52 c0 7a ae 40 6f 6b 67 0b fd f5 c3 5d 02 ca dd e3 b7 ...
  ...     (19 more ciphertexts, all equally opaque)
What the server returns (encrypted output):
  ct[ 0]   64.3 KB  first 24 bytes: 00 00 00 00 20 50 77 55 00 00 00 c0 1b ee 1a 64 00 00 00 58 46 67 c4 ba ...
  ct[ 1]   64.3 KB  first 24 bytes: 00 00 00 00 14 51 92 d4 00 00 00 c0 0a 6d 8f c2 00 00 00 38 b2 36 92 b0 ...
  ct[ 2]   64.3 KB  first 24 bytes: 00 00 00 00 0c de e9 5d 00 00 00 40 09 6f d4 8a 00 00 00 e0 7d b0 b5 f0 ...
  ...     (19 more ciphertexts, all equally opaque)
Decrypted output: "HELLO, ALI! UPENN 2026"
Timing          : encrypt 3 ms | server eval 3.63 s (165 ms per char) | decrypt 0 ms

Done. The server transformed the strings to uppercase
without ever seeing the plaintext.
```

The 64 KB-per-character figure is the punchline for students: a single
ASCII byte (`'H'` = `0x48`, one byte of plaintext) becomes ~64 KB of
ciphertext that the server has no way to invert. The hex previews of the
encrypted-input rows are uniformly random; the server-output rows show
the same property after the FHE computation.

## 6. Where to look in the code

The repo is split into two files so you can point at the eval cleanly in
class:

- **[src/server.rs](src/server.rs) — *this is the program the server runs
  on encrypted data.*** It contains exactly two functions:
  - `fhe_to_upper(c)` — the per-character FHE computation: encrypted
    comparisons (`ge`, `le`), encrypted AND, encrypted subtraction, and
    an encrypted conditional select (`if_then_else`).
  - `run(cts)` — applies `fhe_to_upper` to every ciphertext.

  Nothing in this file ever touches the `client_key`. Open this file when
  you want to show students "this is what computing on encrypted data
  actually looks like in code."

- **[src/main.rs](src/main.rs)** — orchestration only: keygen, client
  encryption, calling `server::run`, client decryption, and the
  pretty-printing of sizes/hex/timings. The `client_encrypt`,
  `client_decrypt`, and `show_what_server_sees` helpers live here.

## 7. Notes and limitations

- **ASCII only.** The demo encrypts byte-by-byte as `FheUint8`. Multi-byte
  UTF-8 characters would need separate handling and are intentionally out
  of scope.
- **Short strings recommended.** Each character costs hundreds of
  milliseconds of homomorphic computation on a typical CPU. A 22-character
  string is fine; a 22 KB document would take hours.
- **FHE is much slower than plaintext.** Expect roughly a 10⁶–10⁷×
  slowdown vs. a trivial `to_uppercase()` call. The point of the demo is
  the *security property*, not the speed.
- **Length is not hidden.** The server still learns the string length,
  because it sees one ciphertext per character. Hiding length requires
  padding, which is out of scope here.
- **This is a teaching demo, not a production text-processing system.**
  Real applications of FHE usually amortize the cost over batched or
  high-value computations (e.g. private database queries, ML inference on
  encrypted inputs).

## 8. Troubleshooting

**"error: package `tfhe vX` cannot be built because it requires rustc 1.91 or newer"**
Update your toolchain: `rustup update stable`.

**The build takes forever / appears to hang.**
TFHE-rs and its FFT/NTT math crates take several minutes to compile on a
clean checkout. Watch `cargo build --release -v` for progress. Subsequent
builds are incremental.

**The program runs but feels extremely slow (many seconds per character).**
You probably forgot `--release`. FHE in a debug build is *painfully* slow.
Always use `cargo run --release`.

**"this demo only handles ASCII input" panic.**
The example strings are hardcoded ASCII. If you change the example to
include non-ASCII characters (accents, emoji), the assertion in
`client_encrypt` will fire. Stick to ASCII or extend the demo to encode
UTF-8 bytes.

**Linker error about `cc` / missing C compiler on macOS.**
Install the Xcode Command Line Tools: `xcode-select --install`.

**Build error mentioning `avx512` on Apple Silicon or older x86 CPUs.**
This demo's `Cargo.toml` already disables TFHE-rs's default `avx512`
feature for portability. If you forked the project and re-enabled defaults,
either disable them again or pick a feature set matching your CPU.
