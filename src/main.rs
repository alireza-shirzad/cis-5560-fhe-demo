//! Homomorphic ASCII Uppercase Demo (TFHE-rs)
//! ============================================
//!
//! This program is a small teaching demo for a cryptography class.
//! It shows the end-to-end flow of Fully Homomorphic Encryption (FHE):
//!
//!     1. The CLIENT generates a (client_key, server_key) pair.
//!     2. The CLIENT encrypts each character of an ASCII string with its
//!        secret client_key, producing one ciphertext per character.
//!     3. The encrypted characters are handed to the SERVER along with
//!        the server_key. The server has NO access to the client_key,
//!        so it cannot read the plaintext.
//!     4. The SERVER applies the uppercase transformation directly on
//!        the ciphertexts:
//!            if 'a' <= c <= 'z'  ->  c - 32
//!            otherwise           ->  c
//!        It produces fresh ciphertexts as output.
//!     5. The CLIENT decrypts the result with its client_key.
//!
//! The point of the demo: at NO point does the server see the plaintext
//! string, yet it still computes the correct uppercase version of it.
//!
//! Run with:
//!     cargo run --release

// The homomorphic program lives in its own file so it's easy to point at
// in lecture: `src/server.rs` is "the eval function the server runs on
// encrypted data". `src/main.rs` (this file) is just orchestration:
// keygen, encryption, calling the server, decryption, and pretty-printing.
mod server;

use std::time::{Duration, Instant};

use tfhe::prelude::*;
use tfhe::{generate_keys, set_server_key, ClientKey, ConfigBuilder, FheUint8, ServerKey};

// Two short, hardcoded examples. Keep them short — every character is one
// FHE evaluation, and FHE is slow compared to plaintext computation.
const EXAMPLES: &[&str] = &[
    "Hello, Ali! upenn 2026",
    "Fhe is fun :)",
];

// ---------------------------------------------------------------------------
// CLIENT SIDE
// ---------------------------------------------------------------------------

/// Encrypt an ASCII string character-by-character.
///
/// Each ASCII byte becomes one `FheUint8` ciphertext. In a real client/server
/// system, this `Vec<FheUint8>` would be serialized and sent over the wire.
fn client_encrypt(text: &str, client_key: &ClientKey) -> Vec<FheUint8> {
    assert!(text.is_ascii(), "this demo only handles ASCII input");
    text.bytes()
        .map(|b| FheUint8::encrypt(b, client_key))
        .collect()
}

/// Serialize a single ciphertext to bytes and return (total_size, hex_preview).
///
/// This is *not* part of the FHE protocol — we only do it so the demo can
/// show students what the encrypted bytes look like to the server. The
/// server has no key, so all it ever sees is opaque blobs like these.
fn ciphertext_preview(ct: &FheUint8) -> (usize, String) {
    let bytes = bincode::serialize(ct).expect("serialize ciphertext");
    // Skip the first 16 bytes of bincode framing (length prefixes etc.) —
    // those bytes are identical for every ciphertext and would distract
    // from the point. The actual high-entropy ciphertext starts after them.
    const SKIP: usize = 16;
    let hex: String = bytes
        .iter()
        .skip(SKIP)
        .take(24)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");
    (bytes.len(), hex)
}

/// Print a short hex preview of the first few ciphertexts, plus their size,
/// so students can see that the server only ever holds high-entropy blobs.
fn show_what_server_sees(label: &str, ciphertexts: &[FheUint8]) {
    println!("{label}");
    let n_show = ciphertexts.len().min(3);
    for (i, ct) in ciphertexts.iter().take(n_show).enumerate() {
        let (size, hex) = ciphertext_preview(ct);
        println!(
            "  ct[{i:>2}]  {size_kb:>5.1} KB  first 24 bytes: {hex} ...",
            size_kb = size as f64 / 1024.0,
        );
    }
    if ciphertexts.len() > n_show {
        println!(
            "  ...     ({} more ciphertexts, all equally opaque)",
            ciphertexts.len() - n_show
        );
    }
}

/// Decrypt a sequence of `FheUint8` ciphertexts back into a String.
///
/// Only the holder of `client_key` can do this — the server cannot.
fn client_decrypt(ciphertexts: &[FheUint8], client_key: &ClientKey) -> String {
    ciphertexts
        .iter()
        .map(|ct| {
            let byte: u8 = ct.decrypt(client_key);
            byte as char
        })
        .collect()
}

// ---------------------------------------------------------------------------
// ORCHESTRATION
// ---------------------------------------------------------------------------

fn fmt(d: Duration) -> String {
    if d.as_secs() >= 1 {
        format!("{:.2} s", d.as_secs_f64())
    } else {
        format!("{:.0} ms", d.as_secs_f64() * 1000.0)
    }
}

fn run_demo(input: &str, client_key: &ClientKey) {
    println!("\n--------------------------------------------------------");
    println!("Input plaintext : {:?}  ({} chars)", input, input.len());

    // (2) Client encrypts.
    let t0 = Instant::now();
    let encrypted = client_encrypt(input, client_key);
    let t_enc = t0.elapsed();

    // What does the server actually receive? High-entropy blobs.
    // The first byte of the input is 'H' = 0x48, but its ciphertext is
    // tens of kilobytes of noise that the server has no way to invert.
    show_what_server_sees("What the server receives (encrypted input):", &encrypted);

    // (3) Server runs the homomorphic uppercase transform.
    //     Note: we don't pass the server_key explicitly because TFHE-rs's
    //     high-level API uses a thread-local server key set via
    //     `set_server_key`. Conceptually, the server is the only party with
    //     the server key installed.
    let t0 = Instant::now();
    let server_out = server::run(&encrypted);
    let t_eval = t0.elapsed();

    // After the server finishes, its output is *also* opaque. Even after
    // computing on the data, the server has no idea what the result is.
    show_what_server_sees("What the server returns (encrypted output):", &server_out);

    // (4) Client decrypts.
    let t0 = Instant::now();
    let decrypted = client_decrypt(&server_out, client_key);
    let t_dec = t0.elapsed();

    println!("Decrypted output: {:?}", decrypted);
    println!(
        "Timing          : encrypt {} | server eval {} ({} per char) | decrypt {}",
        fmt(t_enc),
        fmt(t_eval),
        fmt(t_eval / input.len() as u32),
        fmt(t_dec),
    );

    // Sanity check: the FHE result must equal the plaintext uppercase.
    let expected: String = input
        .bytes()
        .map(|b| if (b'a'..=b'z').contains(&b) { (b - 32) as char } else { b as char })
        .collect();
    assert_eq!(decrypted, expected, "FHE result disagrees with plaintext uppercase!");
}

fn main() {
    println!("================================================================");
    println!("   Homomorphic ASCII Uppercase Demo  ---  TFHE-rs (Rust)");
    println!("================================================================");

    // (1) Key generation.
    //
    //     The client_key is the SECRET. Only the client should ever hold it.
    //     The server_key is a PUBLIC evaluation key derived from client_key.
    //     The server uses it to perform homomorphic operations on
    //     ciphertexts, but it cannot decrypt anything with it.
    println!("\n[1] Generating FHE keys (this can take a few seconds)...");
    let t0 = Instant::now();
    let config = ConfigBuilder::default().build();
    let (client_key, server_key): (ClientKey, ServerKey) = generate_keys(config);
    println!("    keygen: {}", fmt(t0.elapsed()));

    // Install the server key on this thread. In a deployed system, the
    // server_key would be sent to the server once and installed there;
    // the client never installs it.
    set_server_key(server_key);

    for example in EXAMPLES {
        run_demo(example, &client_key);
    }

    println!("\nDone. The server transformed the strings to uppercase");
    println!("without ever seeing the plaintext.\n");
}
