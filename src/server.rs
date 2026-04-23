//! The "server" side of the demo.
//!
//! This is the program the server runs on encrypted data. Everything in
//! this file operates on ciphertexts — there is *no* access to the secret
//! `client_key` here, and there is no way for any function in this module
//! to learn a plaintext byte.
//!
//! The high-level API of TFHE-rs uses a thread-local server key (installed
//! once with `tfhe::set_server_key`). That is why these functions don't
//! take a `ServerKey` argument: the server key is already "in the
//! environment" by the time these functions are called. Conceptually, the
//! server is the only party that ever installs that key.

use tfhe::prelude::*;
use tfhe::FheUint8;

/// Homomorphic uppercase of a single encrypted byte.
///
/// Goal (in plaintext, for reference):
///
/// ```ignore
/// fn to_upper(c: u8) -> u8 {
///     if (b'a' <= c) && (c <= b'z') { c - 32 } else { c }
/// }
/// ```
///
/// We can't write that directly on ciphertexts because the `if` condition
/// would have to branch on an *encrypted* boolean. Instead:
///
///   1. `c.ge(b'a')` and `c.le(b'z')` produce *encrypted* booleans
///      (`FheBool`s) by comparing the ciphertext against plaintext bounds.
///   2. The bitwise `&` on two `FheBool`s is itself a homomorphic AND,
///      yielding an encrypted "is lowercase letter" flag.
///   3. `c - 32u8` is a homomorphic subtraction of a plaintext constant
///      from a ciphertext, giving the candidate uppercase ciphertext.
///   4. `is_lower.if_then_else(&upper, c)` is a homomorphic conditional
///      select (a CMUX): it returns `upper` when the encrypted flag is
///      true and `c` otherwise — without ever revealing which branch was
///      taken.
///
/// The returned `FheUint8` decrypts to the uppercase byte under the
/// matching `client_key`.
pub fn fhe_to_upper(c: &FheUint8) -> FheUint8 {
    let ge_a = c.ge(b'a'); // encrypted (c >= 'a')
    let le_z = c.le(b'z'); // encrypted (c <= 'z')
    let is_lower = ge_a & le_z; // encrypted bool
    let upper = c - 32u8; // encrypted (c - 32)
    is_lower.if_then_else(&upper, c)
}

/// Run the homomorphic uppercase transform across a whole encrypted string.
///
/// The server only sees ciphertexts. It never decrypts, never branches on
/// any plaintext value, and never learns the input or output text.
pub fn run(ciphertexts: &[FheUint8]) -> Vec<FheUint8> {
    ciphertexts.iter().map(fhe_to_upper).collect()
}
