//! The C interface. `include/fsp.h` declares these functions and says
//! what each does. Each states here what it requires of its caller,
//! which is all that makes its unsafe code sound.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_void};

use crate::{Options, Running};

/// `FSP_REQUIRE_TLS` in `fsp.h`.
const REQUIRE_TLS: c_int = 1;
/// `FSP_ANSWER_IPV6` in `fsp.h`.
const ANSWER_IPV6: c_int = 2;
/// `FSP_CARRY_ADDRESSES` in `fsp.h`.
const CARRY_ADDRESSES: c_int = 4;

/// The tunnel, as C holds it.
pub struct FspTunnel(Running);

/// The C callback and its context, moved to the tunnel's thread.
struct Callback {
    out: extern "C" fn(*mut c_void, *const u8, usize),
    context: *mut c_void,
}

// SAFETY: the caller of `fsp_tunnel_start` promises that `out` may be
// called with `context` from another thread.
unsafe impl Send for Callback {}

/// Copies `text` into a C buffer as a string, cut short to fit.
///
/// # Safety
/// `buffer` must be null or valid for writing `len` bytes.
unsafe fn write_str(text: &str, buffer: *mut c_char, len: usize) {
    if buffer.is_null() || len == 0 {
        return;
    }
    let n = text.len().min(len - 1);
    // SAFETY: `n + 1 <= len`, and the caller vouches for `len` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), buffer.cast::<u8>(), n);
        *buffer.add(n) = 0;
    }
}

/// See `fsp.h`.
///
/// # Safety
/// `contact` must be a C string, and `wallet` null or a C string. `out` must be callable from another
/// thread with `context` until `fsp_tunnel_stop` returns. `error` must be
/// null or valid for writing `error_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_tunnel_start(
    contact: *const c_char,
    wallet: *const c_char,
    flags: c_int,
    out: extern "C" fn(*mut c_void, *const u8, usize),
    context: *mut c_void,
    error: *mut c_char,
    error_len: usize,
) -> *mut FspTunnel {
    let started = (|| {
        if contact.is_null() {
            return Err("no contact record".to_owned());
        }
        // SAFETY: not null, and the caller vouches that it is a C string.
        let contact = unsafe { CStr::from_ptr(contact) }
            .to_str()
            .map_err(|_| "that is not a contact record".to_owned())?;
        let wallet = if wallet.is_null() {
            None
        } else {
            // SAFETY: not null, and the caller vouches that it is a C
            // string.
            Some(
                unsafe { CStr::from_ptr(wallet) }
                    .to_str()
                    .map_err(|_| "that is not a wallet".to_owned())?,
            )
        };
        let callback = Callback { out, context };
        let options = Options {
            require_tls: flags & REQUIRE_TLS != 0,
            answer_ipv6: flags & ANSWER_IPV6 != 0,
            carry_addresses: flags & CARRY_ADDRESSES != 0,
        };
        Running::start(contact, wallet, options, move |packet| {
            // Take the whole struct, so that it is the struct, which is
            // `Send`, that moves to the thread, and not its fields.
            let callback = &callback;
            (callback.out)(callback.context, packet.as_ptr(), packet.len());
        })
    })();
    match started {
        Ok(running) => Box::into_raw(Box::new(FspTunnel(running))),
        Err(why) => {
            // SAFETY: the caller vouches for `error` and `error_len`.
            unsafe { write_str(&why, error, error_len) };
            std::ptr::null_mut()
        }
    }
}

/// See `fsp.h`.
///
/// # Safety
/// `tunnel` must be null or a tunnel from `fsp_tunnel_start` that has not
/// been stopped. `packet` must be valid for reading `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_tunnel_packet(
    tunnel: *const FspTunnel,
    packet: *const u8,
    len: usize,
) {
    if tunnel.is_null() || packet.is_null() {
        return;
    }
    // SAFETY: the caller vouches for both.
    unsafe { (*tunnel).0.packet(std::slice::from_raw_parts(packet, len)) }
}

/// See `fsp.h`.
///
/// # Safety
/// `tunnel` must be null or a tunnel that has not been stopped. `buffer`
/// must be null or valid for writing `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_tunnel_status(
    tunnel: *const FspTunnel,
    buffer: *mut c_char,
    len: usize,
) -> usize {
    if tunnel.is_null() {
        return 0;
    }
    // SAFETY: the caller vouches for `tunnel`, and for the buffer.
    unsafe {
        let status = (*tunnel).0.status();
        write_str(&status, buffer, len);
        status.len()
    }
}

/// See `fsp.h`.
///
/// # Safety
/// `tunnel` must be null or a tunnel from `fsp_tunnel_start` that has not
/// been stopped, and must not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_tunnel_stop(tunnel: *mut FspTunnel) {
    if !tunnel.is_null() {
        // SAFETY: it came from `Box::into_raw` and is given up here.
        unsafe { Box::from_raw(tunnel) }.0.stop();
    }
}

/// See `fsp.h`.
///
/// # Safety
/// `contact` must be null or a C string. `buffer` must be null or valid
/// for writing `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_contact_address(
    contact: *const c_char,
    buffer: *mut c_char,
    len: usize,
) -> c_int {
    if contact.is_null() {
        return 0;
    }
    // SAFETY: not null, and the caller vouches that it is a C string.
    let contact = unsafe { CStr::from_ptr(contact) };
    let Some(address) = contact.to_str().ok().and_then(crate::server_address) else {
        return 0;
    };
    // SAFETY: the caller vouches for `buffer` and `len`.
    unsafe { write_str(&address, buffer, len) };
    1
}

/// See `fsp.h`.
///
/// # Safety
/// `wallet` must be null or a C string. `buffer` must be null or valid
/// for writing `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_wallet_standing(
    wallet: *const c_char,
    buffer: *mut c_char,
    len: usize,
) -> usize {
    if wallet.is_null() {
        return 0;
    }
    // SAFETY: not null, and the caller vouches that it is a C string.
    let wallet = unsafe { CStr::from_ptr(wallet) }.to_str().unwrap_or("");
    let standing = crate::wallet_standing(wallet);
    // SAFETY: the caller vouches for `buffer` and `len`.
    unsafe { write_str(&standing, buffer, len) };
    standing.len()
}

/// See `fsp.h`.
///
/// # Safety
/// `wallet` must be null or a C string. `error` must be null or valid
/// for writing `error_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsp_wallet_deposit(
    wallet: *const c_char,
    fund: u64,
    escrow: u64,
    error: *mut c_char,
    error_len: usize,
) -> c_int {
    let done = if wallet.is_null() {
        Err("no wallet".to_owned())
    } else {
        // SAFETY: not null, and the caller vouches that it is a C string.
        let wallet = unsafe { CStr::from_ptr(wallet) }.to_str().unwrap_or("");
        crate::wallet_deposit(wallet, fund, escrow)
    };
    match done {
        Ok(()) => 1,
        Err(why) => {
            // SAFETY: the caller vouches for `error` and `error_len`.
            unsafe { write_str(&why, error, error_len) };
            0
        }
    }
}
