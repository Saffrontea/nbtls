// SPDX-License-Identifier: BSD-2-Clause
//! FFI to libzt_model.a: the nbtls C ABI (nbtls.h) and the double's control API.
#![allow(non_upper_case_globals)]
use libc::{c_char, c_int, c_ulong, c_void, size_t};

#[repr(C)]
pub struct nbtls_session {
    _opaque: [u8; 0],
}

pub const NBTLS_OK: c_int = 0;
pub const NBTLS_WANT_READ: c_int = 1;
pub const NBTLS_WANT_WRITE: c_int = 2;
pub const NBTLS_WANT_EITHER: c_int = 7;
pub const NBTLS_EOF: c_int = 3;
pub const NBTLS_TRUNCATED: c_int = 4;
pub const NBTLS_ERROR: c_int = 5;
pub const NBTLS_MISUSE: c_int = 6;
pub const NBTLS_ROLE_SERVER: c_int = 0;
pub const NBTLS_ROLE_CLIENT: c_int = 1;
pub const NBTLS_ERROR_MAX: u32 = 256;
pub const NBTLS_F_KTLS: u32 = 1;
pub const NBTLS_F_KTLS_TLS12: u32 = 2;

pub const K_HANDSHAKE: c_int = 0;
pub const K_READ: c_int = 1;
pub const K_WRITE: c_int = 2;
pub const K_SHUTDOWN: c_int = 3;

extern "C" {
    pub fn nbtls_abi_version() -> u32;
    pub fn nbtls_features() -> u32;
    pub fn nbtls_new(ssl: *mut c_void, fd: c_int, role: c_int, flags: u32) -> *mut nbtls_session;
    pub fn nbtls_free(s: *mut nbtls_session);
    pub fn nbtls_handshake(s: *mut nbtls_session) -> c_int;
    pub fn nbtls_read(
        s: *mut nbtls_session,
        buf: *mut u8,
        len: size_t,
        out_n: *mut size_t,
    ) -> c_int;
    pub fn nbtls_write(
        s: *mut nbtls_session,
        buf: *const u8,
        len: size_t,
        out_n: *mut size_t,
    ) -> c_int;
    pub fn nbtls_shutdown(s: *mut nbtls_session) -> c_int;
    pub fn nbtls_ktls(s: *const nbtls_session) -> u32;
    pub fn nbtls_last_error(s: *const nbtls_session, buf: *mut c_char, len: size_t) -> size_t;
    pub fn nbtls_last_errno(s: *const nbtls_session) -> c_int;

    pub fn nbtls_model_reset();
    pub fn nbtls_model_push(
        kind: c_int,
        ret: c_int,
        n: size_t,
        ssl_error: c_int,
        errno_v: c_int,
        err: c_ulong,
        reason: c_int,
    );
    pub fn nbtls_model_set_errq(e: c_ulong);
    pub fn nbtls_model_calls(kind: c_int) -> size_t;
    pub fn nbtls_model_pending(kind: c_int) -> size_t;
    pub fn nbtls_model_unexpected() -> size_t;
    pub fn nbtls_model_dirty_io() -> size_t;
    pub fn nbtls_model_oversize() -> size_t;
    pub fn nbtls_model_errq() -> c_ulong;
    pub fn nbtls_model_last_write_len() -> size_t;
    pub fn nbtls_model_refs() -> isize;
    pub fn nbtls_model_prepared() -> size_t;
    pub fn nbtls_model_set_has_bio(v: c_int);
    pub fn nbtls_model_set_fd_valid(v: c_int);
    pub fn nbtls_model_set_up_ref_ret(v: c_int);
    pub fn nbtls_model_set_set_fd_ret(v: c_int);
    pub fn nbtls_model_opt_ktls() -> c_int;
    pub fn nbtls_model_opt_no_reneg() -> c_int;
    pub fn nbtls_model_has_msg_cb() -> c_int;
    pub fn nbtls_model_set_tls13(v: c_int);
    pub fn nbtls_model_deliver(content_type: c_int, first_byte: u8, write_p: c_int);
    pub fn nbtls_model_set_reenter(cb: Option<extern "C" fn()>);
    pub fn nbtls_model_set_ktls(tx: c_int, rx: c_int);
    pub fn nbtls_model_wbio_installs() -> size_t;
    pub fn nbtls_model_wbio_attached() -> c_int;
    pub fn nbtls_model_wbio_write(len: size_t, state: c_int) -> c_int;
    pub fn nbtls_model_set_group(v: c_int);
    pub fn nbtls_group(s: *const nbtls_session) -> u16;
    pub fn nbtls_group_name(id: u16) -> *const c_char;
    pub fn nbtls_model_set_fd_room(n: size_t);
    pub fn nbtls_model_fd_out() -> u64;
    pub fn nbtls_model_wbio_fed() -> u64;
    pub fn nbtls_model_fd_mismatch() -> u64;
    pub fn nbtls_sys_errno_get() -> c_int;

    pub static NBTLS_SYS_SSL_ERROR_SSL: c_int;
    pub static NBTLS_SYS_SSL_ERROR_WANT_READ: c_int;
    pub static NBTLS_SYS_SSL_ERROR_WANT_WRITE: c_int;
    pub static NBTLS_SYS_SSL_ERROR_SYSCALL: c_int;
    pub static NBTLS_SYS_SSL_ERROR_ZERO_RETURN: c_int;
    pub static NBTLS_SYS_SSL_R_UNEXPECTED_EOF_WHILE_READING: c_int;
    pub static NBTLS_SYS_EAGAIN: c_int;
    pub static NBTLS_SYS_EINTR: c_int;
    pub static NBTLS_SYS_ECONNRESET: c_int;
    pub static NBTLS_SYS_EPIPE: c_int;
    pub static NBTLS_SYS_ENOBUFS: c_int;
    pub static NBTLS_SYS_TLSEXT_NID_UNKNOWN: c_int;
    pub static NBTLS_SYS_NID_X25519: c_int;
    pub static NBTLS_SYS_NID_X448: c_int;
    pub static NBTLS_SYS_NID_X9_62_prime256v1: c_int;
    pub static NBTLS_SYS_NID_secp384r1: c_int;
    pub static NBTLS_SYS_NID_secp521r1: c_int;
    pub static NBTLS_SYS_NID_ffdhe2048: c_int;
    pub static NBTLS_SYS_NID_ffdhe3072: c_int;
    pub static NBTLS_SYS_NID_ffdhe4096: c_int;
    pub static NBTLS_SYS_NID_ffdhe6144: c_int;
    pub static NBTLS_SYS_NID_ffdhe8192: c_int;
    pub static NBTLS_SYS_NID_brainpoolP256r1: c_int;
    pub static NBTLS_SYS_NID_brainpoolP384r1: c_int;
    pub static NBTLS_SYS_NID_brainpoolP512r1: c_int;
    pub static NBTLS_SYS_NID_brainpoolP256r1tls13: c_int;
    pub static NBTLS_SYS_NID_brainpoolP384r1tls13: c_int;
    pub static NBTLS_SYS_NID_brainpoolP512r1tls13: c_int;
    pub static NBTLS_SYS_TLS_ST_CW_CERT: c_int;
    pub static NBTLS_SYS_TLS_ST_CW_COMP_CERT: c_int;
    pub static NBTLS_SYS_TLS_ST_CW_CERT_VRFY: c_int;
    pub static NBTLS_SYS_TLS_ST_CW_FINISHED: c_int;
}
