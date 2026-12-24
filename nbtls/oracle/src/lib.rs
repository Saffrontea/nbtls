// SPDX-License-Identifier: BSD-2-Clause
//! The oracle: nbtls checked against an implementation that shares no code
//! with OpenSSL — rustls (its own TLS 1.3 state machine, key schedule and QUIC
//! packet protection) on aws-lc crypto (its own ML-KEM and ML-DSA). Every
//! verdict is the oracle's view of the connection (negotiated group, verified
//! peer certificate, bytes and close as received), not nbtls's own report.
//! nbtls is used through its C headers only. Tests live in tests/; see
//! VERIFICATION.md "Oracle".
