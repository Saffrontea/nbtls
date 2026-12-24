# nbtls-quinn

quinn crypto provider on [nbtls](../nbtls): OpenSSL (≥ 3.5, third-party QUIC TLS API) does the TLS 1.3 handshake,
nbtls the key schedule and packet protection. Glue only: it implements quinn-proto's `crypto` traits on top of
`nbtls::quic` (nbtls-rs, feature `quic`) and holds no secret — keys stay inside the nbtls qsession and are named
by id; Initial keys come from nbtls's standalone Initial functions (derived from the DCID, which is on the wire).

```rust
let server = nbtls_quinn::server_config(server_ctx)?;            // openssl SslContext, configured as usual
let ep = quinn::Endpoint::new(nbtls_quinn::endpoint_config(), Some(server), socket, runtime)?;
```

- QUIC v1, no 0-RTT. ALPN, verification, groups (ML-KEM hybrids) come from your `SslContext`; the client sets SNI
  and, unless `ClientConfig::without_hostname_verification`, checks the certificate against the server name.
- `handshake_data()` is `nbtls_quinn::HandshakeData { protocol, server_name }`; `peer_identity()` is the DER chain
  (`Vec<Vec<u8>>`, leaf first); `export_keying_material` is OpenSSL's exporter.
- Stateless-reset HMAC and address-validation tokens also use OpenSSL (HMAC-SHA256, AES-256-GCM as quinn's ring
  provider does), so quinn needs neither ring nor aws-lc (`quinn` with `default-features = false`).
- A server gets its 1-RTT read key only with the client's Finished (OpenSSL), so it moves to 1-RTT then: no 0.5-RTT
  data.

## Tests

`cargo test`: quinn over UDP on localhost, nbtls ↔ nbtls and nbtls ↔ quinn's own rustls provider (an independent
implementation; test builds only) in both roles, 1 MiB echo with forced key updates, Retry (each side checks the
other's integrity tag), ALPN, peer identity, exporters on both sides equal, wrong hostname refused. Mutation check:
skipping the key update in `next_1rtt_keys` passes nbtls ↔ nbtls but fails against rustls; a zero Retry tag fails.

## License

MIT, see [LICENSE](LICENSE).
