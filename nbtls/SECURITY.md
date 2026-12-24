# Security

nbtls sits on the TLS data path. Please report suspected vulnerabilities privately to the maintainers
(contact to be added before the first release) rather than in a public issue.

When reporting, include the nbtls version (`nbtls_abi_version()` and the release), the OpenSSL version,
the OS/kernel version, whether a KTLS flag was used, and — if possible — a reproduction in the style of
`conformance/tests/`.

Scope notes:
- The contract (CONTRACT.md) is the security boundary: a deviation from it is a bug even if it does not
  look exploitable.
- Behaviour that comes from the platform (e.g. FreeBSD KTLS not supporting rekey, K4; PR 296498, L1) is
  documented as such; reports that sharpen or extend those findings are welcome too.
