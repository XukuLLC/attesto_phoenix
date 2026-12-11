# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**. Do not open a public
issue, pull request, or discussion for a suspected security problem.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/XukuLLC/attesto_phoenix/security/advisories/new

(From the repository's **Security** tab, choose **Report a vulnerability**.)

Reports are acknowledged as quickly as possible, and you will be kept informed
while the issue is investigated and a fix is prepared. Please allow a
reasonable period for a fix to ship before any public disclosure.

For coordinated disclosure and CVE assignment across the Erlang/Elixir
ecosystem, you may also contact the Erlang Ecosystem Foundation's CNA at
cna@erlef.org.

## Supported Versions

Security fixes are applied to the latest release on
[Hex](https://hex.pm/packages/attesto_phoenix). Please upgrade to the latest version before
reporting an issue.

## Runtime floor

Every outbound TLS connection this package makes, or that a host makes on its
behalf (JWKS and discovery fetches, Client ID Metadata Documents and logo
prefetch, back-channel logout delivery, CIBA ping), rides Erlang/OTP `ssl`, as
does TLS client-certificate verification on a Phoenix endpoint serving mTLS.
Earlier 2026 OTP advisories let a TLS client skip server authentication:
CVE-2026-55953 (TLS 1.2 and DTLS client accepts an unoffered anonymous cipher
suite; fixed in OTP 27.3.4.15, 28.5.0.4, 29.0.4) and CVE-2026-89422 (TLS 1.3
client skips server authentication on an unsolicited `pre_shared_key`
extension; fixed in OTP 27.3.4.18, 28.5.0.7, 29.1.1). Five December 2026
advisories are fixed in OTP 27.3.4.21, 28.5.0.10, and 29.2: CVE-2026-129343 /
GHSA-c27v-55x7-wfvf (`public_key` `pkix_path_validation` computes permitted
name-constraint subtree intersections wrongly, permitting a leaf dNSName, URI,
or rfc822Name disallowed by a subordinate CA, affecting every caller of
`:public_key.pkix_path_validation` including OTP `ssl` server and
client-certificate verification), CVE-2026-130425 / GHSA-89j7-9chq-5cc9
(`public_key` takes a certificate, CRL, or OCSP signature algorithm from the
unsigned outer `signatureAlgorithm` field without comparing it with the signed
field or issuer key for EdDSA, ML-DSA, and SLH-DSA issuers), CVE-2026-123639 /
GHSA-2h93-86rm-vw2c (`ssl` performs quadratic signature verification over
unordered or extra peer certificates before a trust decision on outbound TLS
clients and endpoints requesting client certificates), CVE-2026-128875 /
GHSA-2vvw-vjfq-f59r (heap buffer overflow in `inet_drv` TCP packet parsing with
`{read_ahead, false}` and `asn1`/`line`/`http` packet modes), and
CVE-2026-133565 / GHSA-jg9p-6p65-g6mj (`{packet, 4}` length wrap exposing VM
memory when `packet_size` is near `UINT_MAX`). Run this package on OTP
27.3.4.21, 28.5.0.10, or 29.2 or later, which also carry the October 2026 `ssl`
and `inets` fixes. OTP 26 has received no security patches since OTP 29.0
shipped and has no fix for CVE-2026-128875.

## Post-quantum deployment posture

For new deployments, prefer a fully patched OTP 29 runtime linked to OpenSSL
3.5 or later and RFC 10024 hybrid TLS on both the Phoenix endpoint and outbound
clients. Registered ML-DSA and RFC 9881 handling are inherited from `attesto`
and require explicit policy; they are not part of the FAPI 2.0 allowlist.
Existing encrypted JOSE and OID4VC flows remain on their standardized classical
algorithms. See the core
[post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md).
