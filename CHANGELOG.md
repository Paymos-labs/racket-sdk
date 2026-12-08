# Changelog

All notable changes to `paymos-sdk` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## 1.0.0 - 2026-12-08

### Added

- Initial release of the official Paymos Racket SDK (`paymos-sdk`) targeting the Racket Package Catalog (`pkgs.racket-lang.org`).
- Pure-Racket RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and full-length constant-time byte comparison (`private/hmac.rkt`) with zero external dependencies beyond Racket `base`.
- Canonical Merchant API request signing (`signing.rkt`) with `X-Request-Timestamp`, `Authorization: HMAC-SHA256 <api-key>:<signature>`, empty-body `body_hash = ""`, RFC 3986 percent-encoding, sorted query canonicalization, path traversal guards, and HTTPS-only anti-SSRF base URL validation.
- Fail-closed `X-Webhook-Signature` verification (`webhook.rkt`) over exact raw `bytes?` payloads prior to UTF-8/JSON decoding, supporting dual-`v1` headers and multi-secret rotation lists, strict integer timestamps, bounded replay/future-skew tolerance, and strict JSON envelope validation (`parse-verified-webhook`).
- Hardened Merchant API client (`client.rkt`) with opaque secret-redacting `paymos-client` struct, verified TLS (`ssl-secure-client-context`), zero auto-redirects, custodian-enforced timeouts, bounded response reads, RFC 9457 Problem Details error decoding (`exn:fail:paymos`), contract-compliant retries, cursor pagination, and full `/v1/*` endpoint coverage (invoices, payment channels, payment channel deposits, refunds, withdrawals, balances, and server time).
- Full Scribble reference manual (`scribblings/paymos-sdk.scrbl`) and RackUnit conformance test suite (`tests/paymos-sdk-test.rkt`) pinning RFC 4231 vectors, all 4 canonical Paymos contract vectors, and TON webhook fixtures.
