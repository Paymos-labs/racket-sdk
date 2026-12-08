# paymos-sdk

Official Racket SDK for the [Paymos](https://paymos.io) custodial crypto payment processor Merchant API (`/v1/*`) and fail-closed HMAC-SHA256 webhook verifier.

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), settling into a unified double-entry merchant balance per asset. Standard incoming processing fee is **1.0%** (**0.3%** Enterprise on request), with no Paymos withdrawal commission and subsidised payout network fees.

- Website: [paymos.io](https://paymos.io)
- Overview Docs: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhooks Docs: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Server SDKs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Supported Currencies & Networks: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing)
- Video Walkthrough: [Paymos Integration Guide (YouTube)](https://www.youtube.com/watch?v=aHQfHszuRBo)
- Scribble Docs: [docs.racket-lang.org/paymos-sdk/](https://docs.racket-lang.org/paymos-sdk/)
- Repository: [github.com/Paymos-labs/racket-sdk](https://github.com/Paymos-labs/racket-sdk)

## Highlights

- **Zero External Dependencies (`deps = '("base")`)**: Pure-Racket RFC 6234 SHA-256 and RFC 2104 HMAC-SHA256 (`paymos-sdk/private/hmac`) with built-in `net/http-client`, `openssl`, and `json` — zero external packages or FFI/OpenSSL build issues on the Racket Package Catalog.
- **Single Canonical API Origin**: Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) keys target `https://api.paymos.io`.
- **Canonical Request Signing (`signing.rkt`)**: Signs every request with `X-Request-Timestamp` and `Authorization: HMAC-SHA256 <api-key>:<base64-sig>`, strict empty-body `body_hash = ""`, RFC 3986 percent-encoding, sorted query canonicalization, and path traversal checks.
- **Fail-Closed Webhook Verification (`webhook.rkt`)**: Verifies `X-Webhook-Signature: t=<unix>,v1=<hex>` over the exact raw `bytes?` body BEFORE UTF-8 or JSON decoding, enforces strict integer timestamps and bounded replay/future-skew tolerance (default `300s`), uses constant-time byte comparison (`constant-time-bytes=?`), and supports dual-secret rotation (both multiple `v1=` header values and a list of secrets).
- **Hardened HTTPS Client (`client.rkt`)**:
  - Opaque `paymos-client` struct with `gen:custom-write` printer that redacts `api-secret` in `~a`, `~v`, `~s`, and exception messages.
  - Strict anti-SSRF HTTPS-only `validate-base-url` rejecting cleartext HTTP, userinfo, queries, fragments, non-root paths, IP literals, and internal hostnames.
  - Verified TLS (`ssl-secure-client-context`), zero automatic redirects, custodian-enforced timeouts, bounded response reads (10 MiB default), RFC 9457 Problem Details error decoding (`exn:fail:paymos`), and contract-compliant retries (`GET`/`HEAD`/`OPTIONS` on `5xx`/transport errors; `+POST` on `429` honoring `Retry-After`).

## Installation

Install from the official Racket Package Catalog (`pkgs.racket-lang.org`):

```bash
raco pkg install paymos-sdk
```

Or install directly from source:

```bash
raco pkg install --auto --batch --link --name paymos-sdk .
```

## Quick Start

### 1. Create Invoices, Payment Channels, Refunds, Withdrawals & Check Balances

```racket
#lang racket/base

(require paymos-sdk)

;; Payment key (pk_test_* for Sandbox, pk_live_* for Production)
(define client
  (make-paymos-client "pk_test_your_key" "sk_test_your_secret"))

;; Create a fiat-priced invoice (omit network so the payer chooses at checkout)
(define invoice
  (paymos-create-invoice
   client
   (hasheq 'project_id "prj_1"
           'amount "47.00"
           'currency "USD"
           'external_order_id "order-1001"
           'products (list (hasheq 'title "Studio Pro"
                                   'description "One-month access"
                                   'quantity 2
                                   'unit_amount "24.50")))))

;; Fetch, list, and cancel invoices
(define fetched (paymos-get-invoice client (hash-ref invoice 'invoice_id)))
(define page (paymos-list-invoices client (hasheq 'limit 50 'status '("paid" "paid_over"))))
(paymos-cancel-invoice client (hash-ref invoice 'invoice_id) "Customer requested cancellation")

;; Permanent payment channel per customer
(define channel
  (paymos-create-payment-channel
   client
   (hasheq 'project_id "prj_1"
           'external_id "customer-42")))

;; Server-calculated refund (mode: "full" or "overpayment")
(define refund
  (paymos-create-refund
   client
   (hasheq 'invoice_id (hash-ref invoice 'invoice_id)
           'mode "full"
           'external_order_id "refund-order-1001")))
```

Use a Payout key (`rk_test_*` or `rk_live_*`) for unified balances (`paymos-get-balances`) and single-recipient payouts (`paymos-create-withdrawal`, `paymos-get-withdrawal`, `paymos-list-withdrawals`).

### 2. Verify Webhooks (`X-Webhook-Signature`)

Always pass the **exact raw request body `bytes?`** before decoding JSON:

```racket
#lang racket/base

(require paymos-sdk)

(define (handle-webhook raw-body sig-header secret-or-secrets)
  (define event
    (parse-verified-webhook raw-body
                            sig-header
                            secret-or-secrets
                            #:tolerance-seconds 300))
  (case (hash-ref event 'event_type)
    [("invoice.paid" "invoice.paid_over")
     (printf "Paid invoice ~a (event ~a)\n"
             (hash-ref (hash-ref event 'data) 'invoice_id)
             (hash-ref event 'event_id))]
    [("payment_channel.deposit.confirmed")
     (printf "Channel deposit confirmed: ~a\n" (hash-ref event 'event_id))]
    [("withdrawal.completed")
     (printf "Withdrawal/refund completed: ~a\n" (hash-ref event 'event_id))]))
```

## Supported Assets & Networks

| Network | USDT | USDC | USD1 | DAI | XAUT | Withdrawals |
|---|---:|---:|---:|---:|---:|---|
| Tron (`TRC20`) | Yes | — | — | — | — | Yes |
| Ethereum (`ERC20`) | Yes | Yes | Yes | Yes | Yes | Yes |
| BSC (`BEP20`) | Yes | Yes | — | — | — | Yes |
| Polygon (`POLYGON`) | Yes | Yes | — | — | — | Yes |
| Arbitrum (`ARBITRUM`) | Yes | Yes | — | — | — | Yes |
| Optimism (`OPTIMISM`) | Yes | Yes | — | — | — | Yes |
| Base (`BASE`) | — | Yes | — | — | — | Yes |
| TON (`TON`) | Yes | — | — | — | — | Yes |
| Avalanche (`AVAX`) | Yes | Yes | — | — | — | Yes |
| Solana (`SOL`) | Yes | Yes | Yes | — | — | Yes |
| NEAR (`NEAR`) | Yes | Yes | — | — | — | Deposit-only |
| Plasma (`PLASMA`) | Yes | — | — | — | — | Yes |
| Sui (`SUI`) | — | Yes | — | — | — | Deposit-only |

`USDT`, `USDC`, `USD1`, and `DAI` are stablecoins; `XAUT` is a gold-backed asset.

## Building, Testing & Documentation

```bash
raco pkg install --auto --batch --link --name paymos-sdk .
raco setup --check-pkg-deps --unused-pkg-deps --fail-fast paymos-sdk
raco test -x tests/paymos-sdk-test.rkt
raco scribble --html --dest build-docs scribblings/paymos-sdk.scrbl
```

## License

MIT — Copyright (c) 2026 Paymos Labs
