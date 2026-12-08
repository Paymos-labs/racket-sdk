#lang scribble/manual

@(require (for-label racket/base
                     racket/contract/base
                     json
                     paymos-sdk))

@title[#:tag "paymos-sdk"]{Paymos SDK for Racket}
@author{Paymos Labs}

@defmodule[paymos-sdk]

Official Racket SDK for the @hyperlink["https://paymos.io"]{Paymos} custodial
crypto payment processor Merchant API (@filepath{/v1/*}) and fail-closed
HMAC-SHA256 webhook verifier.

Paymos accepts @bold{4 stablecoins} (@racket["USDT"], @racket["USDC"],
@racket["USD1"], @racket["DAI"]) and @bold{1 gold-backed asset}
(@racket["XAUT"]) across @bold{13 mainnet deposit networks} and
@bold{11 withdrawal networks} (@racket["NEAR"] and @racket["SUI"] are
deposit-only), settling into a unified double-entry merchant balance per asset.
Standard incoming processing fee is @bold{1.0%} (@bold{0.3%} Enterprise on
request), with no Paymos withdrawal commission and subsidised payout network
fees.

@itemlist[
  @item{@hyperlink["https://paymos.io"]{Paymos Website}}
  @item{@hyperlink["https://paymos.io/docs/overview"]{Paymos Overview Documentation}}
  @item{@hyperlink["https://paymos.io/docs/webhooks"]{Paymos Webhooks Guide}}
  @item{@hyperlink["https://paymos.io/docs/server-sdks"]{Paymos Server SDKs}}
  @item{@hyperlink["https://paymos.io/docs/supported-currencies"]{Supported Currencies & Networks}}
  @item{@hyperlink["https://paymos.io/pricing"]{Paymos Pricing}}
  @item{@hyperlink["https://www.youtube.com/watch?v=aHQfHszuRBo"]{Paymos Integration Walkthrough (YouTube)}}
  @item{@hyperlink["https://github.com/Paymos-labs/racket-sdk"]{Source Repository (GitHub)}}
]

@table-of-contents[]

@section[#:tag "quickstart"]{Quick Start}

Install the package from the official Racket Package Catalog:

@verbatim{raco pkg install paymos-sdk}

Both Sandbox (@racket["pk_test_*"] / @racket["rk_test_*"]) and Production
(@racket["pk_live_*"] / @racket["rk_live_*"]) API credentials use the single
canonical API origin @racket["https://api.paymos.io"].

@subsection{Creating Invoices, Channels, Refunds, and Checking Balances}

@racketblock[
(require paymos-sdk)

(define client
  (make-paymos-client "pk_test_your_key" "sk_test_your_secret"))

(code:comment "Create a fiat-priced invoice (omit network so the payer chooses at checkout)")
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

(code:comment "Fetch an invoice by ID")
(define fetched
  (paymos-get-invoice client (hash-ref invoice 'invoice_id)))

(code:comment "List invoices with canonical sorted query filters")
(define page
  (paymos-list-invoices
   client
   (hasheq 'limit 50
           'status '("paid" "paid_over"))))

(code:comment "Create a permanent payment channel for a customer")
(define channel
  (paymos-create-payment-channel
   client
   (hasheq 'project_id "prj_1"
           'external_id "customer-42")))

(code:comment "Issue a server-calculated full or overpayment refund")
(define refund
  (paymos-create-refund
   client
   (hasheq 'invoice_id (hash-ref invoice 'invoice_id)
           'mode "full"
           'external_order_id "refund-order-1001")))
]

To read unified balances via @racket[paymos-get-balances] or initiate
single-recipient payouts via @racket[paymos-create-withdrawal], initialize
@racket[make-paymos-client] with your Payout API key
(@racket["rk_test_*"] or @racket["rk_live_*"]).

@subsection{Verifying Webhooks Safely}

Always pass the @bold{exact raw request body @racket[bytes?]} to
@racket[verify-webhook-signature] or @racket[parse-verified-webhook]
@bold{before} parsing JSON or normalizing whitespace:

@racketblock[
(require paymos-sdk)

(define (handle-paymos-webhook raw-body sig-header secret-or-secrets)
  (define event
    (parse-verified-webhook raw-body
                            sig-header
                            secret-or-secrets
                            #:tolerance-seconds 300))
  (case (hash-ref event 'event_type)
    [("invoice.paid" "invoice.paid_over")
     (define invoice-id (hash-ref (hash-ref event 'data) 'invoice_id))
     (printf "Credited invoice ~a (event ~a)\n"
             invoice-id
             (hash-ref event 'event_id))]
    [("payment_channel.deposit.confirmed")
     (printf "Channel deposit confirmed (event ~a)\n"
             (hash-ref event 'event_id))]
    [("withdrawal.completed")
     (printf "Withdrawal or refund completed (event ~a)\n"
             (hash-ref event 'event_id))]))
]

@section[#:tag "webhook-security"]{Webhook Security & Secret Rotation}

Paymos signs every webhook delivery using the @racket["X-Webhook-Signature"]
header formatted as @racket["t=<unix>,v1=<hex>"], where @racket["v1"] is the
lowercase 64-character hexadecimal HMAC-SHA256 digest of
@racket["<t>.<raw_body_bytes>"] keyed by your endpoint signing secret
(@racket["whsec_*"]).

@itemlist[
  @item{@bold{Raw-byte verification:} Never parse and re-encode JSON before
        verifying. Both @racket[verify-webhook-signature] and
        @racket[parse-verified-webhook] enforce @racket[bytes?] by contract and
        hash the exact transmitted bytes.}
  @item{@bold{Constant-time comparison:} Signatures are decoded to 32-byte
        digests and compared across full length without short-circuiting,
        evaluating every candidate @racket["v1="] value and every configured
        secret.}
  @item{@bold{Replay and future-skew protection:} Timestamps outside
        @racket[(<= (abs (- now ts)) tolerance-seconds)] (default
        @racket[300] seconds) are rejected. Non-integer or trailing-garbage
        @racket["t="] values are rejected strictly.}
  @item{@bold{Dual-secret rotation:} During a 24-hour rotation window, Paymos
        sends @racket["t=<unix>,v1=<current>,v1=<previous>"]. You can pass
        either a single secret string/bytes or a list
        @racket[(list current-secret previous-secret)] to rotate seamlessly.}
  @item{@bold{Idempotent deduplication:} Webhook delivery is at-least-once.
        Deduplicate on @racket['event_id] inside the verified JSON payload
        (not on unsigned transport headers).}
]

@section[#:tag "supported-assets"]{Supported Assets & Networks}

Paymos supports @bold{5 settlement assets}: @bold{4 stablecoins}
(@racket["USDT"], @racket["USDC"], @racket["USD1"], @racket["DAI"]) and
@bold{1 gold-backed asset} (@racket["XAUT"]). @racket["XAUT"] is a gold-backed
asset, not a stablecoin. Native gas coins are not accepted as invoice payment
assets.

Deposits are accepted across @bold{13 mainnet networks}, and withdrawals are
available on @bold{11 networks} (@racket["NEAR"] and @racket["SUI"] are
deposit-only):

@tabular[#:style 'boxed
         #:sep @hspace[2]
         #:row-properties '(bottom-border ())
         (list
          (list @bold{Network} @bold{USDT} @bold{USDC} @bold{USD1} @bold{DAI} @bold{XAUT} @bold{Withdrawals})
          (list "Tron (TRC20)"       "Yes" "—"   "—"   "—"   "—"   "Yes")
          (list "Ethereum (ERC20)"   "Yes" "Yes" "Yes" "Yes" "Yes" "Yes")
          (list "BSC (BEP20)"        "Yes" "Yes" "—"   "—"   "—"   "Yes")
          (list "Polygon (POLYGON)"  "Yes" "Yes" "—"   "—"   "—"   "Yes")
          (list "Arbitrum (ARBITRUM)" "Yes" "Yes" "—"  "—"   "—"   "Yes")
          (list "Optimism (OPTIMISM)" "Yes" "Yes" "—"  "—"   "—"   "Yes")
          (list "Base (BASE)"        "—"   "Yes" "—"   "—"   "—"   "Yes")
          (list "TON (TON)"          "Yes" "—"   "—"   "—"   "—"   "Yes")
          (list "Avalanche (AVAX)"   "Yes" "Yes" "—"   "—"   "—"   "Yes")
          (list "Solana (SOL)"       "Yes" "Yes" "Yes" "—"   "—"   "Yes")
          (list "NEAR (NEAR)"        "Yes" "Yes" "—"   "—"   "—"   "Deposit-only")
          (list "Plasma (PLASMA)"    "Yes" "—"   "—"   "—"   "—"   "Yes")
          (list "Sui (SUI)"          "—"   "Yes" "—"   "—"   "—"   "Deposit-only"))]

@section[#:tag "client-api"]{Client Construction & Errors}

@defstruct*[(exn:fail:paymos exn:fail)
            ([status (or/c exact-integer? #f)]
             [code (or/c string? #f)]
             [message string?]
             [raw-body (or/c string? #f)])
            #:transparent]{
  Structured exception raised by the Paymos SDK for HTTP API errors (including
  RFC 9457 Problem Details responses), transport/timeout failures, validation
  errors, and failed @racket[parse-verified-webhook] checks.

  Exception fields and formatted messages never contain @tt{api-secret}
  values.
}

@defproc[(paymos-client? [v any/c]) boolean?]{
  Returns @racket[#t] if @racket[v] is a Paymos API client constructed with
  @racket[make-paymos-client], @racket[#f] otherwise.

  Client structs are opaque and define a custom printer that redacts
  @tt{api-secret} across @racket[display], @racket[write], and
  @racket[print].
}

@defproc[(make-paymos-client
          [api-key string?]
          [api-secret string?]
          [#:base-url base-url string? paymos-default-base-url]
          [#:timeout-seconds timeout-seconds exact-positive-integer? 30]
          [#:max-retries max-retries exact-nonnegative-integer? 2]
          [#:base-delay-ms base-delay-ms exact-nonnegative-integer? 150]
          [#:max-response-bytes max-response-bytes exact-positive-integer? (* 10 1024 1024)]
          [#:user-agent user-agent string? "paymos-racket/1.0.0"]
          [#:transport transport (or/c #f (-> (hash/c symbol? any/c) (hash/c symbol? any/c))) #f]
          [#:clock clock (-> exact-positive-integer?) current-seconds]
          [#:sleep-ms sleep-ms (-> exact-nonnegative-integer? any) (lambda (ms) (sleep (/ ms 1000.0)))])
         paymos-client?]{
  Constructs a validated, immutable Paymos Merchant API client.

  @racket[base-url] is strictly validated with @racket[validate-base-url]
  (HTTPS-only public DNS origin, rejecting cleartext HTTP, userinfo, queries,
  fragments, non-root paths, IP literals, and internal hostnames).

  The default transport uses verified TLS via Racket's built-in
  @tt{net/http-client} with zero automatic redirects, custodian-enforced
  timeouts, and bounded response reads up to @racket[max-response-bytes].
  Supplying @racket[#:transport] allows deterministic offline unit testing
  without live network calls.
}

@defproc[(paymos-client-base-url [client paymos-client?]) string?]{
  Returns the normalized HTTPS base URL configured on @racket[client].
}

@defproc[(paymos-client-timeout-seconds [client paymos-client?]) exact-positive-integer?]{
  Returns the request timeout in seconds configured on @racket[client].
}

@defproc[(paymos-client-max-retries [client paymos-client?]) exact-nonnegative-integer?]{
  Returns the maximum automatic retry count configured on @racket[client].
}

@defproc[(paymos-client-user-agent [client paymos-client?]) string?]{
  Returns the @racket["User-Agent"] header string sent by @racket[client].
}

@defproc[(paymos-request
          [client paymos-client?]
          [method (or/c string? symbol?)]
          [path string?]
          [#:query query (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f]
          [#:body body (or/c #f bytes? string? hash? list?) #f]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Executes a canonically signed HMAC-SHA256 HTTP request against the Paymos
  Merchant API and returns the strictly decoded JSON response (@racket[jsexpr?]).

  Applies contract-compliant retries: @racket["GET"], @racket["HEAD"], and
  @racket["OPTIONS"] retry on transport errors, HTTP @racket[5xx], and HTTP
  @racket[429]; @racket["POST"] retries only on HTTP @racket[429]. Every
  attempt generates a fresh @racket["X-Request-Timestamp"] and
  @racket["Authorization"] signature. Raises @racket[exn:fail:paymos] on
  non-2xx responses or transport/decode failures.
}

@defproc[(paymos-paginate
          [fetch-page (-> (or/c #f hash?) jsexpr?)]
          [initial-filters (or/c #f hash?) #f]
          [#:max-pages max-pages exact-positive-integer? 100])
         (listof jsexpr?)]{
  Collects cursor-paginated pages by advancing @racket['next_cursor] until
  absent or blank. Raises @racket[exn:fail:paymos] if the server repeats a
  cursor or exceeds @racket[max-pages].
}

@section[#:tag "endpoints"]{Merchant API Endpoints}

@subsection{System & Balances}

@defproc[(paymos-get-time [client paymos-client?]) jsexpr?]{
  Fetches authoritative server Unix time via @racket["GET /v1/time"].
}

@defproc[(paymos-get-balances [client paymos-client?]) jsexpr?]{
  Fetches unified merchant balances per accepted asset via
  @racket["GET /v1/balances"] (requires a Payout key, @racket["rk_*"]).
}

@subsection{Invoices}

@defproc[(paymos-create-invoice
          [client paymos-client?]
          [params hash?]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Creates an invoice via @racket["POST /v1/invoices"]. Accepts hashes with
  either symbol or string keys.
}

@defproc[(paymos-get-invoice [client paymos-client?] [invoice-id string?]) jsexpr?]{
  Retrieves an invoice by ID via @racket["GET /v1/invoices/{id}"].
}

@defproc[(paymos-list-invoices
          [client paymos-client?]
          [filters (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f])
         jsexpr?]{
  Lists one cursor-paginated page of invoices via @racket["GET /v1/invoices"].
}

@defproc[(paymos-cancel-invoice
          [client paymos-client?]
          [invoice-id string?]
          [reason-or-params (or/c #f string? hash?) #f]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Cancels an invoice via @racket["POST /v1/invoices/{id}/cancel"]. Sends an
  empty body when @racket[reason-or-params] is @racket[#f], or
  @racket[(hasheq 'reason reason)] when a non-empty string is supplied.
}

@defproc[(paymos-confirm-payment
          [client paymos-client?]
          [invoice-id string?]
          [params hash?]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Locks the payment asset and network for Host-to-Host checkout via
  @racket["POST /v1/invoices/{id}/confirm-payment"].
}

@defproc[(paymos-simulate-invoice-payment
          [client paymos-client?]
          [invoice-id string?]
          [stage-or-params (or/c string? hash?)])
         jsexpr?]{
  Simulates a Sandbox invoice payment stage via
  @racket["POST /v1/sandbox/invoices/{id}/simulate-payment"].
}

@subsection{Payment Channels & Deposits}

@defproc[(paymos-create-payment-channel
          [client paymos-client?]
          [params hash?]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Creates or idempotently retrieves a permanent payment channel via
  @racket["POST /v1/payment-channels"].
}

@defproc[(paymos-get-payment-channel [client paymos-client?] [channel-id string?]) jsexpr?]{
  Retrieves a payment channel by ID via @racket["GET /v1/payment-channels/{id}"].
}

@defproc[(paymos-list-payment-channels
          [client paymos-client?]
          [filters (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f])
         jsexpr?]{
  Lists one cursor-paginated page of payment channels via
  @racket["GET /v1/payment-channels"].
}

@defproc[(paymos-block-payment-channel [client paymos-client?] [channel-id string?]) jsexpr?]{
  Blocks a payment channel from accepting new deposits via
  @racket["POST /v1/payment-channels/{id}/block"].
}

@defproc[(paymos-unblock-payment-channel [client paymos-client?] [channel-id string?]) jsexpr?]{
  Unblocks a payment channel via
  @racket["POST /v1/payment-channels/{id}/unblock"].
}

@defproc[(paymos-simulate-payment-channel-deposit
          [client paymos-client?]
          [channel-id string?]
          [params hash?])
         jsexpr?]{
  Simulates a Sandbox payment channel deposit via
  @racket["POST /v1/sandbox/payment-channels/{id}/simulate-deposit"].
}

@defproc[(paymos-list-payment-channel-deposits
          [client paymos-client?]
          [filters (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f])
         jsexpr?]{
  Reads one page of the payment channel deposit feed via
  @racket["GET /v1/payment-channel-deposits"].
}

@defproc[(paymos-get-payment-channel-deposit [client paymos-client?] [deposit-id string?]) jsexpr?]{
  Fetches a payment channel deposit by ID via
  @racket["GET /v1/payment-channel-deposits/{id}"].
}

@subsection{Refunds}

@defproc[(paymos-create-refund
          [client paymos-client?]
          [params hash?]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Creates a server-calculated @racket["full"] or @racket["overpayment"] invoice
  refund via @racket["POST /v1/refunds"] (uses the Payment key, @racket["pk_*"]).
  Rejects forbidden client-override fields (@racket["amount"],
  @racket["currency"], @racket["network"], @racket["destination_address"],
  @racket["address"], @racket["parts"]).
}

@defproc[(paymos-get-refund [client paymos-client?] [refund-id string?]) jsexpr?]{
  Retrieves a refund by its withdrawal ID via @racket["GET /v1/refunds/{id}"].
}

@defproc[(paymos-list-refunds
          [client paymos-client?]
          [filters (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f])
         jsexpr?]{
  Lists one cursor-paginated page of refunds via @racket["GET /v1/refunds"].
}

@defproc[(paymos-simulate-refund
          [client paymos-client?]
          [refund-id string?]
          [status-or-params (or/c string? hash?)])
         jsexpr?]{
  Simulates a terminal Sandbox refund status via
  @racket["POST /v1/sandbox/refunds/{id}/simulate"].
}

@subsection{Withdrawals}

@defproc[(paymos-create-withdrawal
          [client paymos-client?]
          [params hash?]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Creates a single-recipient withdrawal via @racket["POST /v1/withdrawals"]
  (requires a Payout key, @racket["rk_*"]).
}

@defproc[(paymos-get-withdrawal [client paymos-client?] [withdrawal-id string?]) jsexpr?]{
  Retrieves a withdrawal by ID via @racket["GET /v1/withdrawals/{id}"].
}

@defproc[(paymos-list-withdrawals
          [client paymos-client?]
          [filters (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))) #f])
         jsexpr?]{
  Lists one cursor-paginated page of withdrawals via
  @racket["GET /v1/withdrawals"].
}

@defproc[(paymos-cancel-withdrawal
          [client paymos-client?]
          [withdrawal-id string?]
          [reason-or-params (or/c #f string? hash?) #f]
          [#:idempotency-key idempotency-key (or/c #f string?) #f])
         jsexpr?]{
  Cancels a withdrawal via @racket["POST /v1/withdrawals/{id}/cancel"]. Sends
  an empty body when @racket[reason-or-params] is @racket[#f], or
  @racket[(hasheq 'reason reason)] when a non-empty string is supplied.
}

@defproc[(paymos-simulate-withdrawal-completion
          [client paymos-client?]
          [withdrawal-id string?]
          [params (or/c #f hash?) #f])
         jsexpr?]{
  Simulates Sandbox withdrawal completion via
  @racket["POST /v1/sandbox/withdrawals/{id}/simulate-completion"].
}

@section[#:tag "signing-api"]{Canonical Request Signing & Validation}

@defproc[(canonical-request-payload
          [timestamp (or/c exact-positive-integer? string?)]
          [method (or/c string? symbol?)]
          [path string?]
          [query string? ""]
          [body (or/c bytes? string? #f) #""])
         string?]{
  Constructs the exact canonical Paymos Merchant API string-to-sign:
  @racket["{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}"].

  When @racket[body] is empty or @racket[#f], @racket[body_hash] is the empty
  string @racket[""] (never the SHA-256 of an empty buffer).
}

@defproc[(sign-request
          [api-secret string?]
          [timestamp (or/c exact-positive-integer? string?)]
          [method (or/c string? symbol?)]
          [path string?]
          [query string? ""]
          [body (or/c bytes? string? #f) #""])
         string?]{
  Computes the standard Base64-encoded HMAC-SHA256 signature of
  @racket[(canonical-request-payload timestamp method path query body)] keyed
  by @racket[api-secret].
}

@defproc[(authorization-header
          [api-key string?]
          [api-secret string?]
          [timestamp (or/c exact-positive-integer? string?)]
          [method (or/c string? symbol?)]
          [path string?]
          [query string? ""]
          [body (or/c bytes? string? #f) #""])
         string?]{
  Formats the complete @racket["Authorization"] header value:
  @racket["HMAC-SHA256 <api-key>:<base64-signature>"].
}

@defproc[(signed-request-headers
          [api-key string?]
          [api-secret string?]
          [timestamp (or/c exact-positive-integer? string?)]
          [method (or/c string? symbol?)]
          [path string?]
          [query string? ""]
          [body (or/c bytes? string? #f) #""])
         (hash/c string? string?)]{
  Returns an immutable hash containing both @racket["Authorization"] and
  @racket["X-Request-Timestamp"] headers for a signed request.
}

@defproc[(rfc3986-encode [s string?]) string?]{
  Percent-encodes UTF-8 @racket[s] strictly per RFC 3986 unreserved characters
  (@racket["A-Z"], @racket["a-z"], @racket["0-9"], @racket["-"], @racket["."],
  @racket["_"], @racket["~"]) using uppercase hexadecimal escapes.
}

@defproc[(encode-path-segment [segment string?]) string?]{
  Validates a single non-empty path identifier (rejecting @racket["."],
  @racket[".."], path separators, and control characters) and RFC 3986-encodes
  it.
}

@defproc[(canonicalize-query
          [query (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c)))])
         string?]{
  Canonicalizes query parameters into a deterministic, sorted RFC 3986 query
  string with a leading @racket["?"] when non-empty (or @racket[""] when empty).
  Sorts parameter names and repeated parameter values lexicographically.
}

@defproc[(validate-base-url [url string?]) string?]{
  Validates and normalizes a Paymos base URL against SSRF and cleartext
  downgrades. Accepts only public root @racket["https://"] DNS origins without
  userinfo, query strings, fragments, non-root paths, IP literals, or internal
  hostnames.
}

@defproc[(validate-request-path [path string?]) string?]{
  Validates a Merchant API request path against traversal segments,
  percent-encoded separators, query/fragment injection, and control characters.
}

@section[#:tag "webhook-api"]{Webhook Verification API}

@defproc[(parse-webhook-signature-header [header string?])
         (values exact-positive-integer? (listof string?))]{
  Strictly parses a Paymos @racket["X-Webhook-Signature"] header
  (@racket["t=<unix>,v1=<hex>"]) into its positive Unix timestamp and list of
  64-character lowercase hexadecimal @racket["v1"] signatures. Raises
  @racket[exn:fail:paymos] on malformed, duplicate-timestamp, or non-integer
  headers.
}

@defproc[(sign-webhook-payload
          [secret (or/c string? bytes?)]
          [timestamp exact-positive-integer?]
          [raw-body bytes?])
         string?]{
  Computes the 64-character lowercase hex HMAC-SHA256 webhook signature over
  @racket["<timestamp>.<raw-body>"] (useful for unit tests and local fixtures).
}

@defproc[(build-webhook-signature-header
          [primary-secret (or/c string? bytes?)]
          [timestamp exact-positive-integer?]
          [raw-body bytes?]
          [#:previous-secret previous-secret (or/c string? bytes? #f) #f])
         string?]{
  Constructs a formatted @racket["X-Webhook-Signature"] header value,
  optionally including a second @racket["v1="] signature for rotation testing.
}

@defproc[(verify-webhook-signature
          [raw-body bytes?]
          [signature-header (or/c string? #f)]
          [secret-or-secrets (or/c string? bytes? (listof (or/c string? bytes?)))]
          [#:tolerance-seconds tolerance-seconds exact-integer? paymos-default-webhook-tolerance-seconds]
          [#:now now exact-integer? (current-seconds)])
         boolean?]{
  Fail-closed webhook verifier. Returns @racket[#t] if and only if
  @racket[signature-header] is well-formed, @racket[(abs (- now ts))] is within
  @racket[tolerance-seconds] (@racket[0] to @racket[86400], default @racket[300]), and at
  least one @racket["v1="] signature matches @racket[raw-body] under at least
  one secret in @racket[secret-or-secrets] using constant-time byte comparison.
}

@defproc[(parse-verified-webhook
          [raw-body bytes?]
          [signature-header (or/c string? #f)]
          [secret-or-secrets (or/c string? bytes? (listof (or/c string? bytes?)))]
          [#:tolerance-seconds tolerance-seconds exact-integer? paymos-default-webhook-tolerance-seconds]
          [#:now now exact-integer? (current-seconds)])
         hash?]{
  Verifies @racket[raw-body] with @racket[verify-webhook-signature] BEFORE
  decoding UTF-8 or JSON, validates the Paymos webhook envelope
  (@racket['event_id], @racket['event_type], @racket['version],
  @racket['occurred_at], and object @racket['data]), and returns the decoded
  @racket[jsexpr?] hash. Raises @racket[exn:fail:paymos] on any verification,
  JSON, or envelope failure.
}

@section[#:tag "constants"]{Constants}

@defthing[paymos-sdk-version string? #:value "1.0.0"]{
  Current version string of the Paymos Racket SDK.
}

@defthing[paymos-default-base-url string? #:value "https://api.paymos.io"]{
  Single canonical Merchant API origin shared by Sandbox and Production keys.
}

@defthing[paymos-timestamp-header string? #:value "X-Request-Timestamp"]{
  HTTP header carrying the positive Unix request timestamp in seconds.
}

@defthing[paymos-webhook-signature-header string? #:value "X-Webhook-Signature"]{
  HTTP header carrying the webhook timestamp and @racket["v1"] HMAC-SHA256
  signature(s).
}

@defthing[paymos-default-webhook-tolerance-seconds exact-positive-integer? #:value 300]{
  Default webhook replay and future-skew tolerance in seconds.
}

@defthing[paymos-supported-stablecoins (listof string?)]{
  List of the 4 supported stablecoins: @racket['("USDT" "USDC" "USD1" "DAI")].
}

@defthing[paymos-supported-assets (listof string?)]{
  List of all 5 supported settlement assets (4 stablecoins plus gold-backed
  @racket["XAUT"]): @racket['("USDT" "USDC" "USD1" "DAI" "XAUT")].
}

@defthing[paymos-deposit-networks (listof string?)]{
  List of all 13 mainnet deposit network codes accepted by Paymos.
}

@defthing[paymos-withdrawal-networks (listof string?)]{
  List of all 11 mainnet withdrawal network codes (@racket["NEAR"] and
  @racket["SUI"] are deposit-only).
}
