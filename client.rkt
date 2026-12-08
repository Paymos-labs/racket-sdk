#lang racket/base

;; Official Paymos Merchant API HTTPS client for Racket.
;;
;; Security & protocol invariants:
;; - Single canonical API origin https://api.paymos.io for both Sandbox
;;   (pk_test_* / rk_test_*) and Production (pk_live_* / rk_live_*) keys.
;; - Opaque paymos-client struct with gen:custom-write printer that never
;;   exposes api-secret in ~a, ~v, ~s, display, write, print, or exceptions.
;; - Strict HTTPS anti-SSRF base URL validation (validate-base-url).
;; - Verified TLS via (ssl-secure-client-context) and zero auto-redirects
;;   (net/http-client never forwards signed Authorization headers on 3xx).
;; - Custodian-enforced request timeouts and bounded response body reads.
;; - Contract-compliant retries (GET/HEAD/OPTIONS on transport/5xx/429;
;;   POST on 429 only) with fresh per-attempt HMAC-SHA256 signing.

(require racket/contract/base
         racket/list
         racket/string
         json
         net/http-client
         net/url
         openssl
         "private/exn.rkt"
         "signing.rkt")

(provide
 (struct-out exn:fail:paymos)
 (contract-out
  [paymos-sdk-version string?]
  [paymos-supported-stablecoins (listof string?)]
  [paymos-supported-assets (listof string?)]
  [paymos-deposit-networks (listof string?)]
  [paymos-withdrawal-networks (listof string?)]
  [paymos-client? (-> any/c boolean?)]
  [paymos-client-base-url (-> paymos-client? string?)]
  [paymos-client-timeout-seconds (-> paymos-client? exact-positive-integer?)]
  [paymos-client-max-retries (-> paymos-client? exact-nonnegative-integer?)]
  [paymos-client-user-agent (-> paymos-client? string?)]
  [make-paymos-client
   (->* (string? string?)
        (#:base-url string?
         #:timeout-seconds exact-positive-integer?
         #:max-retries exact-nonnegative-integer?
         #:base-delay-ms exact-nonnegative-integer?
         #:max-response-bytes exact-positive-integer?
         #:user-agent string?
         #:transport (or/c #f (-> (hash/c symbol? any/c) (hash/c symbol? any/c)))
         #:clock (-> exact-positive-integer?)
         #:sleep-ms (-> exact-nonnegative-integer? any))
        paymos-client?)]
  [paymos-request
   (->* (paymos-client? (or/c string? symbol?) string?)
        (#:query (or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c)))
         #:body (or/c #f bytes? string? hash? list?)
         #:idempotency-key (or/c #f string?))
        jsexpr?)]
  ;; System
  [paymos-get-time (-> paymos-client? jsexpr?)]
  ;; Invoices
  [paymos-create-invoice
   (->* (paymos-client? hash?)
        (#:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-get-invoice (-> paymos-client? string? jsexpr?)]
  [paymos-list-invoices
   (->* (paymos-client?)
        ((or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))))
        jsexpr?)]
  [paymos-cancel-invoice
   (->* (paymos-client? string?)
        ((or/c #f string? hash?)
         #:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-confirm-payment
   (->* (paymos-client? string? hash?)
        (#:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-simulate-invoice-payment
   (-> paymos-client? string? (or/c string? hash?) jsexpr?)]
  ;; Payment Channels & Deposits
  [paymos-create-payment-channel
   (->* (paymos-client? hash?)
        (#:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-get-payment-channel (-> paymos-client? string? jsexpr?)]
  [paymos-list-payment-channels
   (->* (paymos-client?)
        ((or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))))
        jsexpr?)]
  [paymos-block-payment-channel (-> paymos-client? string? jsexpr?)]
  [paymos-unblock-payment-channel (-> paymos-client? string? jsexpr?)]
  [paymos-simulate-payment-channel-deposit
   (-> paymos-client? string? hash? jsexpr?)]
  [paymos-list-payment-channel-deposits
   (->* (paymos-client?)
        ((or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))))
        jsexpr?)]
  [paymos-get-payment-channel-deposit (-> paymos-client? string? jsexpr?)]
  ;; Refunds
  [paymos-create-refund
   (->* (paymos-client? hash?)
        (#:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-get-refund (-> paymos-client? string? jsexpr?)]
  [paymos-list-refunds
   (->* (paymos-client?)
        ((or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))))
        jsexpr?)]
  [paymos-simulate-refund
   (-> paymos-client? string? (or/c string? hash?) jsexpr?)]
  ;; Withdrawals
  [paymos-create-withdrawal
   (->* (paymos-client? hash?)
        (#:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-get-withdrawal (-> paymos-client? string? jsexpr?)]
  [paymos-list-withdrawals
   (->* (paymos-client?)
        ((or/c #f string? hash? (listof (cons/c (or/c string? symbol?) any/c))))
        jsexpr?)]
  [paymos-cancel-withdrawal
   (->* (paymos-client? string?)
        ((or/c #f string? hash?)
         #:idempotency-key (or/c #f string?))
        jsexpr?)]
  [paymos-simulate-withdrawal-completion
   (->* (paymos-client? string?)
        ((or/c #f hash?))
        jsexpr?)]
  ;; Balances
  [paymos-get-balances (-> paymos-client? jsexpr?)]
  ;; Pagination
  [paymos-paginate
   (->* ((-> (or/c #f hash?) jsexpr?))
        ((or/c #f hash?)
         #:max-pages exact-positive-integer?)
        (listof jsexpr?))]))

;; ---------------------------------------------------------------------------
;; Product Catalog & SDK Constants
;; ---------------------------------------------------------------------------

(define paymos-sdk-version "1.0.0")
(define DEFAULT-USER-AGENT (string-append "paymos-racket/" paymos-sdk-version))
(define DEFAULT-TIMEOUT-SECONDS 30)
(define DEFAULT-MAX-RETRIES 2)
(define DEFAULT-BASE-DELAY-MS 150)
(define DEFAULT-MAX-RESPONSE-BYTES (* 10 1024 1024))
(define MAX-TIMEOUT-SECONDS 2147)
(define MAX-RETRIES-LIMIT 10)
(define MAX-RETRY-DELAY-MS 60000)
(define MAX-PAGINATION-PAGES 100)

;; 4 stablecoins (USDT, USDC, USD1, DAI) + 1 gold-backed asset (XAUT).
(define paymos-supported-stablecoins '("USDT" "USDC" "USD1" "DAI"))
(define paymos-supported-assets '("USDT" "USDC" "USD1" "DAI" "XAUT"))

;; 13 mainnet deposit networks; 11 withdrawal networks (NEAR and SUI are deposit-only).
(define paymos-deposit-networks
  '("TRC20" "ERC20" "BEP20" "POLYGON" "ARBITRUM" "OPTIMISM" "BASE"
    "TON" "AVAX" "SOL" "NEAR" "PLASMA" "SUI"))

(define paymos-withdrawal-networks
  '("TRC20" "ERC20" "BEP20" "POLYGON" "ARBITRUM" "OPTIMISM" "BASE"
    "TON" "AVAX" "SOL" "PLASMA"))

(define SAFE-HTTP-METHODS '("GET" "HEAD" "OPTIONS"))
(define RETRY-429-METHODS '("GET" "HEAD" "OPTIONS" "POST"))

;; Refund fields calculated exclusively by the Paymos server per contract.json.
(define REJECTED-REFUND-FIELDS
  '("amount" "currency" "network" "destination_address" "address" "parts"))

;; ---------------------------------------------------------------------------
;; Opaque Client Struct (redacts api-secret in all print/write/display modes)
;; ---------------------------------------------------------------------------

(struct paymos-client
  (api-key
   api-secret
   base-url
   host
   port
   timeout-seconds
   max-retries
   base-delay-ms
   max-response-bytes
   user-agent
   transport
   clock
   sleep-ms)
  #:methods gen:custom-write
  [(define (write-proc client port _mode)
     (fprintf port "#<paymos-client ~a>" (paymos-client-base-url client)))])

(define (control-or-c1-char? ch)
  (define code (char->integer ch))
  (or (<= code #x1f)
      (and (>= code #x7f) (<= code #x9f))))

(define (has-control-or-c1? s)
  (for/or ([ch (in-string s)])
    (control-or-c1-char? ch)))

(define (printable-ascii-string? s)
  (for/and ([ch (in-string s)])
    (define c (char->integer ch))
    (and (>= c #x20) (<= c #x7e))))

(define (validate-api-key-value! api-key)
  (when (or (zero? (string-length api-key))
            (not (for/and ([ch (in-string api-key)])
                   (define c (char->integer ch))
                   (and (>= c #x21) (<= c #x7e) (not (char=? ch #\:))))))
    (raise-paymos-error
     "api-key must be non-empty printable ASCII without whitespace, colons, or control characters."
     #:code "configuration_error")))

(define (validate-api-secret-value! api-secret)
  (when (or (zero? (string-length (string-trim api-secret)))
            (has-control-or-c1? api-secret))
    (raise-paymos-error
     "api-secret must be non-empty and contain no control characters."
     #:code "configuration_error")))

(define (redact-secret text secret)
  (if (and (string? text)
           (string? secret)
           (> (string-length secret) 0)
           (string-contains? text secret))
      (string-replace text secret "[REDACTED]")
      text))

;; ---------------------------------------------------------------------------
;; Default HTTPS Transport (net/http-client + verified TLS + custodian timeout)
;; ---------------------------------------------------------------------------

(define (parse-http-status-code status-line)
  (define m (regexp-match #px#"^HTTP/[0-9]+\\.[0-9]+\\s+([0-9]{3})" status-line))
  (if m
      (string->number (bytes->string/latin-1 (second m)))
      (raise-paymos-error
       "Malformed HTTP status line returned by server."
       #:code "transport_error")))

(define (parse-response-headers raw-headers)
  (for/list ([h (in-list raw-headers)])
    (define s (bytes->string/latin-1 h))
    (define colon-pos
      (for/first ([i (in-range (string-length s))]
                  #:when (char=? (string-ref s i) #\:))
        i))
    (if colon-pos
        (cons (string-trim (substring s 0 colon-pos))
              (string-trim (substring s (+ colon-pos 1))))
        (cons (string-trim s) ""))))

(define (read-bounded-bytes in limit)
  (define out (open-output-bytes))
  (define buf (make-bytes 8192))
  (let loop ([total 0])
    (define n (read-bytes-avail! buf in))
    (cond
      [(eof-object? n) (get-output-bytes out)]
      [(> (+ total n) limit)
       (raise-paymos-error
        (format "Paymos API response exceeded maximum size of ~a bytes." limit)
        #:code "response_too_large")]
      [else
       (write-bytes buf out 0 n)
       (loop (+ total n))])))

(define (make-default-http-transport max-response-bytes)
  (lambda (req)
    (define host (hash-ref req 'host))
    (define port (hash-ref req 'port))
    (define method (hash-ref req 'method))
    (define uri (string-append (hash-ref req 'path) (hash-ref req 'query)))
    (define headers
      (for/list ([pair (in-list (hash-ref req 'headers))])
        (string-append (car pair) ": " (cdr pair))))
    (define body (hash-ref req 'body))
    (define timeout-sec (hash-ref req 'timeout-seconds))
    (define send-data
      (cond
        [(bytes? body) body]
        [(member method SAFE-HTTP-METHODS) #f]
        [else #""]))
    (define cust (make-custodian))
    (define result-box (box #f))
    (define exn-box (box #f))
    (dynamic-wind
      void
      (lambda ()
        (define worker
          (parameterize ([current-custodian cust])
            (thread
             (lambda ()
               (with-handlers ([exn:fail? (lambda (e) (set-box! exn-box e))])
                 (define ssl-ctx (ssl-secure-client-context))
                 (define-values (status-line raw-hdrs in-port)
                   (http-sendrecv host
                                  uri
                                  #:port port
                                  #:ssl? ssl-ctx
                                  #:method method
                                  #:headers headers
                                  #:data send-data))
                 (dynamic-wind
                   void
                   (lambda ()
                     (define status (parse-http-status-code status-line))
                     (define parsed-hdrs (parse-response-headers raw-hdrs))
                     (define resp-body (read-bounded-bytes in-port max-response-bytes))
                     (set-box! result-box
                               (hasheq 'status status
                                       'headers parsed-hdrs
                                       'body resp-body)))
                   (lambda ()
                     (close-input-port in-port))))))))
        (if (sync/timeout timeout-sec worker)
            (cond
              [(unbox exn-box)
               (define e (unbox exn-box))
               (if (exn:fail:paymos? e)
                   (raise e)
                   (raise-paymos-error
                    (format "Paymos HTTP transport error: ~a" (exn-message e))
                    #:code "transport_error"))]
              [(unbox result-box) => values]
              [else
               (raise-paymos-error
                "Paymos HTTP request terminated without a response."
                #:code "transport_error")])
            (begin
              (custodian-shutdown-all cust)
              (raise-paymos-error
               (format "Paymos HTTP request timed out after ~a seconds." timeout-sec)
               #:code "timeout_error"))))
      (lambda ()
        (custodian-shutdown-all cust)))))

(define (make-paymos-client api-key
                            api-secret
                            #:base-url [base-url paymos-default-base-url]
                            #:timeout-seconds [timeout-seconds DEFAULT-TIMEOUT-SECONDS]
                            #:max-retries [max-retries DEFAULT-MAX-RETRIES]
                            #:base-delay-ms [base-delay-ms DEFAULT-BASE-DELAY-MS]
                            #:max-response-bytes [max-response-bytes DEFAULT-MAX-RESPONSE-BYTES]
                            #:user-agent [user-agent DEFAULT-USER-AGENT]
                            #:transport [transport #f]
                            #:clock [clock current-seconds]
                            #:sleep-ms [sleep-ms (lambda (ms) (sleep (/ ms 1000.0)))])
  (validate-api-key-value! api-key)
  (validate-api-secret-value! api-secret)
  (define norm-base (validate-base-url base-url))
  (when (> timeout-seconds MAX-TIMEOUT-SECONDS)
    (raise-paymos-error
     (format "timeout-seconds must be between 1 and ~a." MAX-TIMEOUT-SECONDS)
     #:code "configuration_error"))
  (when (> max-retries MAX-RETRIES-LIMIT)
    (raise-paymos-error
     (format "max-retries must be between 0 and ~a." MAX-RETRIES-LIMIT)
     #:code "configuration_error"))
  (when (or (zero? (string-length (string-trim user-agent)))
            (not (printable-ascii-string? user-agent)))
    (raise-paymos-error
     "user-agent must be non-empty printable ASCII without control characters."
     #:code "configuration_error"))
  (define parsed-url (string->url norm-base))
  (define host (url-host parsed-url))
  (define port (or (url-port parsed-url) 443))
  (unless (and (string? host) (> (string-length host) 0))
    (raise-paymos-error "Failed to extract hostname from base-url." #:code "configuration_error"))
  (paymos-client
   api-key
   api-secret
   norm-base
   host
   port
   timeout-seconds
   max-retries
   base-delay-ms
   max-response-bytes
   (string-trim user-agent)
   (or transport (make-default-http-transport max-response-bytes))
   clock
   sleep-ms))

;; ---------------------------------------------------------------------------
;; JSON Normalization, Strict Parsing & Problem Details Error Mapping
;; ---------------------------------------------------------------------------

(define (normalize-jsexpr v)
  (cond
    [(hash? v)
     (for/hasheq ([(k val) (in-hash v)]
                  #:when (not (void? val)))
       (define sym-k
         (cond
           [(symbol? k) k]
           [(string? k) (string->symbol k)]
           [else
            (raise-paymos-error
             "JSON object keys must be symbols or strings."
             #:code "validation_error")]))
       (values sym-k (normalize-jsexpr val)))]
    [(list? v)
     (map normalize-jsexpr v)]
    [(vector? v)
     (for/list ([item (in-vector v)]) (normalize-jsexpr item))]
    [(eq? v (json-null)) (json-null)]
    [(or (boolean? v)
         (string? v)
         (exact-integer? v)
         (and (inexact-real? v) (rational? v)))
     v]
    [else
     (raise-paymos-error
      "Unsupported value in JSON request payload."
      #:code "validation_error")]))

(define (strict-bytes->jsexpr raw-bytes)
  (define in (open-input-bytes raw-bytes))
  (define val (read-json in))
  (when (eof-object? val)
    (error 'strict-bytes->jsexpr "empty JSON input"))
  (let skip ()
    (define b (peek-byte in))
    (cond
      [(eof-object? b) val]
      [(or (= b #x20) (= b #x09) (= b #x0a) (= b #x0d))
       (read-byte in)
       (skip)]
      [else
       (error 'strict-bytes->jsexpr "trailing content after JSON value")])))

(define (status->default-code status)
  (case status
    [(400) "validation"]
    [(401) "authentication"]
    [(403) "permission"]
    [(404) "not_found"]
    [(409) "conflict"]
    [(410) "gone"]
    [(429) "rate_limit"]
    [(500) "server"]
    [(503) "unavailable"]
    [else (if (>= status 500) "server" "api_error")]))

(define (header-lookup headers target-name)
  (define needle (string-downcase target-name))
  (for/first ([pair (in-list headers)]
              #:when (string=? (string-downcase (car pair)) needle))
    (cdr pair)))

(define (parse-retry-after-ms headers)
  (define raw (header-lookup headers "retry-after"))
  (and raw
       (let ([trimmed (string-trim raw)])
         (and (> (string-length trimmed) 0)
              (for/and ([ch (in-string trimmed)])
                (define c (char->integer ch))
                (and (>= c 48) (<= c 57)))
              (let ([secs (string->number trimmed)])
                (and (exact-integer? secs)
                     (>= secs 0)
                     (min MAX-RETRY-DELAY-MS (* secs 1000))))))))

(define (compute-backoff-ms base-delay-ms attempt)
  (define capped-attempt (min (max 0 attempt) 20))
  (min MAX-RETRY-DELAY-MS (* base-delay-ms (arithmetic-shift 1 capped-attempt))))

(define (build-api-error status raw-bytes secret)
  (define raw-str
    (with-handlers ([exn:fail? (lambda (_) (bytes->string/latin-1 raw-bytes))])
      (bytes->string/utf-8 raw-bytes)))
  (define safe-raw (redact-secret raw-str secret))
  (define parsed
    (with-handlers ([exn:fail? (lambda (_) #f)])
      (and (> (bytes-length raw-bytes) 0)
           (let ([v (strict-bytes->jsexpr raw-bytes)])
             (and (hash? v) v)))))
  (define code
    (or (and parsed
             (let ([c (hash-ref parsed 'code #f)])
               (and (string? c) (> (string-length c) 0) c)))
        (status->default-code status)))
  (define safe-code (redact-secret code secret))
  (define detail
    (or (and parsed
             (let ([d (hash-ref parsed 'detail #f)])
               (and (string? d) (> (string-length d) 0) d)))
        (and parsed
             (let ([t (hash-ref parsed 'title #f)])
               (and (string? t) (> (string-length t) 0) t)))
        (format "Paymos API request failed with HTTP ~a." status)))
  (define safe-msg (redact-secret detail secret))
  (exn:fail:paymos
   safe-msg
   (current-continuation-marks)
   status
   safe-code
   safe-msg
   safe-raw))

(define (sanitize-paymos-exn e secret)
  (define safe-msg (redact-secret (exn-message e) secret))
  (define safe-code (redact-secret (exn:fail:paymos-code e) secret))
  (define safe-detail (redact-secret (exn:fail:paymos-message e) secret))
  (define safe-raw (redact-secret (exn:fail:paymos-raw-body e) secret))
  (exn:fail:paymos
   safe-msg
   (exn-continuation-marks e)
   (exn:fail:paymos-status e)
   safe-code
   safe-detail
   safe-raw))

;; ---------------------------------------------------------------------------
;; Signed Request Execution & Retries
;; ---------------------------------------------------------------------------

(define (encode-request-body body)
  (cond
    [(not body) #f]
    [(bytes? body) (if (zero? (bytes-length body)) #f body)]
    [(string? body) (if (zero? (string-length body)) #f (string->bytes/utf-8 body))]
    [(or (hash? body) (list? body))
     (jsexpr->bytes (normalize-jsexpr body))]
    [else
     (raise-paymos-error "Unsupported request body type." #:code "validation_error")]))

(define (validate-idempotency-key! idem-key)
  (when idem-key
    (define trimmed (string-trim idem-key))
    (when (or (zero? (string-length trimmed))
              (not (printable-ascii-string? idem-key)))
      (raise-paymos-error
       "idempotency-key must be a non-empty printable ASCII string without control characters."
       #:code "validation_error"))))

(define (paymos-request client method path
                        #:query [query #f]
                        #:body [body #f]
                        #:idempotency-key [idempotency-key #f])
  (validate-idempotency-key! idempotency-key)
  (define raw-method (if (symbol? method) (symbol->string method) method))
  (when (or (zero? (string-length raw-method))
            (not (for/and ([ch (in-string raw-method)])
                   (define c (char->integer ch))
                   (or (and (>= c 65) (<= c 90))
                       (and (>= c 97) (<= c 122))))))
    (raise-paymos-error
     "HTTP method must be a non-empty ASCII alphabetic token."
     #:code "validation_error"))
  (define upper-method (string-upcase raw-method))
  (define clean-path (validate-request-path path))
  (define query-str (canonicalize-query query))
  (define body-bytes (encode-request-body body))
  (define full-url (string-append (paymos-client-base-url client) clean-path query-str))
  (define max-retries (paymos-client-max-retries client))
  (define base-delay-ms (paymos-client-base-delay-ms client))
  (define max-resp-bytes (paymos-client-max-response-bytes client))
  (define secret (paymos-client-api-secret client))
  (define safe-method? (and (member upper-method SAFE-HTTP-METHODS) #t))
  (define retry-429? (and (member upper-method RETRY-429-METHODS) #t))
  (define transport (paymos-client-transport client))
  (define clock (paymos-client-clock client))
  (define sleep-ms (paymos-client-sleep-ms client))

  (let attempt-loop ([attempt 0])
    (define ts (clock))
    (define ts-str (number->string ts))
    (define auth
      (authorization-header
       (paymos-client-api-key client)
       secret
       ts
       upper-method
       clean-path
       query-str
       (or body-bytes #"")))
    (define base-headers
      (list (cons "Authorization" auth)
            (cons paymos-timestamp-header ts-str)
            (cons "Accept" "application/json")
            (cons "User-Agent" (paymos-client-user-agent client))))
    (define headers-with-ct
      (if body-bytes
          (append base-headers (list (cons "Content-Type" "application/json")))
          base-headers))
    (define final-headers
      (if idempotency-key
          (append headers-with-ct (list (cons "Idempotency-Key" (string-trim idempotency-key))))
          headers-with-ct))
    (define req-hash
      (hasheq 'method upper-method
              'url full-url
              'host (paymos-client-host client)
              'port (paymos-client-port client)
              'path clean-path
              'query query-str
              'headers final-headers
              'body body-bytes
              'timeout-seconds (paymos-client-timeout-seconds client)))
    (define-values (resp err)
      (with-handlers ([exn:fail:paymos?
                       (lambda (e) (values #f (sanitize-paymos-exn e secret)))]
                      [exn:fail?
                       (lambda (e)
                         (define safe-msg
                           (redact-secret (format "Paymos transport error: ~a" (exn-message e))
                                          secret))
                         (values #f
                                 (exn:fail:paymos
                                  safe-msg
                                  (current-continuation-marks)
                                  #f
                                  "transport_error"
                                  safe-msg
                                  #f)))])
        (values (transport req-hash) #f)))
    (cond
      [err
       (define retryable-err?
         (and safe-method?
              (member (exn:fail:paymos-code err) '("transport_error" "timeout_error"))))
       (if (and (< attempt max-retries) retryable-err?)
           (let ([delay (compute-backoff-ms base-delay-ms attempt)])
             (when (> delay 0) (sleep-ms delay))
             (attempt-loop (+ attempt 1)))
           (raise err))]
      [else
       (define status (hash-ref resp 'status))
       (define resp-headers (hash-ref resp 'headers '()))
       (define raw-resp-body (hash-ref resp 'body #""))
       (define resp-bytes
         (if (bytes? raw-resp-body)
             raw-resp-body
             (string->bytes/utf-8 raw-resp-body)))
       (when (> (bytes-length resp-bytes) max-resp-bytes)
         (raise-paymos-error
          (format "Paymos API response exceeded maximum size of ~a bytes." max-resp-bytes)
          #:code "response_too_large"))
       (define should-retry?
         (or (and (= status 429) retry-429?)
             (and (>= status 500) (<= status 599) safe-method?)))
       (cond
         [(and (< attempt max-retries) should-retry?)
          (define backoff (compute-backoff-ms base-delay-ms attempt))
          (define retry-after (or (parse-retry-after-ms resp-headers) 0))
          (define delay (min MAX-RETRY-DELAY-MS (max backoff retry-after)))
          (when (> delay 0) (sleep-ms delay))
          (attempt-loop (+ attempt 1))]
         [(or (< status 200) (>= status 300))
          (raise (build-api-error status resp-bytes secret))]
         [(zero? (bytes-length resp-bytes))
          (raise-paymos-error
           "Paymos API returned an empty response body."
           #:status status
           #:code "empty_response")]
         [else
          (with-handlers ([exn:fail?
                           (lambda (_)
                             (raise-paymos-error
                              "Failed to decode Paymos API JSON response."
                              #:status status
                              #:code "decode_error"))])
            (strict-bytes->jsexpr resp-bytes))])])))

;; ---------------------------------------------------------------------------
;; Merchant API Endpoints (/v1/*)
;; ---------------------------------------------------------------------------

;; System

(define (paymos-get-time client)
  (paymos-request client "GET" "/v1/time"))

;; Invoices

(define (paymos-create-invoice client params #:idempotency-key [idempotency-key #f])
  (paymos-request client "POST" "/v1/invoices"
                  #:body params
                  #:idempotency-key idempotency-key))

(define (paymos-get-invoice client invoice-id)
  (paymos-request client "GET"
                  (string-append "/v1/invoices/" (encode-path-segment invoice-id))))

(define (paymos-list-invoices client [filters #f])
  (paymos-request client "GET" "/v1/invoices" #:query filters))

(define (paymos-cancel-invoice client invoice-id [reason-or-params #f]
                               #:idempotency-key [idempotency-key #f])
  (define payload
    (cond
      [(not reason-or-params) #f]
      [(hash? reason-or-params) reason-or-params]
      [(string? reason-or-params)
       (define trimmed (string-trim reason-or-params))
       (when (zero? (string-length trimmed))
         (raise-paymos-error
          "Cancellation reason must be non-empty when provided."
          #:code "validation_error"))
       (hasheq 'reason trimmed)]))
  (paymos-request client "POST"
                  (string-append "/v1/invoices/" (encode-path-segment invoice-id) "/cancel")
                  #:body payload
                  #:idempotency-key idempotency-key))

(define (paymos-confirm-payment client invoice-id params
                                #:idempotency-key [idempotency-key #f])
  (paymos-request client "POST"
                  (string-append "/v1/invoices/" (encode-path-segment invoice-id) "/confirm-payment")
                  #:body params
                  #:idempotency-key idempotency-key))

(define (paymos-simulate-invoice-payment client invoice-id stage-or-params)
  (define payload
    (if (hash? stage-or-params)
        stage-or-params
        (hasheq 'stage stage-or-params)))
  (paymos-request client "POST"
                  (string-append "/v1/sandbox/invoices/"
                                 (encode-path-segment invoice-id)
                                 "/simulate-payment")
                  #:body payload))

;; Payment Channels & Payment Channel Deposits

(define (paymos-create-payment-channel client params #:idempotency-key [idempotency-key #f])
  (paymos-request client "POST" "/v1/payment-channels"
                  #:body params
                  #:idempotency-key idempotency-key))

(define (paymos-get-payment-channel client channel-id)
  (paymos-request client "GET"
                  (string-append "/v1/payment-channels/" (encode-path-segment channel-id))))

(define (paymos-list-payment-channels client [filters #f])
  (paymos-request client "GET" "/v1/payment-channels" #:query filters))

(define (paymos-block-payment-channel client channel-id)
  (paymos-request client "POST"
                  (string-append "/v1/payment-channels/" (encode-path-segment channel-id) "/block")))

(define (paymos-unblock-payment-channel client channel-id)
  (paymos-request client "POST"
                  (string-append "/v1/payment-channels/" (encode-path-segment channel-id) "/unblock")))

(define (paymos-simulate-payment-channel-deposit client channel-id params)
  (paymos-request client "POST"
                  (string-append "/v1/sandbox/payment-channels/"
                                 (encode-path-segment channel-id)
                                 "/simulate-deposit")
                  #:body params))

(define (paymos-list-payment-channel-deposits client [filters #f])
  (paymos-request client "GET" "/v1/payment-channel-deposits" #:query filters))

(define (paymos-get-payment-channel-deposit client deposit-id)
  (paymos-request client "GET"
                  (string-append "/v1/payment-channel-deposits/" (encode-path-segment deposit-id))))

;; Refunds (Payment key; server-calculated full or overpayment refunds)

(define (paymos-create-refund client params #:idempotency-key [idempotency-key #f])
  (for ([k (in-hash-keys params)])
    (define ks (if (symbol? k) (symbol->string k) (format "~a" k)))
    (when (member (string-downcase ks) REJECTED-REFUND-FIELDS)
      (raise-paymos-error
       (format "Refund field '~a' is server-calculated and not permitted." ks)
       #:code "validation_error")))
  (paymos-request client "POST" "/v1/refunds"
                  #:body params
                  #:idempotency-key idempotency-key))

(define (paymos-get-refund client refund-id)
  (paymos-request client "GET"
                  (string-append "/v1/refunds/" (encode-path-segment refund-id))))

(define (paymos-list-refunds client [filters #f])
  (paymos-request client "GET" "/v1/refunds" #:query filters))

(define (paymos-simulate-refund client refund-id status-or-params)
  (define payload
    (if (hash? status-or-params)
        status-or-params
        (hasheq 'status status-or-params)))
  (paymos-request client "POST"
                  (string-append "/v1/sandbox/refunds/"
                                 (encode-path-segment refund-id)
                                 "/simulate")
                  #:body payload))

;; Withdrawals (Payout key)

(define (paymos-create-withdrawal client params #:idempotency-key [idempotency-key #f])
  (paymos-request client "POST" "/v1/withdrawals"
                  #:body params
                  #:idempotency-key idempotency-key))

(define (paymos-get-withdrawal client withdrawal-id)
  (paymos-request client "GET"
                  (string-append "/v1/withdrawals/" (encode-path-segment withdrawal-id))))

(define (paymos-list-withdrawals client [filters #f])
  (paymos-request client "GET" "/v1/withdrawals" #:query filters))

(define (paymos-cancel-withdrawal client withdrawal-id [reason-or-params #f]
                                  #:idempotency-key [idempotency-key #f])
  (define payload
    (cond
      [(not reason-or-params) #f]
      [(hash? reason-or-params) reason-or-params]
      [(string? reason-or-params)
       (define trimmed (string-trim reason-or-params))
       (when (zero? (string-length trimmed))
         (raise-paymos-error
          "Cancellation reason must be non-empty when provided."
          #:code "validation_error"))
       (hasheq 'reason trimmed)]))
  (paymos-request client "POST"
                  (string-append "/v1/withdrawals/" (encode-path-segment withdrawal-id) "/cancel")
                  #:body payload
                  #:idempotency-key idempotency-key))

(define (paymos-simulate-withdrawal-completion client withdrawal-id [params #f])
  (paymos-request client "POST"
                  (string-append "/v1/sandbox/withdrawals/"
                                 (encode-path-segment withdrawal-id)
                                 "/simulate-completion")
                  #:body params))

;; Balances (Payout key)

(define (paymos-get-balances client)
  (paymos-request client "GET" "/v1/balances"))

;; Cursor Pagination Helper (rejects repeated cursors & bounds page count)

(define (paymos-paginate fetch-page [initial-filters #f] #:max-pages [max-pages MAX-PAGINATION-PAGES])
  (define base-filters
    (if (hash? initial-filters)
        (for/hasheq ([(k v) (in-hash initial-filters)])
          (values (if (string? k) (string->symbol k) k) v))
        (hasheq)))
  (define init-cursor (hash-ref base-filters 'cursor #f))
  (let loop ([filters base-filters]
             [seen (if (string? init-cursor) (list init-cursor) '())]
             [rev-pages '()])
    (when (>= (length rev-pages) max-pages)
      (raise-paymos-error
       (format "Pagination exceeded max-pages limit of ~a." max-pages)
       #:code "pagination_error"))
    (define page (fetch-page (if (hash-empty? filters) #f filters)))
    (define next-pages (cons page rev-pages))
    (define next-cursor (and (hash? page) (hash-ref page 'next_cursor #f)))
    (cond
      [(or (not (string? next-cursor))
           (zero? (string-length (string-trim next-cursor))))
       (reverse next-pages)]
      [(member next-cursor seen)
       (raise-paymos-error
        "Pagination server returned a repeated cursor."
        #:code "pagination_error")]
      [else
       (loop (hash-set filters 'cursor next-cursor)
             (cons next-cursor seen)
             next-pages)])))
