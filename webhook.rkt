#lang racket/base

;; Fail-closed Paymos X-Webhook-Signature verification and verified JSON
;; event decoding. Signatures are always verified over the exact raw bytes
;; BEFORE any UTF-8 or JSON decoding.

(require racket/contract/base
         racket/string
         json
         "private/exn.rkt"
         "private/hmac.rkt")

(provide
 (contract-out
  [paymos-webhook-signature-header string?]
  [paymos-default-webhook-tolerance-seconds exact-positive-integer?]
  [parse-webhook-signature-header
   (-> string? (values exact-positive-integer? (listof string?)))]
  [sign-webhook-payload
   (-> (or/c string? bytes?) exact-positive-integer? bytes? string?)]
  [build-webhook-signature-header
   (->* ((or/c string? bytes?) exact-positive-integer? bytes?)
        (#:previous-secret (or/c string? bytes? #f))
        string?)]
  [verify-webhook-signature
   (->* (bytes?
         (or/c string? #f)
         (or/c string? bytes? (listof (or/c string? bytes?))))
        (#:tolerance-seconds exact-integer?
         #:now exact-integer?)
        boolean?)]
  [parse-verified-webhook
   (->* (bytes?
         (or/c string? #f)
         (or/c string? bytes? (listof (or/c string? bytes?))))
        (#:tolerance-seconds exact-integer?
         #:now exact-integer?)
        hash?)]))

(define paymos-webhook-signature-header "X-Webhook-Signature")
(define paymos-default-webhook-tolerance-seconds 300)
(define MAX-TOLERANCE-SECONDS 86400)
(define MAX-UNIX-TIMESTAMP 999999999999)
(define MAX-WEBHOOK-HEADER-BYTES 4096)
(define MAX-WEBHOOK-V1-SIGNATURES 16)

(define (control-or-c1-char? ch)
  (define code (char->integer ch))
  (or (<= code #x1f)
      (and (>= code #x7f) (<= code #x9f))))

(define (has-control-or-c1? s)
  (for/or ([ch (in-string s)])
    (control-or-c1-char? ch)))

(define (printable-ascii-char? ch)
  (define c (char->integer ch))
  (and (>= c #x20) (<= c #x7e)))

(define (ascii-ows-char? ch)
  (or (char=? ch #\space) (char=? ch #\tab)))

(define (trim-ascii-ows s)
  (define len (string-length s))
  (define start
    (let loop ([i 0])
      (if (and (< i len) (ascii-ows-char? (string-ref s i)))
          (loop (+ i 1))
          i)))
  (define end
    (let loop ([i len])
      (if (and (> i start) (ascii-ows-char? (string-ref s (- i 1))))
          (loop (- i 1))
          i)))
  (substring s start end))

(define (ascii-whitespace-byte? b)
  (or (= b #x20) (= b #x09) (= b #x0a) (= b #x0d)))

(define (ascii-digit? ch)
  (define c (char->integer ch))
  (and (>= c 48) (<= c 57)))

(define (lower-hex-char? ch)
  (define c (char->integer ch))
  (or (and (>= c 48) (<= c 57))
      (and (>= c 97) (<= c 102))))

;; Strict canonical positive Unix integer: 1..12 ASCII digits, no leading zero,
;; no trailing garbage, no signs, no whitespace.
(define (parse-strict-unix-timestamp s)
  (define len (string-length s))
  (and (>= len 1)
       (<= len 12)
       (let ([c0 (char->integer (string-ref s 0))])
         (and (>= c0 49) (<= c0 57)))
       (for/and ([i (in-range 1 len)])
         (ascii-digit? (string-ref s i)))
       (let ([n (string->number s)])
         (and (exact-integer? n)
              (>= n 1)
              (<= n MAX-UNIX-TIMESTAMP)
              n))))

(define (valid-secret-bytes? s)
  (cond
    [(string? s)
     (and (> (string-length (string-trim s)) 0)
          (not (has-control-or-c1? s)))]
    [(bytes? s)
     (and (> (bytes-length s) 0)
          (for/or ([b (in-bytes s)])
            (not (ascii-whitespace-byte? b))))]
    [else #f]))

(define (normalize-secrets secret-or-secrets)
  (define lst (if (list? secret-or-secrets) secret-or-secrets (list secret-or-secrets)))
  (if (or (null? lst)
          (not (for/and ([s (in-list lst)]) (valid-secret-bytes? s))))
      #f
      (for/list ([s (in-list lst)])
        (if (bytes? s) s (string->bytes/utf-8 s)))))

(define (parse-webhook-header-internal raw-header)
  (cond
    [(or (not (string? raw-header))
         (> (bytes-length (string->bytes/utf-8 raw-header)) MAX-WEBHOOK-HEADER-BYTES)
         (not (for/and ([ch (in-string raw-header)]) (printable-ascii-char? ch)))
         (zero? (string-length (trim-ascii-ows raw-header))))
     (values #f #f "Malformed X-Webhook-Signature header.")]
    [else
     (define parts (string-split raw-header "," #:trim? #f))
     (let loop ([rest parts] [ts #f] [rev-sigs '()] [v1-count 0])
       (cond
         [(null? rest)
          (if (and ts (pair? rev-sigs))
              (values ts (reverse rev-sigs) #f)
              (values #f #f "X-Webhook-Signature header must include t= and at least one v1= signature."))]
         [else
          (define part (trim-ascii-ows (car rest)))
          (cond
            [(zero? (string-length part))
             (values #f #f "X-Webhook-Signature contains an empty segment.")]
            [else
             (define eq-pos
               (for/first ([i (in-range (string-length part))]
                           #:when (char=? (string-ref part i) #\=))
                 i))
             (if (not eq-pos)
                 (values #f #f "X-Webhook-Signature segment is missing '='.")
                 (let ([k (substring part 0 eq-pos)]
                       [v (substring part (+ eq-pos 1))])
                   (cond
                     [(or (zero? (string-length k))
                          (zero? (string-length v))
                          (for/or ([ch (in-string k)]) (ascii-ows-char? ch))
                          (for/or ([ch (in-string v)]) (ascii-ows-char? ch)))
                      (values #f #f "X-Webhook-Signature contains an empty or whitespace-padded key or value.")]
                     [(string=? k "t")
                      (cond
                        [ts
                         (values #f #f "Duplicate timestamp in X-Webhook-Signature header.")]
                        [else
                         (define parsed-ts (parse-strict-unix-timestamp v))
                         (if parsed-ts
                             (loop (cdr rest) parsed-ts rev-sigs v1-count)
                             (values #f #f "Invalid timestamp in X-Webhook-Signature header."))])]
                     [(string=? k "v1")
                      (cond
                        [(>= v1-count MAX-WEBHOOK-V1-SIGNATURES)
                         (values #f #f "X-Webhook-Signature exceeds maximum allowed v1 signature entries.")]
                        [(and (= (string-length v) 64)
                              (for/and ([ch (in-string v)]) (lower-hex-char? ch)))
                         (loop (cdr rest) ts (cons v rev-sigs) (+ v1-count 1))]
                        [else
                         (values #f #f "Each v1 signature must be exactly 64 lowercase hexadecimal characters.")])]
                     [else
                      (loop (cdr rest) ts rev-sigs v1-count)])))])]))]))

(define (parse-webhook-signature-header raw-header)
  (define-values (ts sigs err-msg) (parse-webhook-header-internal raw-header))
  (when err-msg
    (raise-paymos-error err-msg #:code "webhook_malformed_header"))
  (values ts sigs))

(define (sign-webhook-payload secret timestamp raw-body)
  (unless (valid-secret-bytes? secret)
    (raise-paymos-error
     "Webhook secret must be non-empty and contain no control characters."
     #:code "configuration_error"))
  (unless (and (>= timestamp 1) (<= timestamp MAX-UNIX-TIMESTAMP))
    (raise-paymos-error
     "Webhook timestamp must be between 1 and 999999999999."
     #:code "validation_error"))
  (define prefix (string->bytes/utf-8 (string-append (number->string timestamp) ".")))
  (hmac-sha256-hex secret (bytes-append prefix raw-body)))

(define (build-webhook-signature-header primary-secret timestamp raw-body
                                        #:previous-secret [previous-secret #f])
  (define sig1 (sign-webhook-payload primary-secret timestamp raw-body))
  (define base (string-append "t=" (number->string timestamp) ",v1=" sig1))
  (if previous-secret
      (string-append base ",v1=" (sign-webhook-payload previous-secret timestamp raw-body))
      base))

;; Internal detailed verifier returning (values valid? error-code error-message).
;; Never discloses secrets or expected digests.
(define (verify-webhook-detailed raw-body signature-header secret-or-secrets
                                 tolerance-seconds now-sec)
  (define secrets (normalize-secrets secret-or-secrets))
  (cond
    [(not secrets)
     (values #f "webhook_empty_secret" "Webhook signing secret is not configured.")]
    [(or (< tolerance-seconds 0) (> tolerance-seconds MAX-TOLERANCE-SECONDS))
     (values #f "webhook_invalid_tolerance" "Webhook tolerance must be between 0 and 86400 seconds.")]
    [(or (< now-sec 1) (> now-sec MAX-UNIX-TIMESTAMP))
     (values #f "webhook_invalid_clock" "Reference Unix timestamp must be a positive integer.")]
    [(or (not (string? signature-header))
         (zero? (string-length (trim-ascii-ows signature-header))))
     (values #f "webhook_missing_signature" "Missing X-Webhook-Signature header.")]
    [else
     (define-values (ts sig-hexes parse-err)
       (parse-webhook-header-internal signature-header))
     (cond
       [parse-err
        (values #f "webhook_malformed_header" parse-err)]
       [(> (abs (- now-sec ts)) tolerance-seconds)
        (values #f
                "webhook_timestamp_out_of_tolerance"
                "Webhook timestamp is outside the allowed replay window.")]
       [else
        (define prefix (string->bytes/utf-8 (string-append (number->string ts) ".")))
        (define signed-payload (bytes-append prefix raw-body))
        (define candidate-digests
          (for/list ([h (in-list sig-hexes)])
            (hex->bytes h #:strict-lower? #t)))
        ;; Evaluate every (secret, candidate) pair without short-circuiting.
        (define matched?
          (for/fold ([acc #f]) ([sec (in-list secrets)])
            (define expected (hmac-sha256-bytes sec signed-payload))
            (for/fold ([inner-acc acc]) ([cand (in-list candidate-digests)])
              (define eq? (and (bytes? cand) (constant-time-bytes=? expected cand)))
              (or inner-acc eq?))))
        (if matched?
            (values #t #f #f)
            (values #f "webhook_signature_invalid" "Webhook signature does not match payload."))])]))

(define (verify-webhook-signature raw-body
                                  signature-header
                                  secret-or-secrets
                                  #:tolerance-seconds [tolerance-seconds paymos-default-webhook-tolerance-seconds]
                                  #:now [now (current-seconds)])
  (define-values (ok? _code _msg)
    (verify-webhook-detailed raw-body signature-header secret-or-secrets tolerance-seconds now))
  ok?)

(define (strict-bytes->jsexpr raw-body)
  (define in (open-input-bytes raw-body))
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

(define (parse-verified-webhook raw-body
                                signature-header
                                secret-or-secrets
                                #:tolerance-seconds [tolerance-seconds paymos-default-webhook-tolerance-seconds]
                                #:now [now (current-seconds)])
  (define-values (ok? err-code err-msg)
    (verify-webhook-detailed raw-body signature-header secret-or-secrets tolerance-seconds now))
  (unless ok?
    (raise-paymos-error err-msg #:code err-code))
  ;; Strict UTF-8 check before JSON decoding.
  (with-handlers ([exn:fail?
                   (lambda (_)
                     (raise-paymos-error
                      "Webhook body is not valid UTF-8."
                      #:code "webhook_invalid_utf8"))])
    (bytes->string/utf-8 raw-body))
  (define decoded
    (with-handlers ([exn:fail?
                     (lambda (_)
                       (raise-paymos-error
                        "Webhook body is not valid JSON."
                        #:code "webhook_invalid_json"))])
      (strict-bytes->jsexpr raw-body)))
  (unless (hash? decoded)
    (raise-paymos-error
     "Webhook payload must be a JSON object."
     #:code "webhook_invalid_envelope"))
  (define event-id (hash-ref decoded 'event_id #f))
  (define event-type (hash-ref decoded 'event_type #f))
  (define version (hash-ref decoded 'version #f))
  (define occurred-at (hash-ref decoded 'occurred_at #f))
  (define data (hash-ref decoded 'data #f))
  (unless (and (string? event-id) (> (string-length (string-trim event-id)) 0)
               (string? event-type) (> (string-length (string-trim event-type)) 0)
               (exact-integer? version) (>= version 1)
               (exact-integer? occurred-at) (>= occurred-at 0)
               (hash? data))
    (raise-paymos-error
     "Webhook event envelope is missing required fields or has invalid types."
     #:code "webhook_invalid_envelope"))
  decoded)
