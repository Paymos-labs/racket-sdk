#lang racket/base

;; Canonical Paymos Merchant API request signing (HMAC-SHA256),
;; RFC 3986 percent-encoding, canonical query formatting, and
;; strict anti-SSRF HTTPS base URL and path validation.

(require racket/contract/base
         racket/list
         racket/string
         "private/exn.rkt"
         "private/hmac.rkt")

(provide
 (contract-out
  [paymos-default-base-url string?]
  [paymos-timestamp-header string?]
  [rfc3986-encode (-> string? string?)]
  [encode-path-segment (-> string? string?)]
  [canonicalize-query
   (-> (or/c #f
             string?
             hash?
             (listof (cons/c (or/c string? symbol?) any/c)))
       string?)]
  [validate-base-url (-> string? string?)]
  [validate-request-path (-> string? string?)]
  [canonical-request-payload
   (->* ((or/c exact-positive-integer? string?)
         (or/c string? symbol?)
         string?)
        (string?
         (or/c bytes? string? #f))
        string?)]
  [sign-request
   (->* (string?
         (or/c exact-positive-integer? string?)
         (or/c string? symbol?)
         string?)
        (string?
         (or/c bytes? string? #f))
        string?)]
  [authorization-header
   (->* (string?
         string?
         (or/c exact-positive-integer? string?)
         (or/c string? symbol?)
         string?)
        (string?
         (or/c bytes? string? #f))
        string?)]
  [signed-request-headers
   (->* (string?
         string?
         (or/c exact-positive-integer? string?)
         (or/c string? symbol?)
         string?)
        (string?
         (or/c bytes? string? #f))
        (hash/c string? string?))]))

(define paymos-default-base-url "https://api.paymos.io")
(define paymos-timestamp-header "X-Request-Timestamp")
(define MAX-UNIX-TIMESTAMP 999999999999)

(define UPPER-HEX "0123456789ABCDEF")

;; ---------------------------------------------------------------------------
;; Character & credential validators (never leak secrets in error messages)
;; ---------------------------------------------------------------------------

(define (control-or-c1-char? ch)
  (define code (char->integer ch))
  (or (<= code #x1f)
      (and (>= code #x7f) (<= code #x9f))))

(define (has-control-or-c1? s)
  (for/or ([ch (in-string s)])
    (control-or-c1-char? ch)))

(define (ascii-string? s)
  (for/and ([ch (in-string s)])
    (< (char->integer ch) 128)))

(define (ascii-digit? ch)
  (define c (char->integer ch))
  (and (>= c 48) (<= c 57)))

(define (ascii-alpha? ch)
  (define c (char->integer ch))
  (or (and (>= c 65) (<= c 90))
      (and (>= c 97) (<= c 122))))

(define (lower-ascii-alpha? ch)
  (define c (char->integer ch))
  (and (>= c 97) (<= c 122)))

(define (ascii-hex-digit? ch)
  (define c (char->integer ch))
  (or (and (>= c 48) (<= c 57))
      (and (>= c 65) (<= c 70))
      (and (>= c 97) (<= c 102))))

(define (validate-api-key! api-key)
  (when (or (zero? (string-length api-key))
            (not (for/and ([ch (in-string api-key)])
                   (define c (char->integer ch))
                   (and (>= c #x21) (<= c #x7e) (not (char=? ch #\:))))))
    (raise-paymos-error
     "api-key must be non-empty printable ASCII without whitespace, colons, or control characters."
     #:code "configuration_error"))
  api-key)

(define (validate-api-secret! api-secret)
  (when (or (zero? (string-length (string-trim api-secret)))
            (has-control-or-c1? api-secret))
    (raise-paymos-error
     "api-secret must be non-empty and contain no control characters."
     #:code "configuration_error"))
  api-secret)

(define (canonical-positive-unix-ts-string? s)
  (define len (string-length s))
  (and (>= len 1)
       (<= len 12)
       (let ([c0 (char->integer (string-ref s 0))])
         (and (>= c0 49) (<= c0 57)))
       (for/and ([i (in-range 1 len)])
         (ascii-digit? (string-ref s i)))))

(define (normalize-timestamp! ts)
  (cond
    [(exact-integer? ts)
     (unless (and (>= ts 1) (<= ts MAX-UNIX-TIMESTAMP))
       (raise-paymos-error
        "Request timestamp must be a positive Unix integer between 1 and 999999999999."
        #:code "validation_error"))
     (number->string ts)]
    [(string? ts)
     (unless (canonical-positive-unix-ts-string? ts)
       (raise-paymos-error
        "Request timestamp must be a canonical positive Unix integer string (1 to 12 ASCII digits, no leading zeros)."
        #:code "validation_error"))
     ts]
    [else
     (raise-paymos-error
      "Request timestamp must be a positive Unix integer or canonical integer string."
      #:code "validation_error")]))

(define (normalize-http-method! method)
  (define raw (if (symbol? method) (symbol->string method) method))
  (when (or (zero? (string-length raw))
            (not (for/and ([ch (in-string raw)]) (ascii-alpha? ch))))
    (raise-paymos-error
     "HTTP method must be a non-empty ASCII alphabetic token."
     #:code "validation_error"))
  (string-upcase raw))

;; ---------------------------------------------------------------------------
;; RFC 3986 percent-encoding & query canonicalization
;; ---------------------------------------------------------------------------

(define (rfc3986-unreserved-byte? b)
  (or (and (>= b #x41) (<= b #x5a))
      (and (>= b #x61) (<= b #x7a))
      (and (>= b #x30) (<= b #x39))
      (= b #x2d) ; -
      (= b #x2e) ; .
      (= b #x5f) ; _
      (= b #x7e))) ; ~

(define (rfc3986-encode s)
  (define bs (string->bytes/utf-8 s))
  (define out (open-output-string))
  (for ([b (in-bytes bs)])
    (if (rfc3986-unreserved-byte? b)
        (write-char (integer->char b) out)
        (begin
          (write-char #\% out)
          (write-char (string-ref UPPER-HEX (arithmetic-shift b -4)) out)
          (write-char (string-ref UPPER-HEX (bitwise-and b #x0f)) out))))
  (get-output-string out))

(define (encode-path-segment raw)
  (when (has-control-or-c1? raw)
    (raise-paymos-error
     "Path identifier must not contain control characters."
     #:code "validation_error"))
  (define clean (string-trim raw))
  (when (or (zero? (string-length clean))
            (string=? clean ".")
            (string=? clean "..")
            (for/or ([ch (in-string clean)])
              (or (char=? ch #\/) (char=? ch #\\))))
    (raise-paymos-error
     "Path identifier must be a non-empty single path segment."
     #:code "validation_error"))
  (rfc3986-encode clean))

(define (hex-nibble-byte b)
  (cond
    [(and (>= b #x30) (<= b #x39)) (- b #x30)]
    [(and (>= b #x61) (<= b #x66)) (+ 10 (- b #x61))]
    [(and (>= b #x41) (<= b #x46)) (+ 10 (- b #x41))]
    [else #f]))

(define (percent-decode-strict-utf8 raw)
  (define bs (string->bytes/utf-8 raw))
  (define len (bytes-length bs))
  (define out (open-output-bytes))
  (let loop ([i 0])
    (cond
      [(= i len)
       (with-handlers ([exn:fail?
                        (lambda (_)
                          (raise-paymos-error
                           "URI component contains invalid UTF-8 percent-encoding."
                           #:code "validation_error"))])
         (bytes->string/utf-8 (get-output-bytes out)))]
      [(= (bytes-ref bs i) #x25)
       (when (> (+ i 3) len)
         (raise-paymos-error
          "URI component contains truncated percent-encoding."
          #:code "validation_error"))
       (define hi (hex-nibble-byte (bytes-ref bs (+ i 1))))
       (define lo (hex-nibble-byte (bytes-ref bs (+ i 2))))
       (unless (and hi lo)
         (raise-paymos-error
          "URI component contains malformed percent-encoding."
          #:code "validation_error"))
       (write-byte (bitwise-ior (arithmetic-shift hi 4) lo) out)
       (loop (+ i 3))]
      [else
       (write-byte (bytes-ref bs i) out)
       (loop (+ i 1))])))

(define (validate-request-path path)
  (when (or (zero? (string-length path))
            (not (ascii-string? path))
            (not (string-prefix? path "/"))
            (string-prefix? path "//")
            (for/or ([ch (in-string path)])
              (or (control-or-c1-char? ch)
                  (char-whitespace? ch)
                  (char=? ch #\?)
                  (char=? ch #\#)
                  (char=? ch #\\))))
    (raise-paymos-error
     "Request path must be ASCII, start with a single '/', and contain no '?', '#', '\\', whitespace, or control characters."
     #:code "validation_error"))
  (for ([seg (in-list (string-split path "/" #:trim? #f))])
    (when (or (string=? seg ".") (string=? seg ".."))
      (raise-paymos-error
       "Request path must not contain dot traversal segments."
       #:code "validation_error"))
    (define decoded (percent-decode-strict-utf8 seg))
    (when (or (string=? decoded ".")
              (string=? decoded "..")
              (for/or ([ch (in-string decoded)])
                (or (char=? ch #\/)
                    (char=? ch #\\)
                    (control-or-c1-char? ch))))
      (raise-paymos-error
       "Request path contains disallowed percent-encoded traversal, separator, or control characters."
       #:code "validation_error")))
  path)

(define (has-valid-percent-escapes? s)
  (define len (string-length s))
  (let loop ([i 0])
    (cond
      [(= i len) #t]
      [(char=? (string-ref s i) #\%)
       (and (<= (+ i 3) len)
            (ascii-hex-digit? (string-ref s (+ i 1)))
            (ascii-hex-digit? (string-ref s (+ i 2)))
            (loop (+ i 3)))]
      [else (loop (+ i 1))])))

(define (validate-raw-query raw)
  (cond
    [(or (not raw) (string=? raw "") (string=? raw "?")) ""]
    [else
     (when (or (not (ascii-string? raw))
               (for/or ([ch (in-string raw)])
                 (or (control-or-c1-char? ch)
                     (char-whitespace? ch)
                     (char=? ch #\#))))
       (raise-paymos-error
        "Request query must be ASCII and contain no '#', whitespace, or control characters."
        #:code "validation_error"))
     (define stripped (if (string-prefix? raw "?") (substring raw 1) raw))
     (cond
       [(zero? (string-length stripped)) ""]
       [(string-contains? stripped "?")
        (raise-paymos-error
         "Request query must not contain multiple '?' characters."
         #:code "validation_error")]
       [(not (has-valid-percent-escapes? stripped))
        (raise-paymos-error
         "Request query contains malformed percent-encoding."
         #:code "validation_error")]
       [else (string-append "?" stripped)])]))

(define (query-key->string k)
  (define s (if (symbol? k) (symbol->string k) k))
  (when (or (not (string? s))
            (zero? (string-length s))
            (has-control-or-c1? s))
    (raise-paymos-error
     "Query parameter keys must be non-empty strings or symbols without control characters."
     #:code "validation_error"))
  s)

(define (query-scalar->string v)
  (cond
    [(string? v)
     (when (or (zero? (string-length v)) (has-control-or-c1? v))
       (raise-paymos-error
        "Query parameter values must be non-empty strings without control characters."
        #:code "validation_error"))
     v]
    [(symbol? v)
     (query-scalar->string (symbol->string v))]
    [(exact-integer? v)
     (number->string v)]
    [(boolean? v)
     (if v "true" "false")]
    [else
     (raise-paymos-error
      "Unsupported query parameter value type."
      #:code "validation_error")]))

(define (expand-query-pairs entries)
  (apply append
         (for/list ([entry (in-list entries)])
           (define k (query-key->string (car entry)))
           (define v (cdr entry))
           (cond
             [(list? v)
              (when (null? v)
                (raise-paymos-error
                 (format "Query parameter list for '~a' cannot be empty." k)
                 #:code "validation_error"))
              (for/list ([item (in-list v)])
                (cons k (query-scalar->string item)))]
             [else
              (list (cons k (query-scalar->string v)))]))))

(define (canonicalize-query-pairs pairs)
  (if (null? pairs)
      ""
      (let* ([sorted (sort pairs
                           (lambda (a b)
                             (or (string<? (car a) (car b))
                                 (and (string=? (car a) (car b))
                                      (string<? (cdr a) (cdr b))))))]
             [encoded (for/list ([p (in-list sorted)])
                        (string-append (rfc3986-encode (car p))
                                       "="
                                       (rfc3986-encode (cdr p))))])
        (string-append "?" (string-join encoded "&")))))

(define (canonicalize-query query)
  (cond
    [(not query) ""]
    [(string? query)
     (define validated (validate-raw-query query))
     (if (string=? validated "")
         ""
         (let* ([stripped (substring validated 1)]
                [segments (string-split stripped "&" #:trim? #f)]
                [pairs
                 (for/list ([seg (in-list segments)])
                   (when (zero? (string-length seg))
                     (raise-paymos-error
                      "Query string must not contain empty parameter segments."
                      #:code "validation_error"))
                   (define eq-pos
                     (for/first ([i (in-range (string-length seg))]
                                 #:when (char=? (string-ref seg i) #\=))
                       i))
                   (unless eq-pos
                     (raise-paymos-error
                      "Each query parameter must be formatted as key=value."
                      #:code "validation_error"))
                   (define rk (substring seg 0 eq-pos))
                   (define rv (substring seg (+ eq-pos 1)))
                   (when (or (zero? (string-length rk)) (zero? (string-length rv)))
                     (raise-paymos-error
                      "Query parameters must have non-empty keys and values."
                      #:code "validation_error"))
                   (cons (percent-decode-strict-utf8 rk)
                         (percent-decode-strict-utf8 rv)))])
           (canonicalize-query-pairs pairs)))]
    [(hash? query)
     (define raw-entries
       (for/list ([(k v) (in-hash query)]
                  #:when (not (void? v)))
         (cons k v)))
     (canonicalize-query-pairs (expand-query-pairs raw-entries))]
    [(list? query)
     (canonicalize-query-pairs (expand-query-pairs query))]
    [else
     (raise-paymos-error
      "Query must be #f, a query string, a hash, or an association list."
      #:code "validation_error")]))

;; ---------------------------------------------------------------------------
;; Anti-SSRF HTTPS base URL validation
;; ---------------------------------------------------------------------------

(define FORBIDDEN-SANDBOX-HOSTS
  (list
   "sandbox-api.paymos.io" ; never allow separate sandbox host
   "api.sandbox.paymos.io" ; never allow separate sandbox host
   "sandbox.api.paymos.io"
   "test-api.paymos.io"))

(define BLOCKED-HOSTS
  (append
   '("localhost"
     "ip6-localhost"
     "ip6-loopback"
     "localhost.localdomain")
   FORBIDDEN-SANDBOX-HOSTS))

(define BLOCKED-HOST-SUFFIXES
  '(".localhost"
    ".local"
    ".internal"
    ".home.arpa"
    ".localdomain"
    ".lan"
    ".arpa"
    ".corp"
    ".intranet"
    ".private"
    ".localnet"))

(define (valid-dns-label? lbl)
  (define len (string-length lbl))
  (and (>= len 1)
       (<= len 63)
       (let ([c0 (string-ref lbl 0)]
             [cn (string-ref lbl (- len 1))])
         (and (or (lower-ascii-alpha? c0) (ascii-digit? c0))
              (or (lower-ascii-alpha? cn) (ascii-digit? cn))
              (for/and ([ch (in-string lbl)])
                (or (lower-ascii-alpha? ch)
                    (ascii-digit? ch)
                    (char=? ch #\-)))))))

(define (valid-icann-tld? tld)
  (define len (string-length tld))
  (or (and (>= len 2)
           (<= len 63)
           (for/and ([ch (in-string tld)]) (lower-ascii-alpha? ch)))
      (and (string-prefix? tld "xn--")
           (> len 4)
           (<= len 63)
           (valid-dns-label? tld)
           ;; Punycode TLD body must contain at least one alphanumeric char after xn--
           (for/and ([ch (in-string (substring tld 4))])
             (or (lower-ascii-alpha? ch) (ascii-digit? ch) (char=? ch #\-))))))

(define (valid-public-dns-host? host)
  (define len (string-length host))
  (and (> len 0)
       (<= len 253)
       (not (string-prefix? host "."))
       (not (string-suffix? host "."))
       (not (string-contains? host ".."))
       (not (member host BLOCKED-HOSTS))
       (not (for/or ([suf (in-list BLOCKED-HOST-SUFFIXES)])
              (string-suffix? host suf)))
       (let ([labels (string-split host "." #:trim? #f)])
         (and (>= (length labels) 2)
              (for/and ([lbl (in-list labels)]) (valid-dns-label? lbl))
              (valid-icann-tld? (last labels))))))

(define (parse-canonical-port raw-port)
  (define len (string-length raw-port))
  (and (>= len 1)
       (<= len 5)
       (let ([c0 (char->integer (string-ref raw-port 0))])
         (and (>= c0 49) (<= c0 57)))
       (for/and ([i (in-range 1 len)])
         (ascii-digit? (string-ref raw-port i)))
       (let ([n (string->number raw-port)])
         (and (exact-integer? n) (>= n 1) (<= n 65535) n))))

(define (validate-base-url raw)
  (define (fail!)
    (raise-paymos-error
     "Invalid base-url: must be a public root https:// DNS URL without userinfo, query, fragment, IP literal, or non-root path."
     #:code "configuration_error"))
  (when (or (zero? (string-length raw))
            (not (ascii-string? raw))
            (not (string=? raw (string-trim raw)))
            (for/or ([ch (in-string raw)])
              (or (control-or-c1-char? ch)
                  (char-whitespace? ch)
                  (char=? ch #\\)
                  (char=? ch #\?)
                  (char=? ch #\#))))
    (fail!))
  (unless (and (>= (string-length raw) 8)
               (string=? (string-downcase (substring raw 0 8)) "https://"))
    (fail!))
  (define after-scheme (substring raw 8))
  (define slash-pos
    (for/first ([i (in-range (string-length after-scheme))]
                #:when (char=? (string-ref after-scheme i) #\/))
      i))
  (define raw-auth (if slash-pos (substring after-scheme 0 slash-pos) after-scheme))
  (define raw-path (if slash-pos (substring after-scheme slash-pos) ""))
  (when (or (and (not (string=? raw-path "")) (not (string=? raw-path "/")))
            (zero? (string-length raw-auth))
            (for/or ([ch (in-string raw-auth)])
              (or (char=? ch #\@) (char=? ch #\[) (char=? ch #\]) (char=? ch #\%))))
    (fail!))
  (define auth-parts (string-split raw-auth ":" #:trim? #f))
  (define-values (raw-host port-num)
    (cond
      [(= (length auth-parts) 1)
       (values (first auth-parts) #f)]
      [(= (length auth-parts) 2)
       (define p (parse-canonical-port (second auth-parts)))
       (unless p (fail!))
       (values (first auth-parts) p)]
      [else (fail!)]))
  (define host (string-downcase raw-host))
  (when (member host FORBIDDEN-SANDBOX-HOSTS)
    (raise-paymos-error
     "Invalid base-url: Paymos has no separate sandbox host; both Sandbox and Production credentials use https://api.paymos.io."
     #:code "configuration_error"))
  (unless (valid-public-dns-host? host)
    (fail!))
  (if (and port-num (not (= port-num 443)))
      (format "https://~a:~a" host port-num)
      (format "https://~a" host)))

;; ---------------------------------------------------------------------------
;; Canonical Paymos Request Signing (HMAC-SHA256)
;; ---------------------------------------------------------------------------

(define (body->bytes body)
  (cond
    [(not body) #""]
    [(bytes? body) body]
    [(string? body) (string->bytes/utf-8 body)]
    [else
     (raise-paymos-error
      "Request body must be bytes?, string?, or #f."
      #:code "validation_error")]))

(define (canonical-request-payload timestamp method path [query ""] [body #""])
  (define ts-str (normalize-timestamp! timestamp))
  (define upper-method (normalize-http-method! method))
  (define clean-path (validate-request-path path))
  (define clean-query (validate-raw-query query))
  (define raw-body (body->bytes body))
  ;; Per Paymos contract: body_hash is EMPTY STRING "" when body is empty,
  ;; never sha256("").
  (define body-hash
    (if (zero? (bytes-length raw-body))
        ""
        (sha256-hex raw-body)))
  (string-join (list ts-str upper-method clean-path clean-query body-hash) "\n"))

(define (sign-request api-secret timestamp method path [query ""] [body #""])
  (validate-api-secret! api-secret)
  (define payload (canonical-request-payload timestamp method path query body))
  (hmac-sha256-base64 api-secret payload))

(define (authorization-header api-key api-secret timestamp method path [query ""] [body #""])
  (validate-api-key! api-key)
  (define sig (sign-request api-secret timestamp method path query body))
  (string-append "HMAC-SHA256 " api-key ":" sig))

(define (signed-request-headers api-key api-secret timestamp method path [query ""] [body #""])
  (define ts-str (normalize-timestamp! timestamp))
  (define auth (authorization-header api-key api-secret ts-str method path query body))
  (hash "Authorization" auth
        paymos-timestamp-header ts-str))
