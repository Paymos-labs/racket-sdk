#lang racket/base

;; Pure-Racket RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64,
;; hexadecimal codecs, and constant-time byte comparison.
;; Zero external or native FFI dependencies.

(require racket/contract/base)

(provide
 (contract-out
  [sha256-bytes (-> (or/c bytes? string?) bytes?)]
  [sha256-hex (-> (or/c bytes? string?) string?)]
  [hmac-sha256-bytes (-> (or/c bytes? string?) (or/c bytes? string?) bytes?)]
  [hmac-sha256-hex (-> (or/c bytes? string?) (or/c bytes? string?) string?)]
  [hmac-sha256-base64 (-> (or/c bytes? string?) (or/c bytes? string?) string?)]
  [bytes->hex (-> bytes? string?)]
  [hex->bytes (->* (string?) (#:strict-lower? boolean?) (or/c bytes? #f))]
  [bytes->base64 (-> bytes? string?)]
  [constant-time-bytes=? (-> bytes? bytes? boolean?)]
  [constant-time-string=? (-> string? string? boolean?)]))

(define MASK32 #xffffffff)

(define (u32 x)
  (bitwise-and x MASK32))

(define (rotr32 x n)
  (bitwise-ior
   (arithmetic-shift x (- n))
   (bitwise-and (arithmetic-shift x (- 32 n)) MASK32)))

(define (shr32 x n)
  (arithmetic-shift x (- n)))

;; RFC 6234 section 4.2.2 SHA-256 round constants (first 32 bits of the
;; fractional parts of the cube roots of the first 64 primes).
(define SHA256-K
  #(#x428a2f98 #x71374491 #xb5c0fbcf #xe9b5dba5
    #x3956c25b #x59f111f1 #x923f82a4 #xab1c5ed5
    #xd807aa98 #x12835b01 #x243185be #x550c7dc3
    #x72be5d74 #x80deb1fe #x9bdc06a7 #xc19bf174
    #xe49b69c1 #xefbe4786 #x0fc19dc6 #x240ca1cc
    #x2de92c6f #x4a7484aa #x5cb0a9dc #x76f988da
    #x983e5152 #xa831c66d #xb00327c8 #xbf597fc7
    #xc6e00bf3 #xd5a79147 #x06ca6351 #x14292967
    #x27b70a85 #x2e1b2138 #x4d2c6dfc #x53380d13
    #x650a7354 #x766a0abb #x81c2c92e #x92722c85
    #xa2bfe8a1 #xa81a664b #xc24b8b70 #xc76c51a3
    #xd192e819 #xd6990624 #xf40e3585 #x106aa070
    #x19a4c116 #x1e376c08 #x2748774c #x34b0bcb5
    #x391c0cb3 #x4ed8aa4a #x5b9cca4f #x682e6ff3
    #x748f82ee #x78a5636f #x84c87814 #x8cc70208
    #x90befffa #xa4506ceb #xbef9a3f7 #xc67178f2))

(define (ensure-bytes x)
  (if (bytes? x) x (string->bytes/utf-8 x)))

(define (read-be-u32 bs offset)
  (bitwise-ior
   (arithmetic-shift (bytes-ref bs offset) 24)
   (arithmetic-shift (bytes-ref bs (+ offset 1)) 16)
   (arithmetic-shift (bytes-ref bs (+ offset 2)) 8)
   (bytes-ref bs (+ offset 3))))

(define (write-be-u32! bs offset val)
  (bytes-set! bs offset (bitwise-and (arithmetic-shift val -24) #xff))
  (bytes-set! bs (+ offset 1) (bitwise-and (arithmetic-shift val -16) #xff))
  (bytes-set! bs (+ offset 2) (bitwise-and (arithmetic-shift val -8) #xff))
  (bytes-set! bs (+ offset 3) (bitwise-and val #xff)))

(define (sha256-pad msg)
  (define len (bytes-length msg))
  (define bit-len (* len 8))
  (define rem (modulo (+ len 1) 64))
  (define pad-zeros (modulo (- 56 rem) 64))
  (define total-len (+ len 1 pad-zeros 8))
  (define out (make-bytes total-len 0))
  (bytes-copy! out 0 msg)
  (bytes-set! out len #x80)
  (define len-pos (- total-len 8))
  (for ([i (in-range 8)])
    (define shift (* (- 7 i) 8))
    (bytes-set! out (+ len-pos i) (bitwise-and (arithmetic-shift bit-len (- shift)) #xff)))
  out)

(define (sha256-bytes input)
  (define padded (sha256-pad (ensure-bytes input)))
  (define padded-len (bytes-length padded))
  (define w (make-vector 64 0))
  (let block-loop ([offset 0]
                   [h0 #x6a09e667]
                   [h1 #xbb67ae85]
                   [h2 #x3c6ef372]
                   [h3 #xa54ff53a]
                   [h4 #x510e527f]
                   [h5 #x9b05688c]
                   [h6 #x1f83d9ab]
                   [h7 #x5be0cd19])
    (if (= offset padded-len)
        (let ([digest (make-bytes 32 0)])
          (write-be-u32! digest 0 h0)
          (write-be-u32! digest 4 h1)
          (write-be-u32! digest 8 h2)
          (write-be-u32! digest 12 h3)
          (write-be-u32! digest 16 h4)
          (write-be-u32! digest 20 h5)
          (write-be-u32! digest 24 h6)
          (write-be-u32! digest 28 h7)
          digest)
        (begin
          (for ([i (in-range 16)])
            (vector-set! w i (read-be-u32 padded (+ offset (* i 4)))))
          (for ([i (in-range 16 64)])
            (define w15 (vector-ref w (- i 15)))
            (define w2 (vector-ref w (- i 2)))
            (define s0 (bitwise-xor (rotr32 w15 7) (rotr32 w15 18) (shr32 w15 3)))
            (define s1 (bitwise-xor (rotr32 w2 17) (rotr32 w2 19) (shr32 w2 10)))
            (vector-set! w i (u32 (+ (vector-ref w (- i 16)) s0 (vector-ref w (- i 7)) s1))))
          (let round-loop ([i 0]
                           [a h0] [b h1] [c h2] [d h3]
                           [e h4] [f h5] [g h6] [h h7])
            (if (= i 64)
                (block-loop (+ offset 64)
                            (u32 (+ h0 a))
                            (u32 (+ h1 b))
                            (u32 (+ h2 c))
                            (u32 (+ h3 d))
                            (u32 (+ h4 e))
                            (u32 (+ h5 f))
                            (u32 (+ h6 g))
                            (u32 (+ h7 h)))
                (let* ([S1 (bitwise-xor (rotr32 e 6) (rotr32 e 11) (rotr32 e 25))]
                       [ch (bitwise-xor (bitwise-and e f)
                                        (bitwise-and (u32 (bitwise-not e)) g))]
                       [temp1 (u32 (+ h S1 ch (vector-ref SHA256-K i) (vector-ref w i)))]
                       [S0 (bitwise-xor (rotr32 a 2) (rotr32 a 13) (rotr32 a 22))]
                       [maj (bitwise-xor (bitwise-and a b)
                                         (bitwise-and a c)
                                         (bitwise-and b c))]
                       [temp2 (u32 (+ S0 maj))])
                  (round-loop (+ i 1)
                              (u32 (+ temp1 temp2))
                              a
                              b
                              c
                              (u32 (+ d temp1))
                              e
                              f
                              g))))))))

(define HEX-DIGITS "0123456789abcdef")

(define (bytes->hex bs)
  (define len (bytes-length bs))
  (define out (make-string (* len 2)))
  (for ([i (in-range len)])
    (define b (bytes-ref bs i))
    (string-set! out (* i 2) (string-ref HEX-DIGITS (arithmetic-shift b -4)))
    (string-set! out (+ (* i 2) 1) (string-ref HEX-DIGITS (bitwise-and b #x0f))))
  out)

(define (hex-char->nibble ch strict-lower?)
  (define code (char->integer ch))
  (cond
    [(and (>= code 48) (<= code 57)) (- code 48)]
    [(and (>= code 97) (<= code 102)) (+ 10 (- code 97))]
    [(and (not strict-lower?) (>= code 65) (<= code 70)) (+ 10 (- code 65))]
    [else #f]))

(define (hex->bytes s #:strict-lower? [strict-lower? #f])
  (define len (string-length s))
  (if (odd? len)
      #f
      (let ([out (make-bytes (quotient len 2) 0)])
        (let loop ([i 0])
          (if (= i len)
              out
              (let ([hi (hex-char->nibble (string-ref s i) strict-lower?)]
                    [lo (hex-char->nibble (string-ref s (+ i 1)) strict-lower?)])
                (if (and hi lo)
                    (begin
                      (bytes-set! out (quotient i 2) (bitwise-ior (arithmetic-shift hi 4) lo))
                      (loop (+ i 2)))
                    #f)))))))

(define BASE64-ALPHABET
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(define (bytes->base64 bs)
  (define len (bytes-length bs))
  (define out-len (* 4 (quotient (+ len 2) 3)))
  (define out (make-string out-len #\=))
  (let loop ([i 0] [j 0])
    (cond
      [(>= i len) out]
      [else
       (define b0 (bytes-ref bs i))
       (define has1 (< (+ i 1) len))
       (define has2 (< (+ i 2) len))
       (define b1 (if has1 (bytes-ref bs (+ i 1)) 0))
       (define b2 (if has2 (bytes-ref bs (+ i 2)) 0))
       (define n (bitwise-ior (arithmetic-shift b0 16)
                              (arithmetic-shift b1 8)
                              b2))
       (string-set! out j (string-ref BASE64-ALPHABET (bitwise-and (arithmetic-shift n -18) #x3f)))
       (string-set! out (+ j 1) (string-ref BASE64-ALPHABET (bitwise-and (arithmetic-shift n -12) #x3f)))
       (when has1
         (string-set! out (+ j 2) (string-ref BASE64-ALPHABET (bitwise-and (arithmetic-shift n -6) #x3f))))
       (when has2
         (string-set! out (+ j 3) (string-ref BASE64-ALPHABET (bitwise-and n #x3f))))
       (loop (+ i 3) (+ j 4))])))

(define (sha256-hex input)
  (bytes->hex (sha256-bytes input)))

;; RFC 2104 HMAC-SHA256 (block size = 64 bytes).
(define (hmac-sha256-bytes key msg)
  (define key-raw (ensure-bytes key))
  (define msg-raw (ensure-bytes msg))
  (define k0 (if (> (bytes-length key-raw) 64)
                 (sha256-bytes key-raw)
                 key-raw))
  (define ipad (make-bytes 64 #x36))
  (define opad (make-bytes 64 #x5c))
  (for ([i (in-range (bytes-length k0))])
    (define kb (bytes-ref k0 i))
    (bytes-set! ipad i (bitwise-xor kb #x36))
    (bytes-set! opad i (bitwise-xor kb #x5c)))
  (define inner (sha256-bytes (bytes-append ipad msg-raw)))
  (sha256-bytes (bytes-append opad inner)))

(define (hmac-sha256-hex key msg)
  (bytes->hex (hmac-sha256-bytes key msg)))

(define (hmac-sha256-base64 key msg)
  (bytes->base64 (hmac-sha256-bytes key msg)))

;; Constant-time comparison: always iterates through full max length without
;; short-circuiting on content mismatch.
(define (constant-time-bytes=? a b)
  (define len-a (bytes-length a))
  (define len-b (bytes-length b))
  (define max-len (max len-a len-b))
  (let loop ([i 0] [diff (bitwise-xor len-a len-b)])
    (if (= i max-len)
        (zero? diff)
        (let ([ba (if (< i len-a) (bytes-ref a i) 0)]
              [bb (if (< i len-b) (bytes-ref b i) 0)])
          (loop (+ i 1) (bitwise-ior diff (bitwise-xor ba bb)))))))

(define (constant-time-string=? a b)
  (constant-time-bytes=? (string->bytes/utf-8 a)
                         (string->bytes/utf-8 b)))
