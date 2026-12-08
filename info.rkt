#lang info

(define collection "paymos-sdk")
(define version "1.0")
(define license 'MIT)
(define pkg-desc "Official Paymos Merchant API SDK and HMAC-SHA256 webhook verifier for Racket")
(define pkg-authors '(paymos))
(define deps '("base"))
(define build-deps '("scribble-lib" "racket-doc" "rackunit-lib"))
(define scribblings '(("scribblings/paymos-sdk.scrbl" ())))
(define test-omit-paths '("scribblings"))
