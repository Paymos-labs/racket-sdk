#lang racket/base

(require racket/contract/base)

(provide
 (struct-out exn:fail:paymos)
 (contract-out
  [raise-paymos-error
   (->* (string?)
        (#:status (or/c exact-integer? #f)
         #:code (or/c string? #f)
         #:raw-body (or/c string? #f))
        any)]))

;; Structured error raised by Paymos SDK client, signing, validation,
;; and verified-webhook operations. Never carries api-secret values.
(struct exn:fail:paymos exn:fail (status code message raw-body)
  #:transparent)

(define (raise-paymos-error msg
                            #:status [status #f]
                            #:code [code #f]
                            #:raw-body [raw-body #f])
  (raise
   (exn:fail:paymos
    msg
    (current-continuation-marks)
    status
    code
    msg
    raw-body)))
