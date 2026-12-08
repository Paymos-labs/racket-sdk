#lang racket/base

;; Comprehensive RackUnit test suite for paymos-sdk.
;; Pins RFC 6234 SHA-256, RFC 4231 HMAC-SHA256, all 4 canonical Paymos
;; conformance vectors from contract.json, TON webhook vectors, constant-time
;; comparison, webhook fail-closed guards, anti-SSRF base URL checks,
;; secret redaction, and mocked end-to-end Merchant API client calls.

(module+ test
  (require rackunit
           racket/format
           racket/string
           json
           paymos-sdk
           paymos-sdk/private/hmac)

  ;; -------------------------------------------------------------------------
  ;; 1. RFC 6234 SHA-256 & RFC 4231 HMAC-SHA256 Primitive Tests
  ;; -------------------------------------------------------------------------

  (test-case "SHA-256 standard vectors and block padding boundaries"
    (check-equal?
     (sha256-hex #"")
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    (check-equal?
     (sha256-hex #"abc")
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    ;; 56-byte input forces 2-block padding boundary
    (check-equal?
     (sha256-hex #"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    ;; 112-byte input forces 3-block padding boundary
    (check-equal?
     (sha256-hex
      #"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
     "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"))

  (test-case "RFC 4231 HMAC-SHA256 official test vectors (cases 1-4, 6-7)"
    ;; Case 1: 20 bytes of 0x0b, "Hi There"
    (check-equal?
     (hmac-sha256-hex (make-bytes 20 #x0b) #"Hi There")
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    ;; Case 2: key = "Jefe", data = "what do ya want for nothing?"
    (check-equal?
     (hmac-sha256-hex #"Jefe" #"what do ya want for nothing?")
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    ;; Case 3: 20 bytes of 0xaa, 50 bytes of 0xdd
    (check-equal?
     (hmac-sha256-hex (make-bytes 20 #xaa) (make-bytes 50 #xdd))
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    ;; Case 4: 25-byte key 0x01..0x19, 50 bytes of 0xcd
    (check-equal?
     (hmac-sha256-hex
      (bytes 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25)
      (make-bytes 50 #xcd))
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")
    ;; Case 6: 131-byte key (> 64-byte block size -> hashed first!)
    (check-equal?
     (hmac-sha256-hex
      (make-bytes 131 #xaa)
      #"Test Using Larger Than Block-Size Key - Hash Key First")
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    ;; Case 7: 131-byte key and > 64-byte message
    (check-equal?
     (hmac-sha256-hex
      (make-bytes 131 #xaa)
      #"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"))

  (test-case "Constant-time byte comparison"
    (check-true (constant-time-bytes=? #"abcdef" #"abcdef"))
    (check-true (constant-time-bytes=? #"" #""))
    (check-false (constant-time-bytes=? #"abcdef" #"abcdeg"))
    (check-false (constant-time-bytes=? #"abcdef" #"bbcdef"))
    (check-false (constant-time-bytes=? #"abc" #"abcd"))
    (check-false (constant-time-bytes=? #"abcd" #"abc")))

  ;; -------------------------------------------------------------------------
  ;; 2. Official Paymos Conformance Vectors (contract.json — ALL 4 vectors!)
  ;; -------------------------------------------------------------------------

  (test-case "Paymos conformance vector 1: post_signing"
    (define body #"{\"amount\":\"10.00\"}")
    (check-equal?
     (sha256-hex body)
     "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53")
    (check-equal?
     (canonical-request-payload "1700000000" "POST" "/v1/invoices" "" body)
     "1700000000\nPOST\n/v1/invoices\n\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53")
    (check-equal?
     (sign-request "sk_test_secret" "1700000000" "POST" "/v1/invoices" "" body)
     "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
    (check-equal?
     (authorization-header "pk_test_key" "sk_test_secret" "1700000000" "POST" "/v1/invoices" "" body)
     "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="))

  (test-case "Paymos conformance vector 2: post_empty_body_signing (body_hash = empty string)"
    (define path "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel")
    (check-equal?
     (canonical-request-payload "1700000000" "POST" path "" #"")
     (string-append "1700000000\nPOST\n" path "\n\n"))
    (check-equal?
     (sign-request "sk_test_secret" "1700000000" "POST" path "" #"")
     "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
    (check-equal?
     (authorization-header "pk_test_key" "sk_test_secret" "1700000000" "POST" path "" #f)
     "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="))

  (test-case "Paymos conformance vector 3: get_query_signing (RFC 3986 sorted query)"
    (define canonical-q
      (canonicalize-query
       (list (cons "status" '("paid_over" "paid"))
             (cons "project_id" "prj/a")
             (cons "limit" 50))))
    (check-equal?
     canonical-q
     "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over")
    (check-equal?
     (sign-request "sk_test_secret" 1700000000 "GET" "/v1/invoices" canonical-q #"")
     "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
    (define hdrs
      (signed-request-headers "pk_test_key" "sk_test_secret" 1700000000 "GET" "/v1/invoices" canonical-q #""))
    (check-equal? (hash-ref hdrs "X-Request-Timestamp") "1700000000")
    (check-equal? (hash-ref hdrs "Authorization")
                  "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="))

  (test-case "Paymos conformance vector 4: canonical webhook with dual v1 header"
    (define raw-body
      #"{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}")
    (define expected-sig
      "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")
    (define header
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b")
    (check-equal?
     (sign-webhook-payload "whsec_test_secret" 1700000000 raw-body)
     expected-sig)
    (check-true
     (verify-webhook-signature raw-body header "whsec_test_secret"
                               #:tolerance-seconds 300
                               #:now 1700000000))
    (define ev
      (parse-verified-webhook raw-body header "whsec_test_secret"
                              #:tolerance-seconds 300
                              #:now 1700000000))
    (check-equal? (hash-ref ev 'event_id) "evt_123")
    (check-equal? (hash-ref ev 'event_type) "invoice.paid")
    (check-equal? (hash-ref (hash-ref ev 'data) 'invoice_id) "inv_123"))

  (test-case "Paymos TON webhook vectors from contract.json (all 16 vectors)"
    (define ton-secret "whsec_sdk_fixture")
    (define ton-vectors
      (list
       (list "invoice_raw" "evt_invoice_raw" "invoice.paid" 1
             "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c"
             #"{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}")
       (list "withdrawal_raw" "evt_withdrawal_raw" "withdrawal.completed" 1
             "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26"
             #"{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}")
       (list "refund_raw" "evt_refund_raw" "withdrawal.completed" 1
             "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649"
             #"{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"created_at\":1700000000,\"completed_at\":1700000000}}")
       (list "channel_deposit_raw" "evt_channel_deposit_raw" "payment_channel.deposit.confirmed" 1
             "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b"
             #"{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}")
       (list "invoice_friendly" "evt_invoice_friendly" "invoice.paid" 1
             "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3"
             #"{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}")
       (list "withdrawal_friendly" "evt_withdrawal_friendly" "withdrawal.completed" 1
             "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e"
             #"{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}")
       (list "refund_friendly" "evt_refund_friendly" "withdrawal.completed" 1
             "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b"
             #"{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}")
       (list "channel_deposit_friendly" "evt_channel_deposit_friendly" "payment_channel.deposit.confirmed" 1
             "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3"
             #"{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}")
       (list "invoice_v1" "evt_invoice_v1" "invoice.paid" 1
             "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196"
             #"{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"expected\":\"10.50\"}}}")
       (list "withdrawal_v1" "evt_withdrawal_v1" "withdrawal.completed" 1
             "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63"
             #"{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}")
       (list "refund_v1" "evt_refund_v1" "withdrawal.completed" 1
             "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba"
             #"{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}")
       (list "channel_deposit_v1" "evt_channel_deposit_v1" "payment_channel.deposit.confirmed" 1
             "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557"
             #"{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\",\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\",\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}")
       (list "invoice_v2" "evt_invoice_v2" "invoice.paid" 2
             "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea"
             #"{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}")
       (list "withdrawal_v2" "evt_withdrawal_v2" "withdrawal.completed" 2
             "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5"
             #"{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}")
       (list "refund_v2" "evt_refund_v2" "withdrawal.completed" 2
             "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276"
             #"{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\",\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}")
       (list "channel_deposit_v2" "evt_channel_deposit_v2" "payment_channel.deposit.confirmed" 2
             "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f"
             #"{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\",\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}")))
    (check-equal? (length ton-vectors) 16)
    (for ([vec (in-list ton-vectors)])
      (define expected-id (list-ref vec 1))
      (define expected-type (list-ref vec 2))
      (define expected-ver (list-ref vec 3))
      (define hdr (list-ref vec 4))
      (define body (list-ref vec 5))
      (define ev (parse-verified-webhook body hdr ton-secret #:now 1700000000))
      (check-equal? (hash-ref ev 'event_id) expected-id)
      (check-equal? (hash-ref ev 'event_type) expected-type)
      (check-equal? (hash-ref ev 'version) expected-ver)))

  ;; -------------------------------------------------------------------------
  ;; 3. Webhook Security Edge Cases (tamper, replay, skew, rotation, UTF-8)
  ;; -------------------------------------------------------------------------

  (test-case "Webhook verification fail-closed guards"
    (define secret "whsec_live_rotation_a")
    (define old-secret "whsec_live_rotation_b")
    (define raw-body
      (string->bytes/utf-8
       "{\"event_id\":\"evt_utf8\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"note\":\"Оплата €49.00 — 東京\"}}"))
    (define valid-hdr (build-webhook-signature-header secret 1700000000 raw-body))
    (define dual-hdr (build-webhook-signature-header secret 1700000000 raw-body #:previous-secret old-secret))

    ;; Valid UTF-8 multibyte body
    (check-true (verify-webhook-signature raw-body valid-hdr secret #:now 1700000000))
    (define decoded (parse-verified-webhook raw-body valid-hdr secret #:now 1700000000))
    (check-equal? (hash-ref (hash-ref decoded 'data) 'note) "Оплата €49.00 — 東京")

    ;; Dual-secret rotation: both single secret matching second v1 AND list of secrets
    (check-true (verify-webhook-signature raw-body dual-hdr old-secret #:now 1700000000))
    (check-true (verify-webhook-signature raw-body valid-hdr (list "whsec_other" secret) #:now 1700000000))
    (check-false (verify-webhook-signature raw-body valid-hdr (list "whsec_wrong_1" "whsec_wrong_2") #:now 1700000000))

    ;; Tampered body byte
    (define tampered (bytes-append raw-body #" "))
    (check-false (verify-webhook-signature tampered valid-hdr secret #:now 1700000000))

    ;; Missing or blank header
    (check-false (verify-webhook-signature raw-body #f secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body "" secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body "   " secret #:now 1700000000))

    ;; Malformed headers: non-integer t, trailing garbage, leading zero, duplicate t, uppercase v1, short v1
    (define valid-sig (sign-webhook-payload secret 1700000000 raw-body))
    (check-false (verify-webhook-signature raw-body "t=1700000000abc,v1=0000000000000000000000000000000000000000000000000000000000000000" secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body "t=01700000000,v1=0000000000000000000000000000000000000000000000000000000000000000" secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t=+1700000000,v1=" valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t= 1700000000,v1=" valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t =1700000000,v1=" valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t=1700000000,v1= " valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t=١٧٠٠٠٠٠٠٠٠,v1=" valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append "t=1700000000,\u00a0v1=" valid-sig) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-append valid-hdr ",t=1700000000") secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body (string-upcase valid-hdr) secret #:now 1700000000))
    (check-false (verify-webhook-signature raw-body "t=1700000000,v1=abcd" secret #:now 1700000000))

    ;; Optional ASCII space after comma is allowed, but >16 v1= entries or >4096-byte headers are rejected
    (check-true (verify-webhook-signature raw-body (string-append "t=1700000000, v1=" valid-sig) secret #:now 1700000000))
    (define dummy-v1 (make-string 64 #\0))
    (define sixteen-v1-hdr
      (string-append "t=1700000000,"
                     (string-join (for/list ([_ (in-range 15)]) (string-append "v1=" dummy-v1)) ",")
                     ",v1=" valid-sig))
    (check-true (verify-webhook-signature raw-body sixteen-v1-hdr secret #:now 1700000000))
    (define seventeen-v1-hdr
      (string-append "t=1700000000,"
                     (string-join (for/list ([_ (in-range 16)]) (string-append "v1=" dummy-v1)) ",")
                     ",v1=" valid-sig))
    (check-false (verify-webhook-signature raw-body seventeen-v1-hdr secret #:now 1700000000))
    (define huge-hdr (string-append valid-hdr ",pad=" (make-string 4100 #\a)))
    (check-false (verify-webhook-signature raw-body huge-hdr secret #:now 1700000000))

    ;; UTF-8 multibyte bytes? secrets & raw binary bytes? secrets work; blank/empty bytes? secrets fail closed
    (define utf8-secret-bytes (string->bytes/utf-8 "whsec_ключ_€_🔑"))
    (define utf8-sec-hdr (build-webhook-signature-header utf8-secret-bytes 1700000000 raw-body))
    (check-true (verify-webhook-signature raw-body utf8-sec-hdr utf8-secret-bytes #:now 1700000000))
    (define binary-secret-bytes (bytes #x80 #x8f #x90 #x9f #xfe #xff #x01 #x42))
    (define bin-sec-hdr (build-webhook-signature-header binary-secret-bytes 1700000000 raw-body))
    (check-true (verify-webhook-signature raw-body bin-sec-hdr binary-secret-bytes #:now 1700000000))
    (check-false (verify-webhook-signature raw-body valid-hdr #"" #:now 1700000000))
    (check-false (verify-webhook-signature raw-body valid-hdr #"   " #:now 1700000000))
    (check-false (verify-webhook-signature raw-body valid-hdr #"\t\r\n " #:now 1700000000))

    ;; Replay expired (now - ts = 301 > 300) and future skew (ts - now = 301 > 300)
    (check-true (verify-webhook-signature raw-body valid-hdr secret #:tolerance-seconds 300 #:now 1700000300))
    (check-false (verify-webhook-signature raw-body valid-hdr secret #:tolerance-seconds 300 #:now 1700000301))
    (check-true (verify-webhook-signature raw-body valid-hdr secret #:tolerance-seconds 300 #:now 1699999700))
    (check-false (verify-webhook-signature raw-body valid-hdr secret #:tolerance-seconds 300 #:now 1699999699))

    ;; Trailing garbage after JSON is rejected even if validly signed
    (define trailing-body (bytes-append raw-body #" trailing"))
    (define trailing-hdr (build-webhook-signature-header secret 1700000000 trailing-body))
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (equal? (exn:fail:paymos-code e) "webhook_invalid_json")))
     (lambda ()
       (parse-verified-webhook trailing-body trailing-hdr secret #:now 1700000000))))

  ;; -------------------------------------------------------------------------
  ;; 4. Anti-SSRF Base URL Validation, Path Encoding & Secret Redaction
  ;; -------------------------------------------------------------------------

  (test-case "Base URL validation enforces HTTPS-only public DNS origins"
    (check-equal? (validate-base-url "https://api.paymos.io") "https://api.paymos.io")
    (check-equal? (validate-base-url "https://API.PAYMOS.IO/") "https://api.paymos.io")
    (check-equal? (validate-base-url "https://api.paymos.io:443") "https://api.paymos.io")
    (check-equal? (validate-base-url "https://api.paymos.io:8443") "https://api.paymos.io:8443")

    (for ([bad (in-list
                '("http://api.paymos.io"
                  "https://localhost"
                  "https://127.0.0.1"
                  "https://[::1]"
                  "https://169.254.169.254"
                  "https://user:pass@api.paymos.io"
                  "https://api.paymos.io/v1"
                  "https://api.paymos.io?foo=bar"
                  "https://api.paymos.io#frag"
                  "https://internal.local"
                  "https://intranet"))])
      (check-exn exn:fail:paymos? (lambda () (validate-base-url bad))))

    ;; Explicit rejection of non-existent separate sandbox/test hosts
    (for ([bad-sandbox
           (in-list
            (list
             "https://sandbox-api.paymos.io" ; never allow separate sandbox host
             "https://api.sandbox.paymos.io" ; never allow separate sandbox host
             "https://sandbox.api.paymos.io"
             "https://test-api.paymos.io"))])
      (check-exn
       (lambda (e)
         (and (exn:fail:paymos? e)
              (equal? (exn:fail:paymos-code e) "configuration_error")
              (string-contains? (exn:fail:paymos-message e) "https://api.paymos.io")))
       (lambda () (validate-base-url bad-sandbox)))))

  (test-case "RFC 3986 encoding and path traversal protection"
    (check-equal? (rfc3986-encode "prj/a+b c!*'") "prj%2Fa%2Bb%20c%21%2A%27")
    (check-equal? (encode-path-segment "inv_123") "inv_123")
    (check-equal? (encode-path-segment "inv+123") "inv%2B123")
    (check-exn exn:fail:paymos? (lambda () (encode-path-segment "inv_123/bad")))
    (check-exn exn:fail:paymos? (lambda () (encode-path-segment "..")))
    (check-exn exn:fail:paymos? (lambda () (validate-request-path "/v1/../secret")))
    (check-exn exn:fail:paymos? (lambda () (validate-request-path "/v1/%2e%2e/secret"))))

  (test-case "Client struct redacts api-secret across ~a, ~v, ~s and exceptions"
    (define secret "sk_super_secret_never_leak_987654")
    (define client (make-paymos-client "pk_test_key" secret))
    (check-true (paymos-client? client))
    (check-equal? (paymos-client-base-url client) "https://api.paymos.io")
    (check-equal? (paymos-client-timeout-seconds client) 30)
    (check-false (string-contains? (~a client) secret))
    (check-false (string-contains? (~v client) secret))
    (check-false (string-contains? (~s client) secret))
    (check-equal? (~a client) "#<paymos-client https://api.paymos.io>")

    ;; Even if a downstream transport or API response echoes the secret, exn redacts it
    (define leaking-client
      (make-paymos-client
       "pk_test_key"
       secret
       #:max-retries 0
       #:transport
       (lambda (_req)
         (hasheq 'status 500
                 'headers '()
                 'body (string->bytes/utf-8
                        (format "{\"code\":\"err_~a\",\"detail\":\"leaked ~a\"}" secret secret))))))
    (with-handlers ([exn:fail:paymos?
                     (lambda (e)
                       (check-equal? (exn:fail:paymos-status e) 500)
                       (check-false (string-contains? (exn-message e) secret))
                       (check-false (string-contains? (exn:fail:paymos-code e) secret))
                       (check-false (string-contains? (exn:fail:paymos-message e) secret))
                       (check-false (string-contains? (exn:fail:paymos-raw-body e) secret)))])
      (paymos-get-time leaking-client)
      (fail "Expected exn:fail:paymos"))

    ;; Transport-raised exn:fail:paymos is also sanitized across all fields
    (define leaking-transport-client
      (make-paymos-client
       "pk_test_key"
       secret
       #:max-retries 0
       #:transport
       (lambda (_req)
         (raise
          (exn:fail:paymos
           (format "transport msg ~a" secret)
           (current-continuation-marks)
           #f
           (format "code_~a" secret)
           (format "detail ~a" secret)
           (format "raw ~a" secret))))))
    (with-handlers ([exn:fail:paymos?
                     (lambda (e)
                       (check-false (string-contains? (exn-message e) secret))
                       (check-false (string-contains? (exn:fail:paymos-code e) secret))
                       (check-false (string-contains? (exn:fail:paymos-message e) secret))
                       (check-false (string-contains? (exn:fail:paymos-raw-body e) secret)))])
      (paymos-get-time leaking-transport-client)
      (fail "Expected sanitized exn:fail:paymos")))

  ;; -------------------------------------------------------------------------
  ;; 5. Mocked Transport End-to-End Merchant API Client Tests
  ;; -------------------------------------------------------------------------

  (test-case "Mocked transport verifies method, path, query, headers, Idempotency-Key, and signing"
    (define captured '())
    (define mock-transport
      (lambda (req)
        (set! captured (append captured (list req)))
        (define path (hash-ref req 'path))
        (cond
          [(string=? path "/v1/invoices")
           (if (string=? (hash-ref req 'method) "POST")
               (hasheq 'status 201
                       'headers '(("Content-Type" . "application/json"))
                       'body #"{\"invoice_id\":\"inv_1\",\"status\":\"awaiting_client\"}")
               (hasheq 'status 200
                       'headers '()
                       'body #"{\"items\":[{\"invoice_id\":\"inv_1\"}],\"next_cursor\":null}"))]
          [(string=? path "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel")
           (hasheq 'status 200
                   'headers '()
                   'body #"{\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"status\":\"cancelled\"}")]
          [(string=? path "/v1/payment-channels")
           (hasheq 'status 201
                   'headers '()
                   'body #"{\"id\":\"pch_1\",\"external_id\":\"cust-1\"}")]
          [(string=? path "/v1/refunds")
           (hasheq 'status 201
                   'headers '()
                   'body #"{\"withdrawal_id\":\"wdr_ref_1\",\"mode\":\"full\"}")]
          [(string=? path "/v1/withdrawals")
           (hasheq 'status 201
                   'headers '()
                   'body #"{\"withdrawal_id\":\"wdr_1\",\"status\":\"pending\"}")]
          [(string=? path "/v1/balances")
           (hasheq 'status 200
                   'headers '()
                   'body #"{\"balances\":[{\"currency\":\"USDT\",\"available\":\"100.00\"}]}")]
          [(string=? path "/v1/time")
           (hasheq 'status 200
                   'headers '()
                   'body #"{\"unix_time\":1700000000}")]
          [else
           (hasheq 'status 404
                   'headers '()
                   'body #"{\"code\":\"not_found\",\"detail\":\"Not found.\"}")])))

    (define client
      (make-paymos-client "pk_test_key"
                          "sk_test_secret"
                          #:transport mock-transport
                          #:clock (lambda () 1700000000)
                          #:sleep-ms (lambda (_) (void))))

    ;; Create invoice with exact vector body + Idempotency-Key
    (define inv
      (paymos-create-invoice client
                             (hasheq 'amount "10.00")
                             #:idempotency-key "idem-inv-001"))
    (check-equal? (hash-ref inv 'invoice_id) "inv_1")
    (define req1 (list-ref captured 0))
    (check-equal? (hash-ref req1 'method) "POST")
    (check-equal? (hash-ref req1 'path) "/v1/invoices")
    (check-equal? (hash-ref req1 'body) #"{\"amount\":\"10.00\"}")
    (check-equal? (cdr (assoc "Authorization" (hash-ref req1 'headers)))
                  "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
    (check-equal? (cdr (assoc "X-Request-Timestamp" (hash-ref req1 'headers)))
                  "1700000000")
    (check-equal? (cdr (assoc "Idempotency-Key" (hash-ref req1 'headers)))
                  "idem-inv-001")

    ;; Empty-body POST cancel matches official post_empty_body_signing vector!
    (define cancelled (paymos-cancel-invoice client "inv_74BPZFhr9qy9Uz2fbRkdJX"))
    (check-equal? (hash-ref cancelled 'status) "cancelled")
    (define req2 (list-ref captured 1))
    (check-false (hash-ref req2 'body))
    (check-equal? (cdr (assoc "Authorization" (hash-ref req2 'headers)))
                  "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")

    ;; Sorted GET query matches official get_query_signing vector!
    (define inv-list
      (paymos-list-invoices client
                            (hasheq 'status '("paid_over" "paid")
                                    'project_id "prj/a"
                                    'limit 50)))
    (check-equal? (length (hash-ref inv-list 'items)) 1)
    (define req3 (list-ref captured 2))
    (check-equal? (hash-ref req3 'query) "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over")
    (check-equal? (cdr (assoc "Authorization" (hash-ref req3 'headers)))
                  "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")

    ;; Payment channels, refunds, withdrawals, balances, time
    (check-equal?
     (hash-ref (paymos-create-payment-channel client (hasheq 'project_id "prj_1" 'external_id "cust-1")) 'id)
     "pch_1")
    (check-equal?
     (hash-ref (paymos-create-refund client (hasheq 'invoice_id "inv_1" 'mode "full" 'external_order_id "ref-1")) 'withdrawal_id)
     "wdr_ref_1")
    ;; Refund rejects server-calculated override fields (case-insensitively)
    (for ([bad-params
           (in-list
            (list (hasheq 'invoice_id "inv_1" 'mode "full" 'amount "5.00")
                  (hasheq 'invoice_id "inv_1" 'mode "full" 'Amount "5.00")
                  (hash "invoice_id" "inv_1" "mode" "full" "DESTINATION_ADDRESS" "0x123")
                  (hasheq 'invoice_id "inv_1" 'mode "full" 'PARTS '())))])
      (check-exn
       (lambda (e)
         (and (exn:fail:paymos? e)
              (equal? (exn:fail:paymos-code e) "validation_error")))
       (lambda ()
         (paymos-create-refund client bad-params))))
    (check-equal?
     (hash-ref (paymos-create-withdrawal client (hasheq 'currency "USDT" 'network "TRC20" 'amount "25.00" 'address "TTest123" 'external_order_id "wdr-1")) 'withdrawal_id)
     "wdr_1")
    (check-equal? (length (hash-ref (paymos-get-balances client) 'balances)) 1)
    (check-equal? (hash-ref (paymos-get-time client) 'unix_time) 1700000000))

  (test-case "Withdrawal cancellation validation, idempotency key, and printable ASCII header guards"
    (define last-req #f)
    (define client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:clock (lambda () 1700000000)
       #:transport
       (lambda (req)
         (set! last-req req)
         (hasheq 'status 200
                 'headers '()
                 'body #"{\"withdrawal_id\":\"wdr_9\",\"status\":\"cancelled\"}"))))

    ;; Blank/whitespace reason rejected
    (for ([blank (in-list '("" "   " "\t\n"))])
      (check-exn
       (lambda (e)
         (and (exn:fail:paymos? e)
              (equal? (exn:fail:paymos-code e) "validation_error")))
       (lambda () (paymos-cancel-withdrawal client "wdr_9" blank))))

    ;; Valid reason + Idempotency-Key forwarded
    (define res
      (paymos-cancel-withdrawal client "wdr_9" "Operator cancelled" #:idempotency-key "idem-wdr-cancel-1"))
    (check-equal? (hash-ref res 'status) "cancelled")
    (check-equal? (hash-ref last-req 'path) "/v1/withdrawals/wdr_9/cancel")
    (check-equal? (hash-ref last-req 'body) #"{\"reason\":\"Operator cancelled\"}")
    (check-equal? (cdr (assoc "Idempotency-Key" (hash-ref last-req 'headers)))
                  "idem-wdr-cancel-1")

    ;; Non-ASCII user-agent and idempotency-key rejected
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (equal? (exn:fail:paymos-code e) "configuration_error")))
     (lambda ()
       (make-paymos-client "pk_test_key" "sk_test_secret" #:user-agent "paymos-racket/1.0-€")))
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (equal? (exn:fail:paymos-code e) "validation_error")))
     (lambda ()
       (paymos-cancel-withdrawal client "wdr_9" "valid" #:idempotency-key "idem-ключ-1"))))

  (test-case "Transport error retry semantics: GET retries, POST never retries 5xx or transport errors"
    ;; GET retries on transport error and succeeds on attempt 2
    (define get-attempts 0)
    (define get-sleeps '())
    (define get-retry-client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:max-retries 2
       #:base-delay-ms 75
       #:clock (lambda () (+ 1700000000 get-attempts))
       #:sleep-ms (lambda (ms) (set! get-sleeps (append get-sleeps (list ms))))
       #:transport
       (lambda (_req)
         (set! get-attempts (+ get-attempts 1))
         (if (= get-attempts 1)
             (error 'mock-transport "connection reset by peer")
             (hasheq 'status 200
                     'headers '()
                     'body #"{\"unix_time\":1700000002}")))))
    (check-equal? (hash-ref (paymos-get-time get-retry-client) 'unix_time) 1700000002)
    (check-equal? get-attempts 2)
    (check-equal? get-sleeps '(75))

    ;; POST does NOT retry HTTP 503
    (define post-5xx-attempts 0)
    (define post-5xx-client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:max-retries 2
       #:clock (lambda () 1700000000)
       #:sleep-ms (lambda (_) (fail "POST must not sleep/retry on 5xx"))
       #:transport
       (lambda (_req)
         (set! post-5xx-attempts (+ post-5xx-attempts 1))
         (hasheq 'status 503
                 'headers '()
                 'body #"{\"code\":\"unavailable\",\"detail\":\"Service unavailable.\"}"))))
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (= (exn:fail:paymos-status e) 503)))
     (lambda () (paymos-create-invoice post-5xx-client (hasheq 'amount "10.00"))))
    (check-equal? post-5xx-attempts 1)

    ;; POST does NOT retry transport errors
    (define post-tr-attempts 0)
    (define post-tr-client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:max-retries 2
       #:clock (lambda () 1700000000)
       #:sleep-ms (lambda (_) (fail "POST must not sleep/retry on transport errors"))
       #:transport
       (lambda (_req)
         (set! post-tr-attempts (+ post-tr-attempts 1))
         (error 'mock-transport "socket closed"))))
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (equal? (exn:fail:paymos-code e) "transport_error")))
     (lambda () (paymos-create-invoice post-tr-client (hasheq 'amount "10.00"))))
    (check-equal? post-tr-attempts 1))

  (test-case "RFC 9457 Problem Details error decoding and safe retry semantics"
    (define attempts 0)
    (define sleeps '())
    (define retry-client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:max-retries 2
       #:base-delay-ms 100
       #:clock (lambda () (+ 1700000000 attempts))
       #:sleep-ms (lambda (ms) (set! sleeps (append sleeps (list ms))))
       #:transport
       (lambda (req)
         (set! attempts (+ attempts 1))
         (cond
           [(and (string=? (hash-ref req 'method) "GET") (< attempts 2))
            (hasheq 'status 503
                    'headers '()
                    'body #"{\"code\":\"unavailable\",\"detail\":\"Temporary outage.\"}")]
           [(string=? (hash-ref req 'path) "/v1/invoices")
            (hasheq 'status 409
                    'headers '()
                    'body #"{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,\"detail\":\"Conflict.\",\"code\":\"conflict\",\"field\":\"client_request_id\"}")]
           [else
            (hasheq 'status 200
                    'headers '()
                    'body #"{\"unix_time\":1700000001}")]))))

    ;; GET retries 503 and succeeds on attempt 2
    (check-equal? (hash-ref (paymos-get-time retry-client) 'unix_time) 1700000001)
    (check-equal? attempts 2)
    (check-equal? sleeps '(100))

    ;; POST 409 does not retry and parses Problem Details cleanly
    (with-handlers ([exn:fail:paymos?
                     (lambda (e)
                       (check-equal? (exn:fail:paymos-status e) 409)
                       (check-equal? (exn:fail:paymos-code e) "conflict")
                       (check-equal? (exn:fail:paymos-message e) "Conflict.")
                       (check-true (string-contains? (exn:fail:paymos-raw-body e) "client_request_id")))])
      (paymos-create-invoice retry-client (hasheq 'amount "10.00"))
      (fail "Expected 409 exn:fail:paymos")))

  (test-case "POST 429 retry honors Retry-After and cursor pagination guards loops"
    (define post-attempts 0)
    (define post-sleeps '())
    (define rl-client
      (make-paymos-client
       "pk_test_key"
       "sk_test_secret"
       #:max-retries 2
       #:base-delay-ms 150
       #:clock (lambda () (+ 1700000000 post-attempts))
       #:sleep-ms (lambda (ms) (set! post-sleeps (append post-sleeps (list ms))))
       #:transport
       (lambda (_req)
         (set! post-attempts (+ post-attempts 1))
         (if (= post-attempts 1)
             (hasheq 'status 429
                     'headers '(("Retry-After" . "2"))
                     'body #"{\"code\":\"rate_limit\",\"detail\":\"Too many requests.\"}")
             (hasheq 'status 201
                     'headers '()
                     'body #"{\"invoice_id\":\"inv_rl_ok\"}")))))
    (check-equal? (hash-ref (paymos-create-invoice rl-client (hasheq 'amount "10.00")) 'invoice_id)
                  "inv_rl_ok")
    (check-equal? post-attempts 2)
    (check-equal? post-sleeps '(2000))

    ;; Multi-page cursor pagination
    (define pages
      (paymos-paginate
       (lambda (filters)
         (define cur (and filters (hash-ref filters 'cursor #f)))
         (cond
           [(not cur) (hasheq 'items '("a") 'next_cursor "c2")]
           [(string=? cur "c2") (hasheq 'items '("b") 'next_cursor (json-null))]
           [else (fail "Unexpected cursor")]))))
    (check-equal? (length pages) 2)

    ;; Repeated cursor rejected
    (check-exn
     (lambda (e)
       (and (exn:fail:paymos? e)
            (equal? (exn:fail:paymos-code e) "pagination_error")))
     (lambda ()
       (paymos-paginate
        (lambda (_filters)
          (hasheq 'items '("a") 'next_cursor "stuck_cursor"))))))

  (test-case "Product catalog constants match Paymos product truth"
    (check-equal? paymos-supported-stablecoins '("USDT" "USDC" "USD1" "DAI"))
    (check-equal? paymos-supported-assets '("USDT" "USDC" "USD1" "DAI" "XAUT"))
    (check-equal? (length paymos-deposit-networks) 13)
    (check-equal? (length paymos-withdrawal-networks) 11)
    (check-false (member "NEAR" paymos-withdrawal-networks))
    (check-false (member "SUI" paymos-withdrawal-networks))))
