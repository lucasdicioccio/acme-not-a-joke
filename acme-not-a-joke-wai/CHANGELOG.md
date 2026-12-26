# Revision history for acme-not-a-joke-wai

## 0.1.0.2 -- 2026-12-26

No API change.

* Fix TLS-ALPN-01 dances for an order with several names, which never got a
  certificate: the step handler of `Acme.NotAJoke.Wai.TlsAlpn01`
  (`runAcmeDance_tlsalpn01_wai` and `tlsAlpn01Steps`) made every challenge
  certificate for the name of the last authorization of the order, so that the
  validation of the other names failed. Orders with one name, and HTTP-01
  dances, were not affected.
* A `several-names` test-suite runs dances with several names against a fake
  ACME server, which validates each name with HTTP-01 and TLS-ALPN-01.
* Contains the bounds of 0.1.0.1 revision 1, below.

## 0.1.0.1 revision 1 -- 2026-12-26

Bounds only, no code change: a Hackage metadata revision of acme-not-a-joke-wai-0.1.0.1.

* Require acme-not-a-joke 0.3 (`>= 0.3 && < 0.4`): with 0.2.0.0, an order on
  Let's Encrypt staging failed.

## 0.1.0.1 -- 2026-12-26

* Fix TLS-ALPN-01 dances, which never got a certificate: the step handler of
  `Acme.NotAJoke.Wai.TlsAlpn01` (`runAcmeDance_tlsalpn01_wai` and
  `tlsAlpn01Steps`) had no case for the `Authorizing` step, and threw a
  "Non-exhaustive patterns in case" exception before the challenge was served.
  HTTP-01 dances were not affected.
* Incomplete patterns are compilation errors in this package, and the
  `tls-alpn-01` test-suite runs the step handler over every step of a dance.
* Contains the bounds of 0.1.0.0 revision 1, below.

## 0.1.0.0 revision 1 -- unreleased

Bounds only, no code change: a Hackage metadata revision of acme-not-a-joke-wai-0.1.0.0.

* Admit crypton 2.x (up to 2.3), crypton-x509 1.9 to 1.11, and tls 2.5 and
  2.6. Built and tested with GHC 9.10.3 against the newest versions on
  Hackage.
* Admit acme-not-a-joke 0.3 (`>= 0.2 && < 0.4`). Its breaking change (the
  optional fields of `Meta`) does not touch this package.

## 0.1.0.0 -- 2026-10-23

* `Acme.NotAJoke.Wai.TlsAlpn01`: TLS-ALPN-01 challenges (RFC-8737) answered
  by a running warp-tls server, without port 80. A `TlsAlpn01Store` of
  challenge certificates, `withTlsAlpn01` and `tlsAlpn01Hooks` to present them
  to the handshakes asking for `acme-tls/1` (over TLS 1.3), `challengeCredential`
  to create them, and `runAcmeDance_tlsalpn01_wai` and `tlsAlpn01Steps` to fill
  and clear the store during an ACME dance. New dependency: `time`. A
  `tls-alpn-01` test-suite.

* First version: `Acme.NotAJoke.Wai.Http01` with a `ChallengeStore`, the
  `http01Middleware` answering `GET /.well-known/acme-challenge/{token}`, and
  `runAcmeDance_http01_wai` and `http01Steps` to fill and clear the store
  during an ACME dance.
* `Acme.NotAJoke.Wai.WarpTLS`: a `CertificateStore` read by warp-tls at each
  TLS handshake (`liveTlsSettings`, `sniCredentials`), so that certificates are
  served without restarting; `installCertificate`, `credentialFromCertificate`,
  `credentialFromPEM` and `loadCredential` to fill it. New dependencies:
  `warp-tls` (3.4.13 or later), `tls`, `crypton` and `crypton-x509`.
* A README telling who initiates which request and where keys, CSRs and
  certificates are stored, and an example program (behind the `example` flag).
