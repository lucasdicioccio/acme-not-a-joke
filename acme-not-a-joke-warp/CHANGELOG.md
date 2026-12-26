# Revision history for acme-not-a-joke-warp

## 0.1.0.1 -- 2026-12-26

No API change.

* When the ACME server refuses a challenge (HTTP-01 or TLS-ALPN-01), the
  failure reported to `onEvent`, and logged, gives the reason of the server:
  the name, the type of the challenge, and the type and detail of the problem.
  It only was "the ACME server could not validate the challenge". An order
  which fails for another reason is reported with the problem of the order.
* The failure of a request rejected by the ACME server also gives the name and
  the type of the problem, not only its detail.
* Texts of the ACME server are escaped to printable ASCII, on one line, and
  shortened before they are reported.
* Require acme-not-a-joke-wai 0.1.0.2 (`>= 0.1.0.2 && < 0.2`): earlier versions
  cannot get a certificate for several names with TLS-ALPN-01 challenges, which
  matters to an issuer making such orders. A `several-names` test-suite runs
  them. `acmeTlsAlpn01Issuer` orders one name per certificate.
* Contains the bounds of 0.1.0.0 revision 3, below.

## 0.1.0.0 revision 3 -- 2026-12-26

Bounds only, no code change: a Hackage metadata revision of acme-not-a-joke-warp-0.1.0.0.

* Require acme-not-a-joke 0.3 (`>= 0.3 && < 0.4`): with 0.2.0.0, an order on
  Let's Encrypt staging failed.
* Require acme-not-a-joke-wai 0.1.0.1 (`>= 0.1.0.1 && < 0.2`): 0.1.0.0 cannot
  get a certificate with TLS-ALPN-01 challenges.

## 0.1.0.0 revision 1 -- unreleased

Bounds only, no code change: a Hackage metadata revision of acme-not-a-joke-warp-0.1.0.0.

* Admit crypton 2.x (up to 2.3), crypton-x509 1.9 to 1.11, and tls 2.5 and
  2.6. Built and tested with GHC 9.10.3 against the newest versions on
  Hackage.
* Admit acme-not-a-joke 0.3 (`>= 0.2 && < 0.4`). Its breaking change (the
  optional fields of `Meta`) does not touch this package.

## 0.1.0.0 -- 2026-10-23

* TLS-ALPN-01 challenges: `challengeMethod = TlsAlpn01` makes `runAutoHttps`
  get the certificates with challenges answered by the HTTPS server, and
  `serveHttp = False` leaves out the HTTP server (port 80). The HTTPS server
  always answers the TLS-ALPN-01 challenges of its store (`withTlsAlpn01`).
  `acmeTlsAlpn01Issuer` is the issuer doing so.
* `runAutoHttpsWith` gives the issuer `Challenges` (the stores of both
  challenge types, see `newChallenges`) rather than a `ChallengeStore`.

* First version: `Acme.NotAJoke.Warp` with `runAutoHttps`, running a wai
  application over HTTPS (warp-tls) next to an HTTP server which answers
  HTTP-01 challenges and redirects to HTTPS (`redirectToHttps`).
* `Acme.NotAJoke.Warp.CertificateManager`: a `CertificateManager` which
  obtains one certificate per domain when it starts, stores keys and
  certificates on disk, renews the certificates before they expire, hands them
  to the `CertificateStore` of a running warp-tls server, and retries with
  increasing delays when it fails (`runCertificateManager`,
  `checkCertificates`). `acmeIssuer` gets the certificates with an ACME dance;
  failures are reported as `Event`s instead of thrown.
* A README, an example program (behind the `example` flag) and a
  `certificate-manager` test-suite.
