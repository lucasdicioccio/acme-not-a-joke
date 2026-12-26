{- | What is reported when an ACME server refuses, tried against a fake ACME
server on a local port: it does not check signatures nor challenges, and turns
the order invalid as soon as a challenge is to be validated.
-}
module Refusals (checks) where

import Data.Aeson (Value (..), encode, object, (.=))
import qualified Data.Aeson as Aeson
import Data.Char (isAscii, isPrint)
import Data.IORef (modifyIORef', newIORef, readIORef, writeIORef)
import Data.List (isInfixOf, isPrefixOf)
import Data.List.NonEmpty (NonEmpty (..))
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Encoding
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Network.HTTP.Types (Status, hLocation, status200, status201, status400, status404, status500)
import Network.Wai (Application, pathInfo, requestHeaderHost, responseLBS)
import Network.Wai.Handler.Warp (testWithApplication)
import System.FilePath ((</>))

import Acme.NotAJoke.KeyManagement (genJWKecP256, genRSAKey, writeJWKFile)
import Acme.NotAJoke.Wai.Http01 (newChallengeStore)
import Acme.NotAJoke.Wai.TlsAlpn01 (newTlsAlpn01Store)
import Acme.NotAJoke.Wai.WarpTLS (newCertificateStore)
import Acme.NotAJoke.Warp.CertificateManager

-- | How the fake server refuses.
data Refusal = Refusal
    { newOrderReply :: Maybe (Status, Value)
    -- ^ instead of creating the order
    , challengeError :: Text -> Maybe Value
    -- ^ the problem of the refused challenge, per challenge type
    , orderError :: Maybe Value
    , authorizationReply :: Maybe (Status, Value)
    -- ^ instead of the authorization, once the order is invalid
    }

silent :: Refusal
silent = Refusal Nothing (const Nothing) Nothing Nothing

problem :: Text -> Text -> Value
problem kind detail =
    object ["type" .= ("urn:ietf:params:acme:error:" <> kind), "detail" .= detail, "status" .= (403 :: Int)]

checks :: FilePath -> IO [(String, Bool)]
checks dir = do
    writeJWK
    key <- genRSAKey 2048
    let accountKey = dir </> "account.jwk"
    let settings port =
            (defaultAcmeSettings (Text.pack ("http://127.0.0.1:" <> show port <> "/")) accountKey [])
                { pollDelay = const 0
                }
    let http01 port = acmeIssuer (settings port) <$> newChallengeStore
    let tlsAlpn01 port = acmeTlsAlpn01Issuer (settings port) <$> newTlsAlpn01Store
    -- the error of an issuer
    let failureOf issuerFor refusal = testWithApplication (fakeAcme refusal) $ \port -> do
            issue <- issuerFor port
            either id (const "no error") <$> issue "a.test" key

    -- as Let's Encrypt does, only the challenge which was tried has an error
    let onlyHttp01 err kind = if kind == "http-01" then Just err else Nothing
    let wrongPage = onlyHttp01 (problem "unauthorized" "192.0.2.1: Invalid response from http://a.test/.well-known/acme-challenge/tok-http-01: \"<html>\"")
    let noConnection kind
            | kind == "tls-alpn-01" = Just (problem "connection" "192.0.2.1: Connection refused")
            | otherwise = Nothing

    -- through the manager: what is logged
    logged <- newIORef []
    let now = UTCTime (fromGregorian 2030 1 1) 0
    testWithApplication (fakeAcme silent{challengeError = wrongPage}) $ \port -> do
        issue <- http01 port
        certificates <- newCertificateStore
        let cfg =
                (defaultManagerSettings ("a.test" :| []) dir)
                    { generateKey = pure key
                    , getTime = pure now
                    , onEvent = \e -> modifyIORef' logged (showEvent e :)
                    }
        manager <- either fail pure =<< newCertificateManager cfg issue certificates
        _ <- checkCertificates manager
        pure ()
    line <- take 1 <$> readIORef logged

    alpn <- failureOf tlsAlpn01 silent{challengeError = noConnection}
    hostile <- failureOf http01 silent{challengeError = onlyHttp01 (problem "unauthorized" ("page\r\nfake: line\ESC[2J\x202E \xE9" <> Text.replicate 100000 "x"))}
    order <- failureOf http01 silent{orderError = Just (problem "caa" "CAA record for a.test prevents issuance")}
    both <- failureOf http01 silent{challengeError = wrongPage, orderError = Just (problem "malformed" "the order failed")}
    unfetched <- failureOf http01 silent{authorizationReply = Just (status500, problem "serverInternal" "try later")}
    unreadable <- failureOf http01 silent{authorizationReply = Just (status200, object [])}
    mute <- failureOf http01 silent
    rejected <- failureOf http01 silent{newOrderReply = Just (status400, problem "rejectedIdentifier" "not\na.test")}
    opaque <- failureOf http01 silent{newOrderReply = Just (status500, String (Text.replicate 100000 "x"))}

    pure
        [
            ( "the log has the reason of a refused HTTP-01 challenge"
            , line == ["acme-not-a-joke-warp: a.test: no certificate, next attempt at 2030-01-01 00:02:00 UTC: the ACME server could not validate the challenge for a.test (http-01): urn:ietf:params:acme:error:unauthorized: 192.0.2.1: Invalid response from http://a.test/.well-known/acme-challenge/tok-http-01: \"<html>\""]
            )
        ,
            ( "the error has the reason of a refused TLS-ALPN-01 challenge"
            , alpn == "the ACME server could not validate the challenge for a.test (tls-alpn-01): urn:ietf:params:acme:error:connection: 192.0.2.1: Connection refused"
            )
        , ("text of the server is one line of printable ASCII", all (\c -> isAscii c && isPrint c) hostile)
        , ("odd characters are escaped", "page\\r\\nfake: line\\ESC[2J\\8238 \\233xxx" `isInfixOf` hostile)
        , ("text of the server is shortened", length hostile < 1000)
        ,
            ( "an order failing for another reason has the problem of the order"
            , order == "the ACME server could not complete the order for a.test: urn:ietf:params:acme:error:caa: CAA record for a.test prevents issuance"
            )
        , ("the problem of the challenge is preferred to the one of the order", "unauthorized" `isInfixOf` both && not ("the order failed" `isInfixOf` both))
        ,
            ( "failing to fetch the reason does not hide the refusal"
            , unfetched == "the ACME server could not validate the challenge for a.test, and its reason could not be fetched: the ACME server rejected a request for a.test: urn:ietf:params:acme:error:serverInternal: try later"
            )
        , ("an unreadable authorization does not hide the refusal", unreadable == "the ACME server could not validate the challenge for a.test, and its reason could not be fetched: could not read the authorization")
        , ("a refusal without a reason is reported", mute == "the ACME server could not validate the challenge for a.test, and gave no reason")
        , ("a rejected request has the type and detail of its problem", rejected == "the ACME server rejected a request for a.test: urn:ietf:params:acme:error:rejectedIdentifier: not\\na.test")
        , ("a rejection without a problem is shortened", "ServerRejected" `isPrefixOf` opaque && length opaque < 3000)
        ]
  where
    -- the account key, faster to generate than the default one
    writeJWK = do
        jwk <- genJWKecP256
        writeJWKFile jwk (dir </> "account.jwk")

fakeAcme :: Refusal -> IO Application
fakeAcme refusal = do
    refused <- newIORef False
    pure $ \req respond -> do
        isRefused <- readIORef refused
        let host = maybe "" Encoding.decodeUtf8 (requestHeaderHost req)
        let url path = "http://" <> host <> "/" <> path :: Text
        let reply status headers body = respond $ responseLBS status (("Replay-Nonce", "nonce") : headers) (encode body)
        let ok = reply status200 []
        let created path = reply status201 [(hLocation, Encoding.encodeUtf8 (url path))]
        let order =
                object $
                    [ "status" .= (if isRefused then "invalid" else "pending" :: Text)
                    , "expires" .= expiry
                    , "identifiers" .= [identifier]
                    , "authorizations" .= [url "authorization"]
                    , "finalize" .= url "finalize"
                    ]
                        <> ["error" .= err | isRefused, Just err <- [refusal.orderError]]
        let challenge kind =
                object $
                    [ "type" .= kind
                    , "url" .= url "challenge"
                    , "token" .= ("tok-" <> kind)
                    , "status" .= (if isRefused && has (refusal.challengeError kind) then "invalid" else "pending" :: Text)
                    ]
                        <> ["error" .= err | isRefused, Just err <- [refusal.challengeError kind]]
        let authorization =
                object
                    [ "status" .= (if isRefused then "invalid" else "pending" :: Text)
                    , "identifier" .= identifier
                    , "expires" .= expiry
                    , "challenges" .= map challenge ["dns-01", "http-01", "tls-alpn-01"]
                    ]
        case pathInfo req of
            ["directory"] ->
                ok $ object [name .= url path | (name, path) <- endpoints]
            ["nonce"] -> ok Null
            ["account"] -> created "account/1" (object ["status" .= ("valid" :: Text)])
            ["new-order"] -> maybe (created "order" order) (\(status, body) -> reply status [] body) refusal.newOrderReply
            ["order"] -> ok order
            ["authorization"]
                | isRefused, Just (status, body) <- refusal.authorizationReply -> reply status [] body
                | otherwise -> ok authorization
            ["challenge"] -> writeIORef refused True >> ok (challenge "http-01")
            _ -> reply status404 [] Null
  where
    has = maybe False (const True)

    expiry :: Text
    expiry = "2030-01-08T00:00:00Z"

    identifier :: Value
    identifier = object ["type" .= ("dns" :: Text), "value" .= ("a.test" :: Text)]

    endpoints :: [(Aeson.Key, Text)]
    endpoints =
        [ ("newNonce", "nonce")
        , ("newAccount", "account")
        , ("newOrder", "new-order")
        , ("keyChange", "unused")
        , ("renewalInfo", "unused")
        , ("revokeCert", "unused")
        ]
