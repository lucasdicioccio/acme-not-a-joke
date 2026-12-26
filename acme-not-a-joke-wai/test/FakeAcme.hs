{- | A fake ACME server for orders with several names.

It does not check signatures, but it validates challenges for real: it
connects to a local port, asks for the name of the authorization, and compares
the answer with the one expected for this name.

acme-not-a-joke-wai and acme-not-a-joke-warp have a copy each: keep them the
same.
-}
module FakeAcme (
    Fake (..),
    Schedule (..),
    Validator,
    withFakeAcme,
    validateHttp01,
    validateTlsAlpn01,
) where

import Control.Concurrent.Async (forConcurrently_)
import Control.Exception (SomeException, bracket, try)
import Control.Monad (forM_, when)
import qualified Crypto.JOSE.JWK as JWK
import Data.ASN1.BinaryEncoding (DER (..))
import Data.ASN1.Encoding (decodeASN1')
import Data.ASN1.Types (ASN1 (OctetString))
import Data.Aeson (Value (..), encode, object, (.=))
import qualified Data.Aeson as Aeson
import Data.ByteString (ByteString)
import qualified Data.ByteString.Lazy as LByteString
import Data.IORef (atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (nub, (\\))
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Encoding
import qualified Data.X509 as X509
import qualified Network.HTTP.Client as HTTP
import Network.HTTP.Types (hHost, hLocation, status200, status201, status404)
import qualified Network.Socket as Socket
import qualified Network.TLS as TLS
import Network.Wai (Application, pathInfo, requestHeaderHost, responseLBS)
import Network.Wai.Handler.Warp (Port, testWithApplication)

import Acme.NotAJoke.Api.Challenge (Token (..))
import Acme.NotAJoke.Api.Endpoint (BaseUrl)
import Acme.NotAJoke.Api.Validation (KeyAuthorization (..), keyAuthorization)
import Acme.NotAJoke.CertManagement (acmeIdentifierDigest, acmeIdentifierOID, acmeTLSALPNProtocol)

-- | Validates the challenge of a name, says what is wrong otherwise.
type Validator = Text -> Token -> IO (Either String ())

-- | When the server validates the challenges.
data Schedule
    = -- | each challenge when the client replies to it, before the next ones
      OnReply
    | -- | once the client replied to all challenges, in this order (a name can
      -- be there several times, as when validating from several places)
      InOrder [Text]
    | -- | once the client replied to all challenges, all of them at the same
      -- time, several times each
      AtOnce
    deriving (Show)

data Fake = Fake
    { names :: [Text]
    -- ^ the names of the order
    , alreadyValid :: [Text]
    -- ^ those which need no validation (e.g., validated for another order)
    , schedule :: Schedule
    , validate :: Validator
    , certificate :: ByteString
    -- ^ the certificate given in the end, PEM-encoded
    }

{- | Runs the server for a single order, returns the outcome of each
validation next to the result of the action.
-}
withFakeAcme :: Fake -> (BaseUrl -> IO a) -> IO (a, [(Text, Either String ())])
withFakeAcme fake action = do
    replied <- newIORef []
    outcomes <- newIORef []
    finalized <- newIORef False
    let toValidate = fake.names \\ fake.alreadyValid
    let validateNow name = do
            outcome <- fake.validate name (tokenOf name)
            atomicModifyIORef' outcomes (\xs -> ((name, outcome) : xs, ()))
    let onReply name = do
            allReplied <- atomicModifyIORef' replied $ \xs ->
                let ys = nub (name : xs) in (ys, null (toValidate \\ ys))
            case fake.schedule of
                OnReply -> validateNow name
                InOrder order -> when allReplied $ forM_ order validateNow
                AtOnce -> when allReplied $ forConcurrently_ (concat (replicate 4 toValidate)) validateNow

    let app :: Application
        app req respond = do
            done <- readIORef outcomes
            isFinalized <- readIORef finalized
            let host = maybe "" Encoding.decodeUtf8 (requestHeaderHost req)
            let url path = "http://" <> host <> "/" <> path :: Text
            let send status headers body = respond $ responseLBS status (("Replay-Nonce", "nonce") : headers) body
            let ok = send status200 [] . encode
            let created path = send status201 [(hLocation, Encoding.encodeUtf8 (url path))] . encode
            let statusOf :: Text -> Text
                statusOf name
                    | name `elem` fake.alreadyValid = "valid"
                    | otherwise = case [outcome | (validated, outcome) <- done, validated == name] of
                        [] -> "pending"
                        xs | all (== Right ()) xs -> "valid"
                        _ -> "invalid"
            let orderStatus :: Text
                orderStatus
                    | any ((== "invalid") . statusOf) fake.names = "invalid"
                    | any ((== "pending") . statusOf) fake.names = "pending"
                    | isFinalized = "valid"
                    | otherwise = "ready"
            let order =
                    object
                        [ "status" .= orderStatus
                        , "expires" .= expiry
                        , "identifiers" .= map identifier fake.names
                        , "authorizations" .= [url ("authorization/" <> name) | name <- fake.names]
                        , "finalize" .= url "finalize"
                        , "certificate" .= (if orderStatus == "valid" then String (url "certificate") else Null)
                        ]
            let challenge name kind =
                    object
                        [ "type" .= (kind :: Text)
                        , "url" .= url ("challenge/" <> name)
                        , "token" .= (let Token tok = tokenOf name in tok)
                        , "status" .= statusOf name
                        ]
            case pathInfo req of
                ["directory"] -> ok $ object [name .= url path | (name, path) <- endpoints]
                ["nonce"] -> ok Null
                ["account"] -> created "account/1" (object ["status" .= ("valid" :: Text)])
                ["new-order"] -> created "order" order
                ["order"] -> ok order
                ["authorization", name] ->
                    ok $
                        object
                            [ "status" .= statusOf name
                            , "identifier" .= identifier name
                            , "expires" .= expiry
                            , "challenges" .= map (challenge name) ["dns-01", "http-01", "tls-alpn-01"]
                            ]
                ["challenge", name] -> onReply name >> ok (challenge name "http-01")
                ["finalize"] -> writeIORef finalized True >> ok order
                ["certificate"] -> send status200 [] (LByteString.fromStrict fake.certificate)
                _ -> send status404 [] ""

    result <- testWithApplication (pure app) $ \port ->
        action (Text.pack ("http://127.0.0.1:" <> show port <> "/"))
    (,) result . reverse <$> readIORef outcomes
  where
    tokenOf :: Text -> Token
    tokenOf name = Token ("tok-" <> name)

    expiry :: Text
    expiry = "2120-01-08T00:00:00Z"

    identifier :: Text -> Value
    identifier name = object ["type" .= ("dns" :: Text), "value" .= name]

    endpoints :: [(Aeson.Key, Text)]
    endpoints =
        [ ("newNonce", "nonce")
        , ("newAccount", "account")
        , ("newOrder", "new-order")
        , ("keyChange", "unused")
        , ("renewalInfo", "unused")
        , ("revokeCert", "unused")
        ]

-- | HTTP-01 (RFC-8555 section 8.3) against a local port.
validateHttp01 :: JWK.JWK -> Port -> Validator
validateHttp01 jwk port name tok@(Token path) = do
    manager <- HTTP.newManager HTTP.defaultManagerSettings
    base <- HTTP.parseRequest ("http://127.0.0.1:" <> show port <> "/.well-known/acme-challenge/" <> Text.unpack path)
    res <- try (HTTP.httpLbs base{HTTP.requestHeaders = [(hHost, Encoding.encodeUtf8 name)]} manager)
    pure $ case res of
        Left err -> Left (show (err :: SomeException))
        Right rsp
            | HTTP.responseStatus rsp /= status200 -> Left ("got " <> show (HTTP.responseStatus rsp))
            | HTTP.responseBody rsp /= LByteString.fromStrict (Encoding.encodeUtf8 expected) -> Left ("got " <> show (HTTP.responseBody rsp))
            | otherwise -> Right ()
  where
    KeyAuthorization expected = keyAuthorization tok jwk

-- | TLS-ALPN-01 (RFC-8737 section 3) against a local port.
validateTlsAlpn01 :: JWK.JWK -> Port -> Validator
validateTlsAlpn01 jwk port name tok = do
    seen <- newIORef []
    let params =
            (TLS.defaultParamsClient (Text.unpack name) "")
                { TLS.clientHooks =
                    TLS.defaultClientHooks
                        { TLS.onServerCertificate = \_ _ _ (X509.CertificateChain chain) -> do
                            writeIORef seen (map X509.getCertificate chain)
                            -- checked below: it is self-signed
                            pure []
                        , TLS.onSuggestALPN = pure (Just [acmeTLSALPNProtocol])
                        }
                , TLS.clientSupported = TLS.defaultSupported
                }
    res <- try (bracket connect Socket.close (handshake params))
    chain <- readIORef seen
    pure $ case res :: Either SomeException (Maybe ByteString) of
        Left err -> Left ("handshake failed: " <> show err)
        Right protocol
            | protocol /= Just acmeTLSALPNProtocol -> Left ("got the protocol " <> show protocol)
            | map subjects chain /= [Just [X509.AltNameDNS (Text.unpack name)]] -> Left ("got a certificate for " <> show (map subjects chain))
            | concatMap digests chain /= [Right [OctetString (acmeIdentifierDigest (keyAuthorization tok jwk))]] -> Left "got the digest of another key authorization"
            | otherwise -> Right ()
  where
    connect = do
        sock <- Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol
        Socket.connect sock (Socket.SockAddrInet (fromIntegral port) (Socket.tupleToHostAddress (127, 0, 0, 1)))
        pure sock

    handshake params sock = do
        ctx <- TLS.contextNew sock params
        TLS.handshake ctx
        protocol <- TLS.getNegotiatedProtocol ctx
        TLS.bye ctx
        pure protocol

    subjects cert = (\(X509.ExtSubjectAltName xs) -> xs) <$> X509.extensionGet (X509.certExtensions cert)

    digests cert =
        [ decodeASN1' DER (X509.extRawContent ext)
        | let X509.Extensions exts = X509.certExtensions cert
        , ext <- concat exts
        , X509.extRawOID ext == acmeIdentifierOID
        , X509.extRawCritical ext
        ]
