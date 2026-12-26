{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedRecordDot #-}

{- | Requests whose nonce the server rejects (RFC-8555 section 6.5).

A fake ACME server gives each nonce once and accepts it once, like a real one,
and rejects some of them on top of that. It does not check signatures: it keeps
the requests, and the tests check them.
-}
module Main (main) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (forConcurrently)
import Control.Lens (preview, view)
import Control.Monad (forM_, replicateM, unless, void)
import Data.Aeson (Value (..), decode, encode, object, (.=))
import qualified Data.Aeson.Key as Key
import Data.ByteString (ByteString)
import qualified Data.ByteString.Lazy as LByteString
import Data.Either (isRight)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.List (nub)
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Encoding
import qualified Network.HTTP.Client as HTTP
import Network.HTTP.Types (Status, hAccept, hLocation, methodPost, status200, status201, status400, status403, status429, status500, statusCode)
import Network.Wai (Application, pathInfo, requestHeaderHost, requestHeaders, requestMethod, responseLBS, strictRequestBody)
import Network.Wai.Handler.Warp (testWithApplication)
import System.Exit (exitFailure)

import qualified Crypto.JOSE.JWK as JWK
import qualified Crypto.JOSE.JWS as JWS

import Acme.NotAJoke.Api.Account
import Acme.NotAJoke.Api.Authorization (postGetAuthorization)
import Acme.NotAJoke.Api.CSR (CSR)
import Acme.NotAJoke.Api.Certificate (postGetCertificate, readPEM)
import qualified Acme.NotAJoke.Api.Certificate as Certificate
import Acme.NotAJoke.Api.Challenge (Challenge, postGetChallenge, postReplyChallenge)
import Acme.NotAJoke.Api.Endpoint
import Acme.NotAJoke.Api.JWS (KID (..))
import Acme.NotAJoke.Api.KeyChange (postKeyChange)
import Acme.NotAJoke.Api.Nonce (Nonce (..), getNonce)
import Acme.NotAJoke.Api.Order (Finalize (..), Order, OrderIdentifier (..), OrderType (..), createOrder, postFinalizeOrder, postGetOrder, postNewOrder)
import Acme.NotAJoke.Api.Revocation (postRevokeCertificate, postRevokeCertificateWithCertKey, revocationDER)
import Acme.NotAJoke.CertManagement (createCSR)
import Acme.NotAJoke.Client
import Acme.NotAJoke.Dancer
import Acme.NotAJoke.KeyManagement (genRSAKey, jwkFromRSAKey)

main :: IO ()
main = do
    accountKey <- jwkFromRSAKey <$> genRSAKey 2048
    otherKey <- jwkFromRSAKey <$> genRSAKey 2048
    Right csr1 <- flip createCSR ("example.com" :| []) =<< genRSAKey 2048
    let keys = Keys accountKey otherKey csr1

    forM_ (map fst3 (calls keys "")) $ \name -> singleCall keys name
    wholeDance keys
    clientFunctions keys
    afterTheLimit keys
    concurrentOrders keys
    concurrentCalls keys
  where
    fst3 (x, _, _) = x

data Keys = Keys
    { accountJwk1 :: JWK.JWK
    , otherJwk :: JWK.JWK
    -- ^ the new account key, or the one of a certificate
    , csr1 :: CSR
    }

-- * One API call

-- | All the signed requests, with the key which signs them.
calls :: Keys -> BaseUrl -> [(String, JWK.JWK, Nonce -> IO (Either AcmeError ()))]
calls keys base =
    [ ("create account", jwk, \n -> void <$> postCreateAccount jwk (Endpoint (base <> "account")) n (createAccount []))
    , ("fetch account", jwk, \n -> void <$> postFetchAccount jwk (Endpoint (base <> "account")) n (fetchAccount []))
    , ("deactivate account", jwk, \n -> void <$> postDeactivateAccount jwk kid n)
    , ("new order", jwk, \n -> void <$> postNewOrder jwk (Endpoint (base <> "new-order")) kid n exampleOrder)
    , ("poll order", jwk, \n -> void <$> postGetOrder jwk (Url (base <> "order/1")) kid n)
    , ("get authorization", jwk, \n -> void <$> postGetAuthorization jwk kid (Url (base <> "authorization/1")) n)
    , ("reply challenge", jwk, \n -> void <$> postReplyChallenge jwk kid challenge n)
    , ("poll challenge", jwk, \n -> void <$> postGetChallenge jwk kid challenge n)
    , ("finalize order", jwk, \n -> void <$> postFinalizeOrder jwk kid (Url (base <> "finalize/1")) (Finalize keys.csr1) n)
    , ("download certificate", jwk, \n -> void <$> postGetCertificate jwk kid (Url (base <> "certificate/1")) n)
    , ("change account key", jwk, \n -> void <$> postKeyChange jwk keys.otherJwk kid (Endpoint (base <> "key-change")) n)
    , ("revoke certificate", jwk, \n -> void <$> postRevokeCertificate jwk kid (Endpoint (base <> "revoke")) n rev)
    , ("revoke certificate with its key", keys.otherJwk, \n -> void <$> postRevokeCertificateWithCertKey keys.otherJwk (Endpoint (base <> "revoke")) n rev)
    ]
  where
    jwk = keys.accountJwk1
    kid = KID (base <> "account/1")
    rev = revocationDER Nothing "a certificate"

    challenge :: Challenge "challenge-unspecified"
    Just challenge = decode (encode (challengeJSON (base <> "challenge/1")))

exampleOrder :: Order "order-create"
exampleOrder = createOrder (Nothing, Nothing) [OrderIdentifier DNSOrder "example.com"]

singleCall :: Keys -> String -> IO ()
singleCall keys name = do
    once <- run (rejectTimes 1)
    accepted once "rejected once"
    sentTimes 2 once "rejected once"

    thrice <- run (rejectTimes 3)
    accepted thrice "rejected three times"
    sentTimes 4 thrice "rejected three times"

    always <- run (const (Just badNonce))
    failed "badNonce" 400 always "rejected until the limit"
    sentTimes 4 always "rejected until the limit"

    -- everything else is sent once
    let sentOnce what code problem refusal = do
            res <- run (const (Just refusal))
            failed problem code res what
            sentTimes 1 res what
    ok <- run (const Nothing)
    accepted ok "not rejected"
    sentTimes 1 ok "not rejected"
    sentOnce "unauthorized" 403 "unauthorized" (Refusal status403 (problemJSON "unauthorized" "no") FreshNonce)
    sentOnce "malformed, about a badNonce" 400 "malformed" (Refusal status400 (problemJSON "malformed" "urn:ietf:params:acme:error:badNonce") FreshNonce)
    sentOnce "rate limited" 429 "rateLimited" (Refusal status429 (problemJSON "rateLimited" "later") FreshNonce)
    sentOnce "server error, no problem document" 500 "" (Refusal status500 "oops" FreshNonce)
    sentOnce "badNonce without a nonce" 400 "badNonce" badNonce{refusalNonce = NoNonce}
    sentOnce "badNonce with an invalid nonce" 400 "badNonce" badNonce{refusalNonce = InvalidNonce "not base64url \xff"}
    sentOnce "badNonce with an empty nonce" 400 "badNonce" badNonce{refusalNonce = InvalidNonce ""}
  where
    run policy = withFakeAcme policy $ \fake base -> do
        Right nonce <- getNonce (Endpoint (base <> "nonce"))
        let [(key, call1)] = [(k, f) | (n, k, f) <- calls keys base, n == name]
        res <- call1 nonce
        sent <- requests fake
        verified <- traverse (verify key . (.jws)) sent
        pure (res, sent, verified)

    accepted (res, _, _) what = check (label what <> ", accepted") (isRight res)

    failed problem code (res, sent, _) what =
        check (label what <> ", the error is the last one of the server") $
            case res of
                Left err@(ServerRejected rsp) ->
                    statusCode (HTTP.responseStatus rsp) == code
                        && maybe "" shortType (problemType =<< readProblem err) == problem
                        && responseHeader "x-request" rsp == Just (Encoding.encodeUtf8 (Text.pack (show (length sent))))
                _ -> False

    -- the same request each time, with the nonce of the error before it
    sentTimes n (_, sent, verified) what = do
        check (label what <> ", sent " <> show n <> " time(s)") $ length sent == n
        check (label what <> ", signed each time") $ all isRight verified
        check (label what <> ", each with the nonce of the error before it") $
            map (.rejections) sent == [0 .. n - 1] && all followsItsError sent
        check (label what <> ", the same request") $
            length (nub [(s.path, s.accept) | s <- sent]) == 1
                && (name == "change account key" || length (nub (map (.payload) sent)) == 1)

    label what = name <> ", " <> what

    shortType = Text.takeWhileEnd (/= ':')

verify :: JWK.JWK -> JWS.FlattenedJWS JWS.JWSHeader -> IO (Either JWS.Error LByteString.ByteString)
verify jwk jws1 = JWS.runJOSE (maybe (error "no public key") (`JWS.verifyJWS'` jws1) (view JWK.asPublicKey jwk))

-- * Whole operations

-- | Runs a dance, returns the certificate or what went wrong.
dance :: Keys -> BaseUrl -> IO (Either String LByteString.ByteString)
dance keys base = do
    outcome <- newIORef (Left "the dance did not finish")
    let handle step =
            case step of
                WaitingForValidation n | n > 5 -> fail "the order never is valid"
                Done _ cert -> let Certificate.PEM pem = readPEM cert in writeIORef outcome (Right pem)
                AcmeFailure err -> writeIORef outcome (Left (show err))
                InvalidOrder o -> writeIORef outcome (Left (show o))
                OtherError txt -> writeIORef outcome (Left (show txt))
                _ -> pure ()
    runAcmeDance_dns01 (AcmeDancer base keys.accountJwk1 (fetchAccount []) keys.csr1 exampleOrder handle)
    readIORef outcome

wholeDance :: Keys -> IO ()
wholeDance keys = do
    (res, sent, fetched) <- withFakeAcme (rejectTimes 1) $ \fake base ->
        (,,) <$> dance keys base <*> requests fake <*> readIORef fake.fetchedNonces
    check "dance, each request rejected once, gets the certificate" $ res == Right "certificate 1"
    -- account, order, authorization, challenge, poll, finalize, poll, certificate
    check "dance, each request rejected once, sends each request twice" $ map (.rejections) sent == concat (replicate 8 [0, 1])
    check "dance, each request rejected once, uses each nonce once" $ noReplay sent
    check "dance, each request rejected once, fetches a single nonce" $ fetched == 1

-- | The operations of "Acme.NotAJoke.Client" which are not part of a dance.
clientFunctions :: Keys -> IO ()
clientFunctions keys = do
    operation "changeAccountKey" 2 $ \base -> void <$> changeAccountKey base jwk keys.otherJwk (fetchAccount [])
    operation "revokeCertificate" 2 $ \base -> void <$> revokeCertificate base jwk (fetchAccount []) rev
    operation "revokeCertificateWithCertKey" 1 $ \base -> void <$> revokeCertificateWithCertKey base keys.otherJwk rev
    operation "deactivateAccount" 2 $ \base -> void <$> deactivateAccount base jwk (fetchAccount [])
  where
    jwk = keys.accountJwk1
    rev = revocationDER Nothing "a certificate"

    operation :: String -> Int -> (BaseUrl -> IO (Either AcmeError ())) -> IO ()
    operation name n f = do
        (res, sent) <- withFakeAcme (rejectTimes 1) $ \fake base -> (,) <$> f base <*> requests fake
        check (name <> ", each request rejected once, succeeds") $ isRight res
        check (name <> ", each request rejected once, sends each request twice") $ map (.rejections) sent == concat (replicate n [0, 1])

-- | The nonce of the last error is not lost: the next request uses it.
afterTheLimit :: Keys -> IO ()
afterTheLimit keys = do
    (res1, res2, before, after) <- withFakeAcme (const Nothing) $ \fake base -> do
        Right acme <- prepare keys base
        writeIORef fake.policy (rejectTimes 4)
        before <- length <$> requests fake
        res1 <- acme.pollOrder
        res2 <- acme.pollOrder
        after <- requests fake
        pure (res1, res2, before, drop before after)
    check "after the limit, some requests were sent before" $ before > 0
    check "after the limit, the first call fails, the next one succeeds" $ not (isRight res1) && isRight res2
    check "after the limit, the next call has the nonce of the last error" $ map (.rejections) after == [0, 1, 2, 3, 4]
    check "after the limit, uses each nonce once" $ noReplay after

prepare :: Keys -> BaseUrl -> IO (Either AcmeError AcmeSingle)
prepare keys base = prepareAcmeOrder base keys.accountJwk1 (fetchAccount []) keys.csr1 exampleOrder (const True) (const (pure ()))

-- * Several orders at the same time

concurrentOrders :: Keys -> IO ()
concurrentOrders keys = do
    (certificates, sent) <- withFakeAcme (rejectTimes 1) $ \fake base ->
        (,) <$> forConcurrently [1 .. 8 :: Int] (\_ -> dance keys base) <*> requests fake
    check "eight dances at once, each gets a certificate" $ all isRight certificates
    check "eight dances at once, for different orders" $ length (nub certificates) == 8
    check "eight dances at once, each request is sent twice" $ length sent == 8 * 8 * 2
    check "eight dances at once, a retry has the nonce of its own error" $ all followsItsError sent
    check "eight dances at once, each nonce is used once" $ noReplay sent

-- | Calls sharing the same source of nonces.
concurrentCalls :: Keys -> IO ()
concurrentCalls keys = do
    (results, sent) <- withFakeAcme (rejectTimes 1) $ \fake base -> do
        Right acme <- prepare keys base
        before <- length <$> requests fake
        results <- replicateM 5 (forConcurrently [1 .. 8 :: Int] (const acme.pollOrder))
        sent <- requests fake
        pure (concat results, drop before sent)
    check "calls at once for an order, all succeed" $ all isRight results
    check "calls at once for an order, each request is sent twice" $ length sent == 40 * 2
    check "calls at once for an order, a retry has the nonce of an error" $ all followsItsError sent
    check "calls at once for an order, each nonce is used once" $ noReplay sent

-- | Each nonce came from the server, and was used once.
noReplay :: [Sent] -> Bool
noReplay sent = all (.known) sent && length (nub (map (.nonce) sent)) == length sent

-- | A nonce given with an error is only used to send the same request again.
followsItsError :: Sent -> Bool
followsItsError s = s.known && (s.rejections == 0 || s.givenFor == s.path)

-- * The fake server

data Fake = Fake
    { sentRequests :: IORef [Sent]
    , fetchedNonces :: IORef Int
    , policy :: IORef Policy
    }

-- | A signed request the server received.
data Sent = Sent
    { path :: [Text]
    , accept :: Maybe ByteString
    , payload :: Maybe Text
    , nonce :: Text
    , known :: Bool
    -- ^ whether the nonce is one of the server, never used before
    , rejections :: Int
    -- ^ how many times in a row the client was rejected to get this nonce
    , givenFor :: [Text]
    -- ^ the path of the request which got this nonce
    , jws :: JWS.FlattenedJWS JWS.JWSHeader
    }

-- | Refuses a request or not, given the 'rejections' of its nonce.
type Policy = Int -> Maybe Refusal

data Refusal = Refusal
    { refusalStatus :: Status
    , refusalBody :: LByteString.ByteString
    , refusalNonce :: RefusalNonce
    }

data RefusalNonce = FreshNonce | NoNonce | InvalidNonce ByteString

rejectTimes :: Int -> Policy
rejectTimes n k = if k < n then Just badNonce else Nothing

badNonce :: Refusal
badNonce = Refusal status400 (problemJSON "badNonce" "try again") FreshNonce

problemJSON :: Text -> Text -> LByteString.ByteString
problemJSON ty detail = encode $ object ["type" .= ("urn:ietf:params:acme:error:" <> ty), "detail" .= detail]

challengeJSON :: Text -> Value
challengeJSON url1 =
    object ["type" .= ("dns-01" :: Text), "url" .= url1, "token" .= ("tok" :: Text), "status" .= ("pending" :: Text)]

requests :: Fake -> IO [Sent]
requests fake = reverse <$> readIORef fake.sentRequests

withFakeAcme :: Policy -> (Fake -> BaseUrl -> IO a) -> IO a
withFakeAcme policy0 action = do
    fake <- Fake <$> newIORef [] <*> newIORef 0 <*> newIORef policy0
    issued <- newIORef (0 :: Int, Map.empty)
    orderCount <- newIORef (0 :: Int)
    finalizedOrders <- newIORef []

    let issue rejected for = atomicModifyIORef' issued $ \(n, nonces) ->
            let fresh = "nonce-" <> Text.pack (show n)
             in ((n + 1, Map.insert fresh (rejected, for) nonces), fresh)
    let consume nonce1 = atomicModifyIORef' issued $ \(n, nonces) ->
            ((n, Map.delete nonce1 nonces), Map.lookup nonce1 nonces)

    let app :: Application
        app req respond
            | requestMethod req == methodPost = do
                body <- strictRequestBody req
                let Just request = decode body
                let Just signed = decode body
                let Just header = decode . LByteString.fromStrict =<< preview JWK.base64url . Encoding.encodeUtf8 =<< field "protected" request
                let Just nonce1 = field "nonce" header
                found <- consume nonce1
                let (rejected, for) = maybe (0, []) id found
                let sent =
                        Sent
                            { path = pathInfo req
                            , accept = lookup hAccept (requestHeaders req)
                            , payload = field "payload" request
                            , nonce = nonce1
                            , known = found /= Nothing && field "url" header == Just (url (Text.intercalate "/" (pathInfo req)))
                            , rejections = rejected
                            , givenFor = for
                            , jws = signed
                            }
                count <- atomicModifyIORef' fake.sentRequests (\xs -> (sent : xs, length xs + 1))
                decide <- readIORef fake.policy
                -- lets the requests sent at the same time overlap
                threadDelay 500
                case if sent.known then decide rejected else Just badNonce of
                    Just refusal -> do
                        nonceHeader <- case refusal.refusalNonce of
                            FreshNonce -> (\n -> [("Replay-Nonce", Encoding.encodeUtf8 n)]) <$> issue (rejected + 1) (pathInfo req)
                            NoNonce -> pure []
                            InvalidNonce bytes -> pure [("Replay-Nonce", bytes)]
                        respond $ responseLBS refusal.refusalStatus (("X-Request", Encoding.encodeUtf8 (Text.pack (show count))) : nonceHeader) refusal.refusalBody
                    Nothing -> do
                        fresh <- issue 0 (pathInfo req)
                        let send status headers = respond . responseLBS status (("Replay-Nonce", Encoding.encodeUtf8 fresh) : headers)
                        handle send (pathInfo req)
            | pathInfo req == ["directory"] =
                respond $ responseLBS status200 [] $ encode $ object [Key.fromText name .= url path1 | (name, path1) <- endpoints]
            | otherwise = do
                atomicModifyIORef' fake.fetchedNonces (\n -> (n + 1, ()))
                fresh <- issue 0 []
                respond $ responseLBS status200 [("Replay-Nonce", Encoding.encodeUtf8 fresh)] ""
          where
            host = maybe "" Encoding.decodeUtf8 (requestHeaderHost req)
            url path1 = "http://" <> host <> "/" <> path1 :: Text
            location path1 = (hLocation, Encoding.encodeUtf8 (url path1))

            handle send path1 =
                case path1 of
                    ["account"] -> send status201 [location "account/1"] "{}"
                    ["new-order"] -> do
                        n <- atomicModifyIORef' orderCount (\n -> (n + 1, Text.pack (show (n + 1))))
                        send status201 [location ("order/" <> n)] . encode =<< order n
                    ["order", n] -> send status200 [] . encode =<< order n
                    ["authorization", n] ->
                        send status200 [] $
                            encode $
                                object
                                    [ "status" .= ("pending" :: Text)
                                    , "identifier" .= identifier
                                    , "expires" .= expiry
                                    , "challenges" .= [challengeJSON (url ("challenge/" <> n))]
                                    ]
                    ["challenge", n] -> send status200 [] $ encode $ challengeJSON (url ("challenge/" <> n))
                    ["finalize", n] -> do
                        atomicModifyIORef' finalizedOrders (\xs -> (n : xs, ()))
                        send status200 [] . encode =<< order n
                    ["certificate", n] -> send status200 [] ("certificate " <> LByteString.fromStrict (Encoding.encodeUtf8 n))
                    _ -> send status200 [] "{}"

            order n = do
                isFinalized <- elem n <$> readIORef finalizedOrders
                pure $
                    object
                        [ "status" .= (if isFinalized then "valid" else "ready" :: Text)
                        , "expires" .= expiry
                        , "identifiers" .= [identifier]
                        , "authorizations" .= [url ("authorization/" <> n)]
                        , "finalize" .= url ("finalize/" <> n)
                        , "certificate" .= (if isFinalized then String (url ("certificate/" <> n)) else Null)
                        ]

    testWithApplication (pure app) $ \port -> action fake (Text.pack ("http://127.0.0.1:" <> show port <> "/"))
  where
    identifier = object ["type" .= ("dns" :: Text), "value" .= ("example.com" :: Text)]

    expiry :: Text
    expiry = "2120-01-08T00:00:00Z"

    endpoints :: [(Text, Text)]
    endpoints =
        [ ("newNonce", "nonce")
        , ("newAccount", "account")
        , ("newOrder", "new-order")
        , ("keyChange", "key-change")
        , ("renewalInfo", "unused")
        , ("revokeCert", "revoke")
        ]

-- | A textual field of a JSON object.
field :: Text -> Value -> Maybe Text
field = problemText

check :: String -> Bool -> IO ()
check name ok = do
    putStrLn $ (if ok then "ok   " else "FAIL ") <> name
    unless ok exitFailure
