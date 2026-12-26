{- | Several names, validated by a fake ACME server against the servers of
'runAutoHttpsWith': in one order (hence one certificate) with an issuer of our
own, and in one order per name as the issuers of the library do.
-}
module Main (main) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (withAsync)
import Control.Exception (SomeException, bracket, try)
import Control.Monad (unless)
import qualified Crypto.JOSE.JWK as JWK
import qualified Crypto.PubKey.RSA as RSA
import Data.ByteString (ByteString)
import qualified Data.ByteString.Lazy as LByteString
import Data.Either (isRight)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Data.List (nub, sort)
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.List.NonEmpty as NonEmpty
import Data.Text (Text)
import qualified Data.Text as Text
import Data.Time.Clock (addUTCTime, getCurrentTime)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Network.HTTP.Types (status200)
import qualified Network.Socket as Socket
import qualified Network.TLS as TLS
import Network.Wai (responseLBS)
import Network.Wai.Handler.Warp (Port, defaultSettings, openFreePort, setOnException, setPort)
import System.Directory (createDirectoryIfMissing, getTemporaryDirectory, removePathForcibly)
import System.Exit (exitFailure)
import System.FilePath ((</>))

import Acme.NotAJoke.Api.Account (fetchAccount1)
import Acme.NotAJoke.Api.Certificate (PEM (..), readPEM)
import Acme.NotAJoke.Api.Order (OrderIdentifier (..), OrderType (..), createOrder)
import Acme.NotAJoke.Api.Validation (KeyAuthorization (..))
import Acme.NotAJoke.CertManagement (createCSR, createTLSALPN01Certificate, encodeCertificateChain)
import Acme.NotAJoke.Dancer (AcmeDancer (..), DanceStep (..))
import Acme.NotAJoke.KeyManagement (genJWKecP256, genRSAKey, writeJWKFile)
import Acme.NotAJoke.Wai.Http01 (runAcmeDance_http01_wai)
import Acme.NotAJoke.Wai.TlsAlpn01 (runAcmeDance_tlsalpn01_wai)
import Acme.NotAJoke.Warp
import FakeAcme

main :: IO ()
main = do
    jwk <- genJWKecP256
    key <- genRSAKey 2048
    results <-
        sequence $
            [ withStateDirectory $ servers jwk key method (oneCertificate jwk when_) (title <> ", one certificate, " <> show when_) ("a.test" :| [])
            | (method, title) <- methods
            , when_ <- [OnReply, InOrder ["c.test", "a.test", "b.test", "a.test"], AtOnce]
            ]
                <> [ withStateDirectory $ \dir -> servers jwk key method (oneCertificateEach (dir </> "account.jwk")) (title <> ", one certificate each") abc dir
                   | (method, title) <- methods
                   ]
    mapM_ report (concat results)
    unless (all snd (concat results)) exitFailure
    putStrLn "ok"
  where
    methods = [(Http01, "http-01"), (TlsAlpn01, "tls-alpn-01")]

    report (name, ok) = putStrLn $ (if ok then "pass: " else "FAIL: ") <> name

abc :: NonEmpty Text
abc = "a.test" :| ["b.test", "c.test"]

-- | Makes an issuer, which validates names with a validator and logs.
type Issuing = ChallengeMethod -> Validator -> IORef [(Text, Either String ())] -> Challenges -> Issuer

{- | Runs the servers and the manager for some domains: every name of
'abc' is validated, and the HTTPS server presents a certificate.
-}
servers :: JWK.JWK -> RSA.PrivateKey -> ChallengeMethod -> Issuing -> String -> NonEmpty Domain -> FilePath -> IO [(String, Bool)]
servers jwk key method issuing title managed dir = do
    writeJWKFile jwk (dir </> "account.jwk")
    httpPort <- freePort
    httpsPort <- freePort
    outcomes <- newIORef []
    obtained <- newIORef []
    failures <- newIORef []
    let app _ respond = respond $ responseLBS status200 [] "hello"
    let quiet = setOnException (\_ _ -> pure ()) defaultSettings
    let settings = defaultAutoHttps "http://unused.test/" managed [] dir
    let cfg =
            settings
                { managerSettings =
                    settings.managerSettings
                        { generateKey = pure key
                        , onEvent = \e -> case e of
                            CertificateObtained domain _ -> atomicModifyIORef' obtained (\xs -> (domain : xs, ()))
                            CertificateFailed _ reason _ -> atomicModifyIORef' failures (\xs -> (reason : xs, ()))
                            _ -> pure ()
                        }
                , challengeMethod = method
                , httpSettings = setPort httpPort quiet
                , httpsSettings = setPort httpsPort quiet
                }
    let validator =
            case method of
                Http01 -> validateHttp01 jwk httpPort
                TlsAlpn01 -> validateTlsAlpn01 jwk httpsPort
    -- the manager starts at the same time as the servers
    let issuer challenges domain certKey = do
            mapM_ waitForPort [httpPort, httpsPort]
            issuing method validator outcomes challenges domain certKey
    withAsync (runAutoHttpsWith issuer cfg app) $ \_ -> do
        served <- pollUntil (allObtained obtained) failures
        presented <- and <$> mapM (hasCertificate httpsPort) (NonEmpty.toList abc)
        validated <- readIORef outcomes
        failed <- readIORef failures
        let wrong = nub [(name, err) | (name, Left err) <- validated]
        pure
            [ (title <> ": each name is answered with its own challenge" <> (if null wrong then "" else " " <> show wrong), sort (nub (map fst validated)) == NonEmpty.toList abc && all (isRight . snd) validated)
            , (title <> ": the HTTPS server gets its certificates" <> (if null failed then "" else " " <> show failed), served && presented && null failed)
            ]
  where
    allObtained obtained = (== sort (NonEmpty.toList managed)) . sort <$> readIORef obtained

    -- stops at the first failure: the manager would wait before retrying
    pollUntil action failures = go (300 :: Int)
      where
        go 0 = pure False
        go n = do
            ok <- action
            failed <- readIORef failures
            if ok || not (null failed) then pure ok else threadDelay 100000 >> go (n - 1)

-- | One order for all 'abc', whatever the domain asked by the manager.
oneCertificate :: JWK.JWK -> Schedule -> Issuing
oneCertificate jwk when_ method validator outcomes challenges domain key = do
    request <- either fail pure =<< createCSR key abc
    result <- newIORef (Left "no certificate")
    cert <- certificateFor key domain
    let handle step =
            case step of
                Done _ obtained -> let PEM bytes = readPEM obtained in atomicModifyIORef' result (const (Right (LByteString.toStrict bytes), ()))
                InvalidOrder _ -> atomicModifyIORef' result (const (Left "invalid order", ()))
                _ -> pure ()
    let dance url =
            run
                AcmeDancer
                    { baseUrl = url
                    , accountJwk = jwk
                    , account = fetchAccount1 True False []
                    , csr = request
                    , order = createOrder (Nothing, Nothing) [OrderIdentifier DNSOrder name | name <- NonEmpty.toList abc]
                    , handleStep = handle
                    }
    ((), seen) <- withFakeAcme (Fake (NonEmpty.toList abc) [] when_ validator cert) dance
    atomicModifyIORef' outcomes (\xs -> (xs <> seen, ()))
    readIORef result
  where
    run =
        case method of
            Http01 -> runAcmeDance_http01_wai challenges.http01
            TlsAlpn01 -> runAcmeDance_tlsalpn01_wai challenges.tlsAlpn01

-- | The issuers of the library: one order per domain.
oneCertificateEach :: FilePath -> Issuing
oneCertificateEach accountKey method validator outcomes challenges domain key = do
    cert <- certificateFor key domain
    (issued, seen) <- withFakeAcme (Fake [domain] [] AtOnce validator cert) $ \url -> do
        let settings = (defaultAcmeSettings url accountKey []){pollDelay = const 0}
        case method of
            Http01 -> acmeIssuer settings challenges.http01 domain key
            TlsAlpn01 -> acmeTlsAlpn01Issuer settings challenges.tlsAlpn01 domain key
    atomicModifyIORef' outcomes (\xs -> (xs <> seen, ()))
    pure issued

{- | Stands for the certificate of an ACME server: the manager only wants one
for its key, and valid for more than its renewal period.
-}
certificateFor :: RSA.PrivateKey -> Domain -> IO ByteString
certificateFor key domain = do
    now <- getCurrentTime
    created <- createTLSALPN01Certificate key (addUTCTime (-86400) now, addUTCTime (90 * 86400) now) domain (KeyAuthorization "issued")
    either fail (pure . encodeCertificateChain . pure) created

-- | Whether a handshake for a name succeeds.
hasCertificate :: Port -> Text -> IO Bool
hasCertificate port name =
    succeeds $ bracket (connect port) Socket.close $ \sock -> do
        ctx <- TLS.contextNew sock params
        TLS.handshake ctx
        TLS.bye ctx
  where
    params =
        (TLS.defaultParamsClient (Text.unpack name) "")
            { TLS.clientHooks = TLS.defaultClientHooks{TLS.onServerCertificate = \_ _ _ _ -> pure []}
            , TLS.clientSupported = TLS.defaultSupported
            }

waitForPort :: Port -> IO ()
waitForPort port = go (100 :: Int)
  where
    go 0 = fail ("nothing listens on port " <> show port)
    go n = do
        listening <- succeeds (bracket (connect port) Socket.close (const (pure ())))
        unless listening $ threadDelay 50000 >> go (n - 1)

succeeds :: IO () -> IO Bool
succeeds action = either failed (const True) <$> try action
  where
    failed :: SomeException -> Bool
    failed _ = False

connect :: Port -> IO Socket.Socket
connect port = do
    sock <- Socket.socket Socket.AF_INET Socket.Stream Socket.defaultProtocol
    Socket.connect sock (Socket.SockAddrInet (fromIntegral port) (Socket.tupleToHostAddress (127, 0, 0, 1)))
    pure sock

freePort :: IO Port
freePort = do
    (port, sock) <- openFreePort
    Socket.close sock
    pure port

withStateDirectory :: (FilePath -> IO a) -> IO a
withStateDirectory action = do
    tmp <- getTemporaryDirectory
    stamp <- getPOSIXTime
    let path = tmp </> ("acme-not-a-joke-warp-several-names-" <> show (fromEnum stamp))
    bracket (createDirectoryIfMissing True path >> pure path) removePathForcibly action
