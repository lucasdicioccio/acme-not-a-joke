{- | Orders for several names in one certificate: whole dances against a fake
ACME server, which validates each name against a running server.
-}
module Main (main) where

import Control.Concurrent.Async (concurrently, withAsync)
import Control.Monad (unless)
import qualified Crypto.JOSE.JWK as JWK
import qualified Crypto.PubKey.RSA as RSA
import Data.Either (isRight)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.List (nub, sort, (\\))
import qualified Data.List.NonEmpty as NonEmpty
import Data.Text (Text)
import Network.HTTP.Types (status200, status404)
import Network.Wai (responseLBS)
import Network.Wai.Handler.Warp (defaultSettings, openFreePort, setOnException, testWithApplication)
import Network.Wai.Handler.WarpTLS (runTLSSocket)
import System.Exit (exitFailure)

import Acme.NotAJoke.Api.Account (fetchAccount1)
import Acme.NotAJoke.Api.Order (OrderIdentifier (..), OrderType (..), createOrder)
import Acme.NotAJoke.Api.Validation (KeyAuthorization (..))
import Acme.NotAJoke.CertManagement (createCSR)
import Acme.NotAJoke.Dancer (AcmeDancer (..), DanceStep (..), runAcmeDance_http01, runAcmeDance_tlsalpn01)
import Acme.NotAJoke.KeyManagement (genJWKecP256, genRSAKey)
import Acme.NotAJoke.Wai.Http01
import Acme.NotAJoke.Wai.TlsAlpn01
import Acme.NotAJoke.Wai.WarpTLS (liveTlsSettings, newCertificateStore, setCredential)
import FakeAcme

main :: IO ()
main = do
    jwk <- genJWKecP256
    key <- genRSAKey 2048
    results <- (<>) <$> http01 jwk key <*> tlsAlpn01 jwk key
    mapM_ report results
    unless (all snd results) exitFailure
    putStrLn "ok"
  where
    report (name, ok) = putStrLn $ (if ok then "pass: " else "FAIL: ") <> name

http01 :: JWK.JWK -> RSA.PrivateKey -> IO [(String, Bool)]
http01 jwk key = do
    store <- newChallengeStore
    let app _ respond = respond $ responseLBS status404 [] "not found"
    testWithApplication (pure (http01Middleware store app)) $ \port -> do
        let validator = validateHttp01 jwk port
        let steps dancer = do
                handler <- http01Steps store dancer.handleStep
                runAcmeDance_http01 dancer{handleStep = handler}
        results <- scenarios "http-01" jwk key validator (runAcmeDance_http01_wai store) steps
        left <- listChallenges store
        pure $ results <> [("http-01: no challenge is left in the store", null left)]

tlsAlpn01 :: JWK.JWK -> RSA.PrivateKey -> IO [(String, Bool)]
tlsAlpn01 jwk key = do
    store <- newTlsAlpn01Store
    -- there is a regular certificate, which must not be given to the validations
    certificates <- newCertificateStore
    setCredential certificates =<< either fail pure =<< challengeCredential key "regular.test" (KeyAuthorization "unrelated")
    (port, sock) <- openFreePort
    let app _ respond = respond $ responseLBS status200 [] "hello"
    let server = runTLSSocket (withTlsAlpn01 store (liveTlsSettings certificates)) (setOnException (\_ _ -> pure ()) defaultSettings) sock app
    withAsync server $ \_ -> do
        let validator = validateTlsAlpn01 jwk port
        let steps dancer = do
                handler <- tlsAlpn01Steps store dancer.handleStep
                runAcmeDance_tlsalpn01 dancer{handleStep = handler}
        results <- scenarios "tls-alpn-01" jwk key validator (runAcmeDance_tlsalpn01_wai store) steps
        left <- listTlsAlpn01 store
        pure $ results <> [("tls-alpn-01: no challenge is left in the store", null left)]

scenarios ::
    String ->
    JWK.JWK ->
    RSA.PrivateKey ->
    Validator ->
    -- | the dance serving its challenges
    (AcmeDancer -> IO ()) ->
    -- | the same with the step handler
    (AcmeDancer -> IO ()) ->
    IO [(String, Bool)]
scenarios kind jwk key validator dance steps = do
    let run = oneOrder kind jwk key validator dance
    concat
        <$> sequence
            [ run "one name" ["a.test"] [] AtOnce
            , run "validated as the client replies" abc [] OnReply
            , run "validated in the order of the names" abc [] (InOrder abc)
            , run "validated in the reverse order" abc [] (InOrder (reverse abc))
            , run "validated again after the others are done" abc [] (InOrder ["b.test", "a.test", "b.test", "c.test", "a.test", "b.test"])
            , run "validated at the same time" abc [] AtOnce
            , run "the first name is valid already" abc ["a.test"] AtOnce
            , run "the last name is valid already" abc ["c.test"] AtOnce
            , oneOrder kind jwk key validator steps "with the step handler" abc [] AtOnce
            , uncurry (<>)
                <$> concurrently
                    (run "two orders at the same time (1)" ["a.test", "b.test"] [] AtOnce)
                    (run "two orders at the same time (2)" ["c.test", "d.test"] [] AtOnce)
            ]
  where
    abc = ["a.test", "b.test", "c.test"]

-- | One order: every name is validated, and the client gets the certificate.
oneOrder :: String -> JWK.JWK -> RSA.PrivateKey -> Validator -> (AcmeDancer -> IO ()) -> String -> [Text] -> [Text] -> Schedule -> IO [(String, Bool)]
oneOrder kind jwk key validator dance title domains valid when_ = do
    request <- either fail pure =<< createCSR key (NonEmpty.fromList domains)
    end <- newIORef []
    let handle step =
            case step of
                Done _ _ -> modifyIORef' end ("done" :)
                InvalidOrder _ -> modifyIORef' end ("invalid order" :)
                OtherError err -> modifyIORef' end (show err :)
                AcmeFailure err -> modifyIORef' end (show err :)
                _ -> pure ()
    let dancer url =
            AcmeDancer
                { baseUrl = url
                , accountJwk = jwk
                , account = fetchAccount1 True False []
                , csr = request
                , order = createOrder (Nothing, Nothing) [OrderIdentifier DNSOrder name | name <- domains]
                , handleStep = handle
                }
    ((), outcomes) <- withFakeAcme (Fake domains valid when_ validator "certificate") (dance . dancer)
    ended <- readIORef end
    let wrong = nub [(name, err) | (name, Left err) <- outcomes]
    let validated = sort (nub (map fst outcomes)) == sort (domains \\ valid)
    pure
        [ (label <> ": each name is answered with its own challenge" <> (if null wrong then "" else " " <> show wrong), validated && all (isRight . snd) outcomes)
        , (label <> ": the client gets the certificate" <> (if ended == ["done"] then "" else " " <> show ended), ended == ["done"])
        ]
  where
    label = kind <> ", " <> title
