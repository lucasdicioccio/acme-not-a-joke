{-# LANGUAGE DataKinds #-}

{- | A whole DNS-01 dance against a Pebble server (Pebble 2.10.3 offers
@dns-persist-01@ challenges, and serves its directory at @\/dir@).

Skipped unless @ACME_PEBBLE_DIRECTORY@ is set to the URL of the directory of
a Pebble server running with @PEBBLE_VA_ALWAYS_VALID=1@, whose TLS
certificate is trusted (e.g., @SYSTEM_CERTIFICATE_PATH@ pointing to a
directory holding Pebble's @pebble.minica.pem@). See
@scripts/pebble-test.sh@.
-}
module Main (main) where

import Control.Concurrent (threadDelay)
import Data.IORef (modifyIORef, newIORef, readIORef)
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.Text as Text
import System.Environment (lookupEnv)
import System.Exit (exitFailure)

import Acme.NotAJoke.Api.Account (fetchAccount1)
import Acme.NotAJoke.Api.Certificate (readPEM)
import Acme.NotAJoke.Api.Endpoint (readProblem)
import Acme.NotAJoke.Api.Order (OrderIdentifier (..), OrderType (..), createOrder)
import Acme.NotAJoke.CertManagement (certificateChain, createCSR)
import Acme.NotAJoke.Dancer
import Acme.NotAJoke.KeyManagement (genRSAKey, jwkFromRSAKey)

main :: IO ()
main = do
    dir <- lookupEnv "ACME_PEBBLE_DIRECTORY"
    case dir of
        Nothing -> putStrLn "skip pebble: ACME_PEBBLE_DIRECTORY is not set"
        Just url -> do
            -- a wildcard and its apex: two DNS-01 challenges, next to
            -- the dns-persist-01 ones Pebble 2.10.3 offers
            dance (Text.pack url) ("*.example.com" :| ["example.com"])
            dance (Text.pack url) ("www.example.com" :| [])

dance :: Text.Text -> NonEmpty Text.Text -> IO ()
dance url domains = do
    accountJwk <- jwkFromRSAKey <$> genRSAKey 2048
    certKey <- genRSAKey 2048
    Right csr <- createCSR certKey domains
    let o = createOrder (Nothing, Nothing) [OrderIdentifier DNSOrder d | d <- foldr (:) [] domains]
    outcome <- newIORef Nothing
    let handle step =
            case step of
                WaitingForValidation n -> threadDelay (min 5 (succ n) * 200000)
                Done _ cert -> modifyIORef outcome (const (Just (either (const 0) length (certificateChain (readPEM cert)))))
                InvalidOrder o' -> failWith ("invalid order: " <> show o')
                OtherError txt -> failWith ("other error: " <> show txt)
                AcmeFailure err -> failWith ("acme failure: " <> show (readProblem err) <> " " <> show err)
                _ -> pure ()
    -- creates the account when it does not exist
    runAcmeDance_dns01 (AcmeDancer url accountJwk (fetchAccount1 True False []) csr o handle)
    chain <- readIORef outcome
    case chain of
        Just n | n > 0 -> putStrLn $ "ok   pebble, certificate for " <> show (foldr (:) [] domains)
        _ -> failWith $ "no certificate for " <> show (foldr (:) [] domains)
  where
    failWith msg = do
        putStrLn $ "FAIL pebble, " <> msg
        exitFailure
