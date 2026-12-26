{- | Requests whose nonce the server rejects (RFC-8555 section 6.5).

A server can reject a nonce at any time (e.g., because it is too old). The
request then has had no effect, and the error carries a fresh nonce with which
to send it again.
-}
module Acme.NotAJoke.Internal.BadNonce (
    retryBadNonce,
    maxRetries,
) where

import Control.Monad (guard)
import qualified Data.ByteString as ByteString
import Data.Word (Word8)

import Acme.NotAJoke.Api.Endpoint
import Acme.NotAJoke.Api.Nonce

-- | How many times a request is sent again, after the first time.
maxRetries :: Int
maxRetries = 3

{- | Runs an API call which signs and sends a single request with the given
nonce, and runs it again when the server rejects this nonce.

The nonce of the next attempt is the one of the error, as the RFC requires. It
is given to the call directly rather than saved in a 'Fetcher', where a request
sent at the same time could take it.

Any other outcome is returned as it is, as is a @badNonce@ error without a
(valid) nonce, or the last one once there are no retries left.
-}
retryBadNonce :: Nonce -> (Nonce -> IO (Either AcmeError a)) -> IO (Either AcmeError a)
retryBadNonce nonce0 attempt = go maxRetries nonce0
  where
    go retries nonce = do
        res <- attempt nonce
        case res of
            Left err | retries > 0, Just fresh <- replacementNonce err -> go (retries - 1) fresh
            _ -> pure res

-- | The nonce to use instead of the one the server rejected.
replacementNonce :: AcmeError -> Maybe Nonce
replacementNonce err = do
    guard $ (problemType =<< readProblem err) == Just "urn:ietf:params:acme:error:badNonce"
    rsp <- errorResponse err
    bytes <- responseHeader "replay-nonce" rsp
    -- clients must ignore invalid nonces (RFC-8555 section 6.5.1)
    guard $ not (ByteString.null bytes) && ByteString.all isBase64Url bytes
    rawResponseNonce rsp

isBase64Url :: Word8 -> Bool
isBase64Url = (`ByteString.elem` "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
