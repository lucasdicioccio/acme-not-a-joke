-- | The @meta@ field of the directory of an ACME server (RFC-8555 section 7.1.1).
module Acme.NotAJoke.Api.Meta where

import Data.Aeson (FromJSON (..), withObject, (.!=), (.:?))
import Data.Text (Text)

import Acme.NotAJoke.Api.Endpoint (Url)

-- | A domain name that CAA records can use to designate the ACME server.
type CAAIdentity = Text

{- | RFC-defined ACME server metadata.

Every field of @meta@ is optional in RFC-8555, and servers leave some out
(e.g., Pebble has no @website@).
-}
data Meta
    = Meta
    { caaIdentities :: [CAAIdentity]
    -- ^ empty when the server lists none
    , termsOfService :: Maybe (Url "TOS")
    , website :: Maybe (Url "website")
    }
    deriving (Show)

instance FromJSON Meta where
    parseJSON = withObject "Meta" $ \o ->
        Meta
            <$> o .:? "caaIdentities" .!= []
            <*> o .:? "termsOfService"
            <*> o .:? "website"
