/*
 *  Copyright 2026 Curity AB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

package io.curity.identityserver.plugin.idjag;

import se.curity.identityserver.sdk.config.Configuration;
import se.curity.identityserver.sdk.config.annotation.DefaultBoolean;
import se.curity.identityserver.sdk.config.annotation.DefaultEnum;
import se.curity.identityserver.sdk.config.annotation.DefaultLong;
import se.curity.identityserver.sdk.config.annotation.Description;
import se.curity.identityserver.sdk.config.annotation.ListKey;
import se.curity.identityserver.sdk.config.annotation.RangeConstraint;
import se.curity.identityserver.sdk.service.ExceptionFactory;
import se.curity.identityserver.sdk.service.crypto.AsymmetricSigningCryptoStore;
import se.curity.identityserver.sdk.service.introspecter.IdTokenIntrospecter;
import se.curity.identityserver.sdk.service.introspecter.RefreshTokenIntrospecter;

import java.util.List;
import java.util.Optional;

public interface IdJagTokenProcedureConfig extends Configuration
{
    ExceptionFactory getExceptionFactory();

    // ------------------------------------------------------------------ this server

    @Description("Validates ID tokens presented as subject_token: a custom token issuer of the token profile with "
            + "the id_token purpose. It verifies with its own signing key, so that must be the key the profile signs "
            + "ID tokens with.")
    IdTokenIntrospecter getIdTokenIntrospecter();

    @Description("Validates refresh tokens presented as subject_token: a custom opaque token issuer of the token "
            + "profile with the refresh_token purpose, using the data source the profile stores refresh tokens in. "
            + "Refresh tokens are refused when this is not set; ID tokens are always accepted.")
    Optional<RefreshTokenIntrospecter> getRefreshTokenIntrospecter();

    @Description("Issuer of ID-JAGs (the iss claim). When not set, the issuer of the subject token is used, which "
            + "is the issuer of the token profile. Set it when the profile has additional issuers, so that ID-JAGs "
            + "always have the current one.")
    Optional<String> getIssuer();

    // ------------------------------------------------------------------ signing

    @Description("Key used to sign ID-JAGs. Resource authorization servers find it in the JWKS of the token "
            + "profile, which only has the signing keys of the profile's JWT token issuers. Use the key of one of "
            + "them, such as the custom ID token issuer of id-token-introspecter.")
    AsymmetricSigningCryptoStore getSigningKey();

    @Description("JWS algorithm for ID-JAGs. RS256 is mandatory to implement for every resource authorization "
            + "server, so other algorithms should only be used when all resource authorization servers support it.")
    @DefaultEnum("RS256")
    SigningAlgorithm getSigningAlgorithm();

    @Description("Lifetime of an issued ID-JAG, in seconds. ID-JAGs are meant to be redeemed right away, so keep "
            + "this short.")
    @DefaultLong(300)
    @RangeConstraint(min = 10, max = 3600)
    long getIdJagLifetime();

    // ------------------------------------------------------------------ audiences

    @Description("Resource authorization servers this server issues ID-JAGs for. The audience parameter of the "
            + "request must exactly equal the issuer of one of them.")
    List<ResourceAuthorizationServer> getResourceAuthorizationServers();

    interface ResourceAuthorizationServer extends Configuration
    {
        @ListKey
        @Description("Issuer identifier of the resource authorization server, exactly as in its authorization "
                + "server metadata. It becomes the aud claim of the ID-JAG.")
        String getIssuer();

        @Description("Resource identifiers (RFC 8707) governed by this resource authorization server. When set, "
                + "a requested resource that is not listed is rejected with invalid_target. When empty, any "
                + "absolute URI is accepted.")
        List<String> getResources();

        @Description("Reject requests that do not include a resource parameter.")
        @DefaultBoolean(false)
        boolean getRequireResource();

        @Description("Scopes defined by the resource authorization server that clients may request. When set, "
                + "only these are granted. When empty, the requested scope is passed through unchanged.")
        List<String> getAllowedScopes();

        @Description("Client identifiers at the resource authorization server, for clients whose client_id "
                + "there differs from their client_id here.")
        List<ClientMapping> getClientMappings();

        @Description("Only issue ID-JAGs to clients listed in client-mappings. Other clients get access_denied. "
                + "When disabled, every client with the token exchange capability can get ID-JAGs for this "
                + "resource authorization server.")
        @DefaultBoolean(true)
        boolean getRequireClientMapping();

        @Description("Add the email claim of the subject token to the ID-JAG, when it has one.")
        @DefaultBoolean(false)
        boolean getIncludeEmail();

        @Description("Add an RFC 9493 sub_id claim of the iss_sub format to the ID-JAG.")
        @DefaultBoolean(false)
        boolean getIncludeSubjectIdentifier();
    }

    interface ClientMapping extends Configuration
    {
        @ListKey
        @Description("Client ID at this server.")
        String getClientId();

        @Description("Client ID of the same client at the resource authorization server. It becomes the "
                + "client_id claim of the ID-JAG.")
        String getResourceAuthorizationServerClientId();
    }
}
