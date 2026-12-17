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

import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.MalformedClaimException;
import org.jose4j.jwt.consumer.ErrorCodes;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.jwt.consumer.JwtContext;
import org.jose4j.jwx.JsonWebStructure;
import org.jose4j.keys.resolvers.JwksVerificationKeyResolver;
import org.jose4j.lang.JoseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Validates an OpenID Connect ID token that this server issued, presented as subject_token.
 *
 * <p>Implements section 4.3.3 of draft-ietf-oauth-identity-assertion-authz-grant for identity assertions: the token
 * must be an ID token (not an access token, ID-JAG or other JWT signed with the same key), it must be valid, and its
 * audience must be the authenticated client.
 */
public final class IdTokenValidator
{
    private static final Logger _logger = LoggerFactory.getLogger(IdTokenValidator.class);

    private static final String[] PERMITTED_ALGORITHMS = {
            AlgorithmIdentifiers.RSA_USING_SHA256,
            AlgorithmIdentifiers.RSA_USING_SHA384,
            AlgorithmIdentifiers.RSA_USING_SHA512,
            AlgorithmIdentifiers.RSA_PSS_USING_SHA256,
            AlgorithmIdentifiers.RSA_PSS_USING_SHA384,
            AlgorithmIdentifiers.RSA_PSS_USING_SHA512,
            AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256,
            AlgorithmIdentifiers.ECDSA_USING_P384_CURVE_AND_SHA384,
            AlgorithmIdentifiers.ECDSA_USING_P521_CURVE_AND_SHA512,
            AlgorithmIdentifiers.EDDSA
    };

    // ID tokens are untyped or typed as plain JWT. Anything else, such as at+jwt or oauth-id-jag+jwt, is another
    // kind of token and must be rejected.
    private static final Set<String> PERMITTED_TYPES = Set.of("jwt", "application/jwt");

    // The Curity Identity Server marks the tokens it issues with a purpose claim. ID tokens have purpose "id".
    private static final String PURPOSE_CLAIM = "purpose";
    private static final String ID_TOKEN_PURPOSE = "id";

    /**
     * The verification keys, with a way to fetch them again after a key rotation.
     */
    public interface KeySource
    {
        ProviderMetadata.Snapshot current() throws IOException;

        ProviderMetadata.Snapshot refreshed() throws IOException;
    }

    private final int _clockSkewSeconds;
    private final boolean _requirePurpose;

    /**
     * @param requirePurpose whether a token without a purpose claim is rejected. When false, only a purpose other
     *                       than "id" is rejected.
     */
    public IdTokenValidator(long clockSkewSeconds, boolean requirePurpose)
    {
        _clockSkewSeconds = (int) clockSkewSeconds;
        _requirePurpose = requirePurpose;
    }

    /**
     * @param idToken  the subject_token value
     * @param clientId the client_id of the authenticated client, which must be the audience of the ID token
     * @throws IdJagException invalid_request when the token is not a valid ID token for the client
     * @throws IOException    when the metadata or keys cannot be loaded
     */
    public SubjectInfo validate(String idToken, String clientId, KeySource keys) throws IOException
    {
        ProviderMetadata.Snapshot metadata = keys.current();
        @Nullable String kid = keyIdOf(idToken);

        if (kid != null && !hasKey(metadata.jwks(), kid))
        {
            metadata = keys.refreshed();
        }

        JwtContext context;

        try
        {
            context = consumer(metadata, clientId).process(idToken);
        }
        catch (InvalidJwtException e)
        {
            _logger.debug("subject_token rejected as ID token: {}", e.getMessage());

            if (e.hasErrorCode(ErrorCodes.EXPIRED))
            {
                throw IdJagException.invalidRequest("The subject_token has expired");
            }

            if (e.hasErrorCode(ErrorCodes.AUDIENCE_INVALID) || e.hasErrorCode(ErrorCodes.AUDIENCE_MISSING))
            {
                throw IdJagException.invalidRequest("Audience validation failed");
            }

            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }

        checkType(context);

        JwtClaims claims = context.getJwtClaims();

        try
        {
            checkPurpose(claims);
            checkAuthorizedParty(claims, clientId);

            return SubjectInfo.fromClaims(claims.getSubject(), claims.getClaimsMap());
        }
        catch (MalformedClaimException e)
        {
            _logger.debug("subject_token has a malformed claim: {}", e.getMessage());
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }
    }

    private JwtConsumer consumer(ProviderMetadata.Snapshot metadata, String clientId)
    {
        return new JwtConsumerBuilder()
                .setExpectedIssuer(metadata.issuer())
                .setExpectedAudience(clientId)
                .setRequireSubject()
                .setRequireExpirationTime()
                .setRequireIssuedAt()
                .setAllowedClockSkewInSeconds(_clockSkewSeconds)
                .setVerificationKeyResolver(new JwksVerificationKeyResolver(metadata.jwks().getJsonWebKeys()))
                .setJwsAlgorithmConstraints(new AlgorithmConstraints(
                        AlgorithmConstraints.ConstraintType.PERMIT, PERMITTED_ALGORITHMS))
                .build();
    }

    private static void checkType(JwtContext context)
    {
        List<JsonWebStructure> joseObjects = context.getJoseObjects();

        if (joseObjects.size() != 1)
        {
            // Nested (signed and encrypted) JWTs are not issued as ID tokens by this server.
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }

        @Nullable String type = joseObjects.getFirst().getHeader("typ");

        if (type != null && !PERMITTED_TYPES.contains(type.toLowerCase(Locale.ROOT)))
        {
            throw IdJagException.invalidRequest("The subject_token is not an ID token");
        }
    }

    // Access tokens of this server can have the client as audience too, so the purpose claim is what positively
    // identifies an ID token (section 4.3.3 of the draft).
    private void checkPurpose(JwtClaims claims) throws MalformedClaimException
    {
        if (claims.hasClaim(PURPOSE_CLAIM)
                ? !ID_TOKEN_PURPOSE.equals(claims.getClaimValue(PURPOSE_CLAIM, String.class))
                : _requirePurpose)
        {
            throw IdJagException.invalidRequest("The subject_token is not an ID token");
        }
    }

    // OpenID Connect Core 3.1.3.7: with several audiences, azp names the client the token was issued to.
    private static void checkAuthorizedParty(JwtClaims claims, String clientId) throws MalformedClaimException
    {
        @Nullable String azp = claims.getClaimValue("azp", String.class);

        if (azp != null ? !azp.equals(clientId) : claims.getAudience().size() > 1)
        {
            throw IdJagException.invalidRequest("Audience validation failed");
        }
    }

    private static @Nullable String keyIdOf(String jwt)
    {
        try
        {
            return JsonWebStructure.fromCompactSerialization(jwt).getKeyIdHeaderValue();
        }
        catch (JoseException e)
        {
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }
    }

    private static boolean hasKey(JsonWebKeySet jwks, String kid)
    {
        return jwks.getJsonWebKeys().stream().anyMatch(key -> kid.equals(key.getKeyId()));
    }
}
