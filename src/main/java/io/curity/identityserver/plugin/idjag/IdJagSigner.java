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

import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.lang.JoseException;
import se.curity.identityserver.sdk.Nullable;

import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Builds and signs an Identity Assertion JWT Authorization Grant, as defined in section 3 of
 * draft-ietf-oauth-identity-assertion-authz-grant.
 *
 * <p>The JWT is signed here rather than through a token issuer of the Curity Identity Server, because the ID-JAG
 * must be explicitly typed with {@value #TYPE} and must not carry the claims those issuers add.
 */
public final class IdJagSigner
{
    public static final String TYPE = "oauth-id-jag+jwt";

    /**
     * A signed ID-JAG.
     *
     * @param value     the compact serialization
     * @param id        the jti claim
     * @param expiresIn the lifetime in seconds, for the expires_in response parameter
     */
    public record SignedIdJag(String value, String id, long expiresIn)
    {
    }

    private final PrivateKey _key;
    private final String _keyId;
    private final SigningAlgorithm _algorithm;
    private final Clock _clock;

    /**
     * @param key       the private signing key
     * @param keyId     the kid of the public key in the JWKS published by this server
     * @param algorithm the JWS algorithm, which must suit the key
     */
    public IdJagSigner(PrivateKey key, String keyId, SigningAlgorithm algorithm, Clock clock)
    {
        if (!algorithm.isCompatibleWith(key))
        {
            throw new IllegalArgumentException("The signing key cannot be used with " + algorithm);
        }

        _key = key;
        _keyId = keyId;
        _algorithm = algorithm;
        _clock = clock;
    }

    /**
     * @param issuer            the issuer identifier of this server
     * @param subject           the end user
     * @param grant             what the ID-JAG is issued for
     * @param dpopJwkThumbprint jkt of a validated DPoP proof to bind the ID-JAG to, or null
     * @param lifetime          how long the ID-JAG is valid
     */
    public SignedIdJag sign(String issuer,
                            SubjectInfo subject,
                            GrantPolicy.Grant grant,
                            @Nullable String dpopJwkThumbprint,
                            Duration lifetime) throws JoseException
    {
        long issuedAt = _clock.instant().getEpochSecond();
        long expiresIn = lifetime.toSeconds();
        String jti = UUID.randomUUID().toString();

        JwtClaims claims = new JwtClaims();

        claims.setIssuer(issuer);
        claims.setSubject(subject.subject());
        // A single string: the draft requires exactly one audience.
        claims.setClaim("aud", grant.audience());
        claims.setClaim("client_id", grant.clientId());
        claims.setJwtId(jti);
        claims.setClaim("iat", issuedAt);
        claims.setClaim("exp", issuedAt + expiresIn);

        if (!grant.resources().isEmpty())
        {
            claims.setClaim("resource", grant.resources().size() == 1
                    ? grant.resources().getFirst()
                    : grant.resources());
        }

        if (grant.scope() != null)
        {
            claims.setClaim("scope", grant.scope());
        }

        subject.authenticationClaims().forEach(claims::setClaim);

        if (grant.server().getIncludeEmail() && subject.email() != null)
        {
            claims.setClaim("email", subject.email());
        }

        if (grant.server().getIncludeSubjectIdentifier())
        {
            Map<String, Object> subjectIdentifier = new LinkedHashMap<>();
            subjectIdentifier.put("format", "iss_sub");
            subjectIdentifier.put("iss", issuer);
            subjectIdentifier.put("sub", subject.subject());
            claims.setClaim("sub_id", subjectIdentifier);
        }

        if (dpopJwkThumbprint != null)
        {
            claims.setClaim("cnf", Map.of("jkt", dpopJwkThumbprint));
        }

        JsonWebSignature jws = new JsonWebSignature();
        jws.setPayload(claims.toJson());
        jws.setKey(_key);
        jws.setAlgorithmHeaderValue(_algorithm.jwsName());
        jws.setKeyIdHeaderValue(_keyId);
        jws.setHeader("typ", TYPE);
        // No jwk, jku or x5u header: the resource authorization server must only trust keys from the IdP's JWKS.

        return new SignedIdJag(jws.getCompactSerialization(), jti, expiresIn);
    }
}
