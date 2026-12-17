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

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Validates a refresh token that this server issued, presented as subject_token, by introspecting it (RFC 7662).
 *
 * <p>Implements section 4.3.3 of draft-ietf-oauth-identity-assertion-authz-grant for refresh tokens: the token must
 * be an active refresh token, issued to the authenticated client, and when it is sender-constrained the request must
 * prove possession of the same key.
 */
public final class RefreshTokenValidator
{
    private static final Logger _logger = LoggerFactory.getLogger(RefreshTokenValidator.class);

    private static final String REFRESH_TOKEN = "refresh_token";

    /**
     * Posts a form to the introspection endpoint with HTTP basic authentication and returns the response body.
     */
    @FunctionalInterface
    public interface Introspector
    {
        String introspect(String endpoint, String form, String clientId, String clientSecret) throws IOException;
    }

    /**
     * The sender constraint proven by the current request.
     *
     * @param dpopJwkThumbprint       jkt of the DPoP proof, or null when there is none
     * @param certificateThumbprint   x5t#S256 of the client certificate, or null when there is none
     */
    public record Proof(@Nullable String dpopJwkThumbprint, @Nullable String certificateThumbprint)
    {
    }

    private final String _clientId;
    private final String _clientSecret;
    private final Introspector _introspector;

    public RefreshTokenValidator(String clientId, String clientSecret, Introspector introspector)
    {
        _clientId = clientId;
        _clientSecret = clientSecret;
        _introspector = introspector;
    }

    /**
     * @param refreshToken          the subject_token value
     * @param clientId              the client_id of the authenticated client
     * @param proof                 the sender constraint of the current request
     * @param introspectionEndpoint the introspection endpoint of this server
     * @throws IdJagException invalid_request when the token is not an active refresh token of the client
     * @throws IOException    when introspection fails
     */
    public SubjectInfo validate(String refreshToken,
                                String clientId,
                                Proof proof,
                                String introspectionEndpoint) throws IOException
    {
        String form = "token=" + URLEncoder.encode(refreshToken, StandardCharsets.UTF_8)
                + "&token_type_hint=" + REFRESH_TOKEN;

        Map<String, Object> response = ProviderMetadata.parseObject(
                _introspector.introspect(introspectionEndpoint, form, _clientId, _clientSecret),
                introspectionEndpoint);

        return check(response, clientId, proof);
    }

    static SubjectInfo check(Map<String, Object> response, String clientId, Proof proof)
    {
        if (!Boolean.TRUE.equals(response.get("active")))
        {
            throw IdJagException.invalidRequest("The subject_token is expired, revoked or unknown");
        }

        // The token_type_hint is only a hint. An access token would introspect as active too, and access tokens
        // must not be accepted in place of an identity assertion or refresh token.
        if (!REFRESH_TOKEN.equals(response.get("token_type")) && !REFRESH_TOKEN.equals(response.get("purpose")))
        {
            _logger.debug("subject_token introspected as token_type={}, purpose={}",
                    response.get("token_type"), response.get("purpose"));
            throw IdJagException.invalidRequest("The subject_token is not a refresh token");
        }

        if (!clientId.equals(response.get("client_id")))
        {
            _logger.info("Client {} presented a refresh token issued to another client", clientId);
            throw IdJagException.invalidRequest("The subject_token was not issued to this client");
        }

        if (!(response.get("sub") instanceof String subject) || subject.isBlank())
        {
            throw IdJagException.invalidRequest("The subject_token has no subject");
        }

        checkConfirmation(response.get("cnf"), proof);

        return SubjectInfo.fromClaims(subject, response);
    }

    private static void checkConfirmation(@Nullable Object cnf, Proof proof)
    {
        if (!(cnf instanceof Map<?, ?> confirmation))
        {
            return;
        }

        if (confirmation.get("jkt") instanceof String jkt && !jkt.equals(proof.dpopJwkThumbprint()))
        {
            throw IdJagException.invalidRequest(
                    "The subject_token is bound to a DPoP key that the request does not prove possession of");
        }

        if (confirmation.get("x5t#S256") instanceof String x5t && !x5t.equals(proof.certificateThumbprint()))
        {
            throw IdJagException.invalidRequest(
                    "The subject_token is bound to a client certificate that the request was not made with");
        }
    }
}
