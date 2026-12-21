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
import se.curity.identityserver.sdk.attribute.ConfirmationAttributes;
import se.curity.identityserver.sdk.attribute.token.RefreshTokenAttributes;
import se.curity.identityserver.sdk.service.introspecter.RefreshTokenIntrospecter;

import java.time.Clock;
import java.time.Instant;
import java.util.List;

/**
 * Validates a refresh token that this server issued, presented as subject_token, with the
 * {@link RefreshTokenIntrospecter} of the token profile.
 *
 * <p>Implements section 4.3.3 of draft-ietf-oauth-identity-assertion-authz-grant for refresh tokens: the token must
 * be an active refresh token, issued to the authenticated client, and when it is sender-constrained the request must
 * prove possession of the same key.
 */
public final class RefreshTokenValidator
{
    private static final Logger _logger = LoggerFactory.getLogger(RefreshTokenValidator.class);

    private static final String REFRESH_TOKEN_PURPOSE = "refresh_token";

    /**
     * The sender constraint proven by the current request.
     *
     * @param dpopJwkThumbprint     jkt of the DPoP proof, or null when there is none
     * @param certificateThumbprint x5t#S256 of the client certificate, or null when there is none
     */
    public record Proof(@Nullable String dpopJwkThumbprint, @Nullable String certificateThumbprint)
    {
    }

    private final Clock _clock;

    public RefreshTokenValidator(Clock clock)
    {
        _clock = clock;
    }

    /**
     * @param refreshToken the subject_token value
     * @param clientId     the client_id of the authenticated client
     * @param proof        the sender constraint of the current request
     * @param introspecter the refresh token introspecter of the token profile
     * @throws IdJagException invalid_request when the token is not an active refresh token of the client
     */
    public SubjectInfo validate(String refreshToken, String clientId, Proof proof,
                                RefreshTokenIntrospecter introspecter)
    {
        RefreshTokenAttributes token = introspecter.introspect(refreshToken).orElseThrow(() ->
                IdJagException.invalidRequest("The subject_token is expired, revoked or unknown"));

        return check(token, clientId, proof);
    }

    SubjectInfo check(RefreshTokenAttributes token, String clientId, Proof proof)
    {
        @Nullable Instant expires = token.getExpires();

        if (expires == null || !_clock.instant().isBefore(expires))
        {
            throw IdJagException.invalidRequest("The subject_token is expired, revoked or unknown");
        }

        // Defense in depth: the introspecter only finds refresh tokens, but an access token must never be accepted
        // in place of an identity assertion or refresh token.
        if (!REFRESH_TOKEN_PURPOSE.equals(token.getPurpose()))
        {
            _logger.debug("subject_token introspected with purpose {}", token.getPurpose());
            throw IdJagException.invalidRequest("The subject_token is not a refresh token");
        }

        // The Curity Identity Server issues a refresh token with the client it was issued to as its only audience.
        if (!List.of(clientId).equals(token.getAudience()))
        {
            _logger.info("Client {} presented a refresh token issued to another client", clientId);
            throw IdJagException.invalidRequest("The subject_token was not issued to this client");
        }

        @Nullable String subject = token.getSubject();
        @Nullable String issuer = token.getIssuer();

        if (subject == null || subject.isBlank() || issuer == null || issuer.isBlank())
        {
            throw IdJagException.invalidRequest("The subject_token has no subject");
        }

        checkConfirmation(token.getConfirmationAttributes(), proof);

        return SubjectInfo.fromClaims(issuer, subject, token.asMap());
    }

    private static void checkConfirmation(@Nullable ConfirmationAttributes cnf, Proof proof)
    {
        if (cnf == null)
        {
            return;
        }

        @Nullable String jkt = cnf.getJkt();
        @Nullable String x5t = cnf.getX5t();

        if (jkt != null && !jkt.equals(proof.dpopJwkThumbprint()))
        {
            throw IdJagException.invalidRequest(
                    "The subject_token is bound to a DPoP key that the request does not prove possession of");
        }

        if (x5t != null && !x5t.equals(proof.certificateThumbprint()))
        {
            throw IdJagException.invalidRequest(
                    "The subject_token is bound to a client certificate that the request was not made with");
        }
    }
}
