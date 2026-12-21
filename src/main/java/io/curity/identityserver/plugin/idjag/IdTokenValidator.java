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
import org.jose4j.jwx.JsonWebStructure;
import org.jose4j.lang.JoseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;
import se.curity.identityserver.sdk.attribute.token.IdTokenAttributes;
import se.curity.identityserver.sdk.service.introspecter.IdTokenIntrospecter;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Validates an OpenID Connect ID token that this server issued, presented as subject_token.
 *
 * <p>Implements section 4.3.3 of draft-ietf-oauth-identity-assertion-authz-grant for identity assertions: the token
 * must be an ID token (not an access token, ID-JAG or other JWT signed with the same key), it must be valid, and its
 * audience must be the authenticated client.
 *
 * <p>The signature is checked by the {@link IdTokenIntrospecter} of a custom ID token issuer of the token profile.
 * The expiry, and the checks that tie the token to the client and keep other kinds of JWT out, are done here.
 */
public final class IdTokenValidator
{
    private static final Logger _logger = LoggerFactory.getLogger(IdTokenValidator.class);

    // ID tokens are untyped or typed as plain JWT. Anything else, such as at+jwt or oauth-id-jag+jwt, is another
    // kind of token and must be rejected.
    private static final Set<String> PERMITTED_TYPES = Set.of("jwt", "application/jwt");

    // The Curity Identity Server marks the tokens it issues with a purpose claim. ID tokens have purpose "id".
    private static final String ID_TOKEN_PURPOSE = "id";

    private final Clock _clock;

    public IdTokenValidator(Clock clock)
    {
        _clock = clock;
    }

    /**
     * @param idToken      the subject_token value
     * @param clientId     the client_id of the authenticated client, which must be the audience of the ID token
     * @param introspecter the ID token introspecter of the token profile
     * @throws IdJagException invalid_request when the token is not a valid ID token for the client
     */
    public SubjectInfo validate(String idToken, String clientId, IdTokenIntrospecter introspecter)
    {
        checkType(idToken);

        IdTokenAttributes token = introspecter.introspect(idToken).orElseThrow(() ->
                IdJagException.invalidRequest("The subject_token is not a valid ID token"));

        // No clock skew is needed: this server issued the token.
        @Nullable Instant expires = token.getExpires();

        if (expires == null || !_clock.instant().isBefore(expires))
        {
            throw IdJagException.invalidRequest("The subject_token has expired");
        }

        // Access tokens of this server can have the client as audience too, so the purpose claim is what
        // positively identifies an ID token (section 4.3.3 of the draft).
        if (!ID_TOKEN_PURPOSE.equals(token.getPurpose()))
        {
            throw IdJagException.invalidRequest("The subject_token is not an ID token");
        }
        checkAudience(token, clientId);

        @Nullable String subject = token.getSubject();
        @Nullable String issuer = token.getIssuer();

        if (subject == null || subject.isBlank() || issuer == null || issuer.isBlank())
        {
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }

        return SubjectInfo.fromClaims(issuer, subject, token.asMap());
    }

    // Only the header is read here, before introspection, to reject other kinds of JWT whatever their content.
    private static void checkType(String idToken)
    {
        JsonWebStructure structure;

        try
        {
            structure = JsonWebStructure.fromCompactSerialization(idToken);
        }
        catch (JoseException e)
        {
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }

        if (!(structure instanceof JsonWebSignature))
        {
            // Encrypted ID tokens are not accepted.
            throw IdJagException.invalidRequest("The subject_token is not a valid ID token");
        }

        @Nullable String type = structure.getHeader("typ");

        if (type != null && !PERMITTED_TYPES.contains(type.toLowerCase(Locale.ROOT)))
        {
            throw IdJagException.invalidRequest("The subject_token is not an ID token");
        }
    }

    // OpenID Connect Core 3.1.3.7: the client must be an audience, and with several audiences, azp names the
    // client the token was issued to.
    private static void checkAudience(IdTokenAttributes token, String clientId)
    {
        @Nullable List<String> audience = token.getAudience();
        @Nullable String azp = token.getAuthorizedParty();

        if (audience == null || !audience.contains(clientId)
                || (azp != null ? !azp.equals(clientId) : audience.size() > 1))
        {
            _logger.debug("ID token audience {} and azp {} do not match client {}", audience, azp, clientId);
            throw IdJagException.invalidRequest("Audience validation failed");
        }
    }
}
