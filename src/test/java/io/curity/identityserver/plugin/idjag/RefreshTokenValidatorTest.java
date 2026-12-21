package io.curity.identityserver.plugin.idjag;

import org.junit.jupiter.api.Test;
import se.curity.identityserver.sdk.attribute.token.RefreshTokenAttributes;
import se.curity.identityserver.sdk.service.introspecter.RefreshTokenIntrospecter;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class RefreshTokenValidatorTest
{
    private static final String CLIENT = "client-a";
    private static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
    private static final RefreshTokenValidator.Proof NO_PROOF = new RefreshTokenValidator.Proof(null, null);

    private final RefreshTokenValidator _validator = new RefreshTokenValidator(Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void acceptsActiveRefreshTokenOfClient()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("amr", List.of("pwd"));

        SubjectInfo subject = validate(attributes, NO_PROOF);

        assertEquals("alice", subject.subject());
        assertEquals(Keys.ISSUER, subject.issuer());
        assertEquals(List.of("pwd"), subject.authenticationClaims().get("amr"));
    }

    @Test
    void rejectsTokenTheIntrospecterDoesNotFind()
    {
        // Unknown, revoked or expired: the introspecter returns nothing.
        assertRejected(null, NO_PROOF, "The subject_token is expired, revoked or unknown");
    }

    @Test
    void rejectsExpiredToken()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("exp", NOW.getEpochSecond());

        assertRejected(attributes, NO_PROOF, "The subject_token is expired, revoked or unknown");
    }

    @Test
    void rejectsOtherPurpose()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("purpose", "access_token");

        assertRejected(attributes, NO_PROOF, "The subject_token is not a refresh token");
    }

    @Test
    void rejectsTokenOfOtherClient()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("aud", "client-b");
        assertRejected(attributes, NO_PROOF, "The subject_token was not issued to this client");

        attributes.put("aud", List.of("client-b", CLIENT));
        assertRejected(attributes, NO_PROOF, "The subject_token was not issued to this client");
    }

    @Test
    void enforcesDPoPBinding()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("cnf", Map.of("jkt", "abc"));

        assertRejected(attributes, NO_PROOF,
                "The subject_token is bound to a DPoP key that the request does not prove possession of");
        assertEquals("alice", validate(attributes, new RefreshTokenValidator.Proof("abc", null)).subject());
    }

    @Test
    void enforcesCertificateBinding()
    {
        Map<String, Object> attributes = attributes();
        attributes.put("cnf", Map.of("x5t#S256", "xyz"));

        assertRejected(attributes, new RefreshTokenValidator.Proof(null, "other"),
                "The subject_token is bound to a client certificate that the request was not made with");
        assertEquals("alice", validate(attributes, new RefreshTokenValidator.Proof(null, "xyz")).subject());
    }

    // Shaped like what the refresh token introspecter of the Curity Identity Server returns.
    private static Map<String, Object> attributes()
    {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("iss", Keys.ISSUER);
        attributes.put("sub", "alice");
        attributes.put("aud", CLIENT);
        attributes.put("purpose", "refresh_token");
        attributes.put("delegationId", "d-1");
        attributes.put("scope", "openid offline_access");
        attributes.put("iat", NOW.getEpochSecond());
        attributes.put("nbf", NOW.getEpochSecond());
        attributes.put("exp", NOW.getEpochSecond() + 3600);
        return attributes;
    }

    private SubjectInfo validate(Map<String, Object> attributes, RefreshTokenValidator.Proof proof)
    {
        RefreshTokenIntrospecter introspecter =
                token -> Optional.ofNullable(attributes).map(RefreshTokenAttributes::fromMap);

        return _validator.validate("token", CLIENT, proof, introspecter);
    }

    private void assertRejected(Map<String, Object> attributes, RefreshTokenValidator.Proof proof,
                                String description)
    {
        IdJagException e = assertThrows(IdJagException.class, () -> validate(attributes, proof));
        assertEquals(IdJagException.Error.INVALID_REQUEST, e.getError());
        assertEquals(description, e.getDescription());
    }
}
