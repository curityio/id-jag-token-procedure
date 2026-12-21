package io.curity.identityserver.plugin.idjag;

import org.jose4j.jwk.RsaJsonWebKey;
import org.junit.jupiter.api.Test;
import se.curity.identityserver.sdk.attribute.token.IdTokenAttributes;
import se.curity.identityserver.sdk.service.introspecter.IdTokenIntrospecter;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IdTokenValidatorTest
{
    private static final String CLIENT = "client-a";
    private static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");

    private final RsaJsonWebKey _key = Keys.rsa("key-1");
    private final IdTokenValidator _validator = new IdTokenValidator(Clock.fixed(NOW, ZoneOffset.UTC));
    private final AtomicInteger _introspections = new AtomicInteger();

    // What the introspecter of the token profile returns for a valid token, shaped like the attributes the Curity
    // Identity Server produces.
    private Map<String, Object> _attributes = attributes(attributes -> { });

    private final IdTokenIntrospecter _introspecter = token -> {
        _introspections.incrementAndGet();
        return Optional.ofNullable(_attributes).map(IdTokenAttributes::fromMap);
    };

    @Test
    void acceptsIdTokenOfClient()
    {
        _attributes = attributes(attributes -> {
            attributes.put("auth_time", 1_700_000_000L);
            attributes.put("acr", "urn:se:curity:authentication:html-form:pw");
            attributes.put("amr", "pwd");
            attributes.put("email", "alice@example.com");
        });

        SubjectInfo subject = _validator.validate(jwt(Map.of()), CLIENT, _introspecter);

        assertEquals(Keys.ISSUER, subject.issuer());
        assertEquals("alice", subject.subject());
        assertEquals("alice@example.com", subject.email());
        assertEquals(1_700_000_000L, subject.authenticationClaims().get("auth_time"));
        assertEquals("urn:se:curity:authentication:html-form:pw", subject.authenticationClaims().get("acr"));
        assertEquals(List.of("pwd"), subject.authenticationClaims().get("amr"));
    }

    @Test
    void rejectsTokenTheIntrospecterDoesNotAccept()
    {
        // Wrong signature, other issuer or expired: the introspecter returns nothing.
        _attributes = null;

        assertRejected(jwt(Map.of()), "The subject_token is not a valid ID token");
    }

    @Test
    void rejectsIdTokenOfOtherClient()
    {
        _attributes = attributes(attributes -> {
            attributes.put("aud", "client-b");
            attributes.put("azp", "client-b");
        });

        assertRejected(jwt(Map.of()), "Audience validation failed");
    }

    @Test
    void rejectsSeveralAudiencesWithoutMatchingAzp()
    {
        _attributes = attributes(attributes -> {
            attributes.put("aud", List.of(CLIENT, "client-b"));
            attributes.remove("azp");
        });
        assertRejected(jwt(Map.of()), "Audience validation failed");

        _attributes = attributes(attributes -> {
            attributes.put("aud", List.of(CLIENT, "client-b"));
            attributes.put("azp", "client-b");
        });
        assertRejected(jwt(Map.of()), "Audience validation failed");
    }

    @Test
    void acceptsSeveralAudiencesWithMatchingAzp()
    {
        _attributes = attributes(attributes -> attributes.put("aud", List.of(CLIENT, "client-b")));

        assertEquals("alice", _validator.validate(jwt(Map.of()), CLIENT, _introspecter).subject());
    }

    @Test
    void rejectsOtherJwtTypesWithoutIntrospecting()
    {
        assertRejected(jwt(Map.of("typ", "at+jwt")), "The subject_token is not an ID token");
        assertRejected(jwt(Map.of("typ", IdJagSigner.TYPE)), "The subject_token is not an ID token");
        assertEquals(0, _introspections.get());
    }

    @Test
    void acceptsPlainJwtType()
    {
        assertEquals("alice", _validator.validate(jwt(Map.of("typ", "JWT")), CLIENT, _introspecter).subject());
    }

    @Test
    void rejectsAccessTokenSignedWithSameKey()
    {
        _attributes = attributes(attributes -> attributes.put("purpose", "access_token"));

        assertRejected(jwt(Map.of()), "The subject_token is not an ID token");
    }

    @Test
    void rejectsExpiredToken()
    {
        _attributes = attributes(attributes -> attributes.put("exp", NOW.getEpochSecond()));

        assertRejected(jwt(Map.of()), "The subject_token has expired");
    }

    @Test
    void rejectsGarbageAndEncryptedTokens()
    {
        assertRejected("not-a-jwt", "The subject_token is not a valid ID token");
        assertRejected("eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.a.b.c.d",
                "The subject_token is not a valid ID token");
        assertEquals(0, _introspections.get());
    }

    @Test
    void ignoresBlankOptionalClaims()
    {
        _attributes = attributes(attributes -> {
            attributes.put("amr", "");
            attributes.put("acr", " ");
            attributes.put("email", "");
        });

        SubjectInfo subject = _validator.validate(jwt(Map.of()), CLIENT, _introspecter);

        assertNull(subject.email());
        assertNull(subject.authenticationClaims().get("amr"));
        assertNull(subject.authenticationClaims().get("acr"));
        assertEquals(NOW.getEpochSecond() - 60, subject.authenticationClaims().get("auth_time"));
    }

    // Only the header of the JWT is read by the validator; the claims come from the introspecter.
    private String jwt(Map<String, String> headers)
    {
        return Keys.sign(_key, headers, claims -> claims.setSubject("alice"));
    }

    private static Map<String, Object> attributes(Consumer<Map<String, Object>> customize)
    {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("jti", "id-token-1");
        attributes.put("iss", Keys.ISSUER);
        attributes.put("sub", "alice");
        attributes.put("aud", CLIENT);
        attributes.put("azp", CLIENT);
        attributes.put("iat", NOW.getEpochSecond());
        attributes.put("nbf", NOW.getEpochSecond());
        attributes.put("auth_time", NOW.getEpochSecond() - 60);
        attributes.put("exp", NOW.getEpochSecond() + 300);
        attributes.put("purpose", "id");
        customize.accept(attributes);
        return attributes;
    }

    private void assertRejected(String token, String description)
    {
        IdJagException e = assertThrows(IdJagException.class,
                () -> _validator.validate(token, CLIENT, _introspecter));
        assertEquals(IdJagException.Error.INVALID_REQUEST, e.getError());
        assertEquals(description, e.getDescription());
    }
}
