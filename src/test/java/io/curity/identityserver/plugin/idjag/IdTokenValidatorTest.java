package io.curity.identityserver.plugin.idjag;

import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.NumericDate;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IdTokenValidatorTest
{
    private static final String CLIENT = "client-a";

    private final RsaJsonWebKey _key = Keys.rsa("key-1");
    private final IdTokenValidator _validator = new IdTokenValidator(0, true);

    private ProviderMetadata.Snapshot _current = Keys.snapshot(_key);
    private ProviderMetadata.Snapshot _refreshed = _current;
    private final AtomicInteger _refreshes = new AtomicInteger();

    private final IdTokenValidator.KeySource _keys = new IdTokenValidator.KeySource()
    {
        @Override
        public ProviderMetadata.Snapshot current()
        {
            return _current;
        }

        @Override
        public ProviderMetadata.Snapshot refreshed()
        {
            _refreshes.incrementAndGet();
            return _refreshed;
        }
    };

    @Test
    void acceptsIdTokenOfClient() throws IOException
    {
        SubjectInfo subject = _validator.validate(idToken(Map.of(), claims -> {
            claims.setClaim("auth_time", 1_700_000_000L);
            claims.setClaim("acr", "urn:se:curity:authentication:html-form:pw");
            claims.setStringListClaim("amr", "pwd");
            claims.setClaim("email", "alice@example.com");
            claims.setClaim("purpose", "id");
        }), CLIENT, _keys);

        assertEquals("alice", subject.subject());
        assertEquals("alice@example.com", subject.email());
        assertEquals(1_700_000_000L, subject.authenticationClaims().get("auth_time"));
        assertEquals("urn:se:curity:authentication:html-form:pw", subject.authenticationClaims().get("acr"));
        assertEquals(List.of("pwd"), subject.authenticationClaims().get("amr"));
        assertEquals(0, _refreshes.get());
    }

    @Test
    void rejectsIdTokenOfOtherClient()
    {
        assertRejected(idToken(Map.of(), claims -> claims.setAudience("client-b")), "Audience validation failed");
    }

    @Test
    void rejectsSeveralAudiencesWithoutMatchingAzp()
    {
        assertRejected(idToken(Map.of(), claims -> claims.setAudience(CLIENT, "client-b")),
                "Audience validation failed");
        assertRejected(idToken(Map.of(), claims -> {
            claims.setAudience(CLIENT, "client-b");
            claims.setClaim("azp", "client-b");
        }), "Audience validation failed");
    }

    @Test
    void rejectsAccessTokenSignedWithSameKey()
    {
        assertRejected(idToken(Map.of("typ", "at+jwt"), claims -> { }), "The subject_token is not an ID token");
        assertRejected(idToken(Map.of(), claims -> claims.setClaim("purpose", "access_token")),
                "The subject_token is not an ID token");
    }

    @Test
    void rejectsIdJag()
    {
        assertRejected(idToken(Map.of("typ", IdJagSigner.TYPE), claims -> { }),
                "The subject_token is not an ID token");
    }

    @Test
    void rejectsExpiredToken()
    {
        assertRejected(idToken(Map.of(), claims -> claims.setExpirationTimeMinutesInTheFuture(-5)),
                "The subject_token has expired");
    }

    @Test
    void rejectsOtherIssuer()
    {
        assertRejected(idToken(Map.of(), claims -> claims.setIssuer("https://evil.example.com")),
                "The subject_token is not a valid ID token");
    }

    @Test
    void rejectsTokenSignedWithUnpublishedKey()
    {
        RsaJsonWebKey other = Keys.rsa("key-1");

        String token = Keys.sign(other, Map.of(), this::validClaims);

        assertRejected(token, "The subject_token is not a valid ID token");
    }

    @Test
    void rejectsGarbage()
    {
        assertRejected("not-a-jwt", "The subject_token is not a valid ID token");
    }

    @Test
    void refreshesKeysOnUnknownKid() throws IOException
    {
        RsaJsonWebKey rotated = Keys.rsa("key-2");
        _refreshed = Keys.snapshot(_key, rotated);

        String token = Keys.sign(rotated, Map.of(), this::validClaims);

        assertEquals("alice", _validator.validate(token, CLIENT, _keys).subject());
        assertEquals(1, _refreshes.get());
    }

    @Test
    void acceptsSingleAmrStringAsIssuedByCurity() throws IOException
    {
        SubjectInfo subject = _validator.validate(idToken(Map.of(), claims ->
                claims.setClaim("amr", "urn:se:curity:authentication:username:username")), CLIENT, _keys);

        assertEquals(List.of("urn:se:curity:authentication:username:username"),
                subject.authenticationClaims().get("amr"));
    }

    @Test
    void ignoresMalformedOptionalClaims() throws IOException
    {
        SubjectInfo subject = _validator.validate(idToken(Map.of(), claims -> {
            claims.setClaim("amr", List.of(1, 2));
            claims.setClaim("acr", 5);
            claims.setClaim("email", "");
        }), CLIENT, _keys);

        assertNull(subject.email());
        assertNull(subject.authenticationClaims().get("amr"));
        assertNull(subject.authenticationClaims().get("acr"));
    }

    @Test
    void rejectsTokenWithoutPurpose()
    {
        assertRejected(idToken(Map.of(), claims -> claims.unsetClaim("purpose")),
                "The subject_token is not an ID token");
    }

    @Test
    void acceptsTokenWithoutPurposeWhenNotRequired() throws IOException
    {
        IdTokenValidator lenient = new IdTokenValidator(0, false);

        assertEquals("alice", lenient.validate(
                idToken(Map.of(), claims -> claims.unsetClaim("purpose")), CLIENT, _keys).subject());

        IdJagException e = assertThrows(IdJagException.class, () -> lenient.validate(
                idToken(Map.of(), claims -> claims.setClaim("purpose", "access_token")), CLIENT, _keys));
        assertEquals("The subject_token is not an ID token", e.getDescription());
    }

    private String idToken(Map<String, String> headers, Consumer<JwtClaims> customize)
    {
        return Keys.sign(_key, headers, claims -> {
            validClaims(claims);
            customize.accept(claims);
        });
    }

    private void validClaims(JwtClaims claims)
    {
        claims.setIssuer(Keys.ISSUER);
        claims.setSubject("alice");
        claims.setAudience(CLIENT);
        claims.setIssuedAtToNow();
        claims.setClaim("purpose", "id");
        claims.setExpirationTime(NumericDate.fromSeconds(NumericDate.now().getValue() + 300));
    }

    private void assertRejected(String token, String description)
    {
        IdJagException e = assertThrows(IdJagException.class, () -> _validator.validate(token, CLIENT, _keys));
        assertEquals(IdJagException.Error.INVALID_REQUEST, e.getError());
        assertEquals(description, e.getDescription());
    }
}
