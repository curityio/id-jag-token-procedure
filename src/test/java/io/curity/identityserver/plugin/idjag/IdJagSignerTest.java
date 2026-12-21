package io.curity.identityserver.plugin.idjag;

import org.jose4j.jwk.EcJwkGenerator;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.keys.EllipticCurves;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdJagSignerTest
{
    private static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
    private static final String RAS = "https://ras.example.com/";

    private final RsaJsonWebKey _key = Keys.rsa("signing-key");
    private final IdJagSigner _signer = new IdJagSigner(_key.getPrivateKey(), "signing-key", SigningAlgorithm.RS256,
            Clock.fixed(NOW, ZoneOffset.UTC));
    private final TestConfig.Server _server = new TestConfig.Server(RAS);

    private final SubjectInfo _subject = new SubjectInfo(Keys.ISSUER, "alice",
            Map.of("auth_time", 1_700_000_000L, "acr", "pwd"), "alice@example.com");

    @Test
    void producesTypedIdJagWithRequiredClaims() throws Exception
    {
        IdJagSigner.SignedIdJag idJag = _signer.sign(Keys.ISSUER, _subject,
                grant(List.of(), List.of()), null, Duration.ofSeconds(300));

        JsonWebSignature jws = verify(idJag.value());
        JwtClaims claims = JwtClaims.parse(jws.getPayload());

        assertEquals("oauth-id-jag+jwt", jws.getHeader("typ"));
        assertEquals("signing-key", jws.getKeyIdHeaderValue());
        assertEquals("RS256", jws.getAlgorithmHeaderValue());

        assertEquals(Keys.ISSUER, claims.getIssuer());
        assertEquals("alice", claims.getSubject());
        assertEquals(RAS, claims.getClaimValue("aud"), "aud must be a single string");
        assertEquals("ras-client", claims.getClaimValue("client_id"));
        assertEquals(idJag.id(), claims.getJwtId());
        assertEquals(NOW.getEpochSecond(), claims.getIssuedAt().getValue());
        assertEquals(NOW.getEpochSecond() + 300, claims.getExpirationTime().getValue());
        assertEquals(300, idJag.expiresIn());
        assertEquals(1_700_000_000L, claims.getClaimValue("auth_time", Long.class));
        assertEquals("pwd", claims.getClaimValue("acr"));

        for (String absent : List.of("scope", "resource", "email", "sub_id", "cnf", "nbf"))
        {
            assertFalse(claims.hasClaim(absent), absent + " must be omitted");
        }
    }

    @Test
    void includesGrantedScopeAndResources() throws Exception
    {
        JwtClaims single = claimsOf(_signer.sign(Keys.ISSUER, _subject,
                grant(List.of("https://api.example.com/mcp"), List.of("read", "write")), null, Duration.ofSeconds(60)));

        assertEquals("read write", single.getClaimValue("scope"));
        assertEquals("https://api.example.com/mcp", single.getClaimValue("resource"));

        JwtClaims multiple = claimsOf(_signer.sign(Keys.ISSUER, _subject,
                grant(List.of("https://a.example.com", "https://b.example.com"), List.of()), null,
                Duration.ofSeconds(60)));

        assertEquals(List.of("https://a.example.com", "https://b.example.com"), multiple.getClaimValue("resource"));
    }

    @Test
    void includesOptionalIdentityClaimsWhenConfigured() throws Exception
    {
        _server.includeEmail = true;
        _server.includeSubjectIdentifier = true;

        JwtClaims claims = claimsOf(_signer.sign(Keys.ISSUER, _subject, grant(List.of(), List.of()), null,
                Duration.ofSeconds(60)));

        assertEquals("alice@example.com", claims.getClaimValue("email"));
        assertEquals(Map.of("format", "iss_sub", "iss", Keys.ISSUER, "sub", "alice"), claims.getClaimValue("sub_id"));
    }

    @Test
    void bindsToDPoPKey() throws Exception
    {
        JwtClaims claims = claimsOf(_signer.sign(Keys.ISSUER, _subject, grant(List.of(), List.of()), "thumbprint",
                Duration.ofSeconds(60)));

        assertEquals(Map.of("jkt", "thumbprint"), claims.getClaimValue("cnf"));
    }

    @Test
    void issuesUniqueIds() throws Exception
    {
        var grant = grant(List.of(), List.of());

        assertFalse(_signer.sign(Keys.ISSUER, _subject, grant, null, Duration.ofSeconds(60)).id()
                .equals(_signer.sign(Keys.ISSUER, _subject, grant, null, Duration.ofSeconds(60)).id()));
    }

    @Test
    void rejectsAlgorithmThatDoesNotSuitKey() throws Exception
    {
        assertThrows(IllegalArgumentException.class, () -> new IdJagSigner(_key.getPrivateKey(), "k",
                SigningAlgorithm.ES256, Clock.systemUTC()));

        var ecKey = EcJwkGenerator.generateJwk(EllipticCurves.P256);

        assertThrows(IllegalArgumentException.class, () -> new IdJagSigner(ecKey.getPrivateKey(), "k",
                SigningAlgorithm.ES384, Clock.systemUTC()));
        assertNotNull(new IdJagSigner(ecKey.getPrivateKey(), "k", SigningAlgorithm.ES256, Clock.systemUTC()));
    }

    @Test
    void signsWithEcKey() throws Exception
    {
        var ecKey = EcJwkGenerator.generateJwk(EllipticCurves.P256);
        var signer = new IdJagSigner(ecKey.getPrivateKey(), "ec", SigningAlgorithm.ES256, Clock.systemUTC());

        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(signer.sign(Keys.ISSUER, _subject, grant(List.of(), List.of()), null,
                Duration.ofSeconds(60)).value());
        jws.setKey(ecKey.getPublicKey());

        assertTrue(jws.verifySignature());
        assertEquals("ES256", jws.getAlgorithmHeaderValue());
    }

    private GrantPolicy.Grant grant(List<String> resources, List<String> scopes)
    {
        return new GrantPolicy.Grant(RAS, "ras-client", resources, scopes, false, _server);
    }

    private JsonWebSignature verify(String compact) throws Exception
    {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(compact);
        jws.setKey(_key.getPublicKey());
        assertTrue(jws.verifySignature());
        return jws;
    }

    private JwtClaims claimsOf(IdJagSigner.SignedIdJag idJag) throws Exception
    {
        return JwtClaims.parse(verify(idJag.value()).getPayload());
    }
}
