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

package io.curity.identityserver.plugin.idjag.it;

import org.jose4j.jwk.EcJwkGenerator;
import org.jose4j.jwk.EllipticCurveJsonWebKey;
import org.jose4j.jwk.JsonWebKey;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.jwt.consumer.JwtContext;
import org.jose4j.jwx.JsonWebStructure;
import org.jose4j.keys.EllipticCurves;
import org.jose4j.keys.resolvers.JwksVerificationKeyResolver;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the ID-JAG token exchange against a Curity Identity Server container with the plugin installed, configured
 * by {@code src/test/resources/curity/idjag-test-config.xml}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IdJagIssuanceIT
{
    private static final String ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
    private static final String ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
    private static final String REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";
    private static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    private static final String CLIENT = "idjag-client";
    private static final String CLIENT_SECRET = "idjag-client-secret";
    private static final String INTROSPECTION_CLIENT = "introspection-client";
    private static final String INTROSPECTION_SECRET = "introspection-secret";
    private static final String OTHER_CLIENT = "other-client";
    private static final String OTHER_CLIENT_SECRET = "other-client-secret";

    private static final String OPEN_RAS = "https://ras-open.example.com/";
    private static final String STRICT_RAS = "https://ras-strict.example.com";
    private static final String STRICT_RESOURCE = "https://api.strict.example.com/mcp";

    private OAuthTestClient _client;
    private OAuthTestClient.Tokens _alice;
    private OAuthTestClient.Tokens _bobAtOtherClient;

    @BeforeAll
    void startServerAndLogIn() throws Exception
    {
        _client = new OAuthTestClient(CurityContainer.baseUrl());
        _alice = _client.login(CLIENT, CLIENT_SECRET, "http://client.example.com/callback", "alice",
                "openid offline_access read write");
        _bobAtOtherClient = _client.login(OTHER_CLIENT, OTHER_CLIENT_SECRET, "http://other.example.com/callback",
                "bob", "openid offline_access");

        assertNotNull(_alice.idToken(), "the login must return an ID token");
        assertNotNull(_alice.refreshToken(), "the login must return a refresh token");
    }

    @Nested
    @DisplayName("Issuing an ID-JAG")
    class Issuance
    {
        @Test
        @DisplayName("from an ID token returns a token exchange response as in section 4.3.4")
        void responseFromIdToken() throws Exception
        {
            OAuthTestClient.Response response = exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "scope", List.of("read"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            assertEquals(200, response.status(), response.body().toString());
            assertEquals(ID_JAG_TYPE, response.string("issued_token_type"));
            assertEquals("N_A", response.string("token_type"));
            assertEquals(120L, ((Number) response.body().get("expires_in")).longValue());
            assertFalse(response.body().containsKey("refresh_token"), "no refresh token may be issued");
            assertFalse(response.body().containsKey("scope"), "scope is only returned when it changed");
        }

        @Test
        @DisplayName("from an ID token is a typed JWT signed with a key published at jwks_uri")
        void idJagFromIdToken() throws Exception
        {
            JwtContext idJag = issue(Map.of(
                    "audience", List.of(OPEN_RAS),
                    "resource", List.of("https://api.example.com/mcp"),
                    "scope", List.of("read write"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            JsonWebStructure jws = idJag.getJoseObjects().getFirst();
            JwtClaims claims = idJag.getJwtClaims();

            assertEquals("oauth-id-jag+jwt", jws.getHeader("typ"));
            assertNotNull(jws.getKeyIdHeaderValue());
            assertEquals(null, jws.getHeader("jwk"));
            assertEquals(null, jws.getHeader("jku"));

            assertEquals(OAuthTestClient.ISSUER, claims.getIssuer());
            assertEquals("alice", claims.getSubject());
            assertEquals(OPEN_RAS, claims.getClaimValue("aud"), "aud must be a single string");
            assertEquals(CLIENT, claims.getClaimValue("client_id"));
            assertNotNull(claims.getJwtId());
            assertEquals(120, claims.getExpirationTime().getValue() - claims.getIssuedAt().getValue());
            assertEquals("https://api.example.com/mcp", claims.getClaimValue("resource"));
            assertEquals("read write", claims.getClaimValue("scope"));

            // Carried over from the ID token.
            assertNotNull(claims.getClaimValue("auth_time"));
            assertNotNull(claims.getClaimValue("acr"));
            assertTrue(claims.getClaimValue("amr") instanceof List<?>, "amr must be an array");

            assertEquals(Map.of("format", "iss_sub", "iss", OAuthTestClient.ISSUER, "sub", "alice"),
                    claims.getClaimValue("sub_id"));

            for (String claim : List.of("purpose", "delegation_id", "azp", "at_hash", "nbf", "cnf"))
            {
                assertFalse(claims.hasClaim(claim), claim + " must not be in an ID-JAG");
            }
        }

        @Test
        @DisplayName("from a refresh token")
        void idJagFromRefreshToken() throws Exception
        {
            JwtClaims claims = issue(Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.refreshToken()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE))).getJwtClaims();

            assertEquals("alice", claims.getSubject());
            assertEquals(CLIENT, claims.getClaimValue("client_id"));
            assertFalse(claims.hasClaim("scope"),
                    "the scopes of the refresh token are not scopes of the resource authorization server");
        }

        @Test
        @DisplayName("with several resources has a resource array")
        void severalResources() throws Exception
        {
            JwtClaims claims = issue(Map.of(
                    "audience", List.of(OPEN_RAS),
                    "resource", List.of("https://a.example.com/mcp", "https://b.example.com/mcp"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))).getJwtClaims();

            assertEquals(List.of("https://a.example.com/mcp", "https://b.example.com/mcp"),
                    claims.getClaimValue("resource"));
        }

        @Test
        @DisplayName("has a unique jti each time")
        void uniqueJti() throws Exception
        {
            Map<String, List<String>> request = Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE));

            assertFalse(issue(request).getJwtClaims().getJwtId().equals(issue(request).getJwtClaims().getJwtId()));
        }

        @Test
        @DisplayName("with a DPoP proof is bound to the DPoP key (section 9.11.1)")
        void dpopBound() throws Exception
        {
            EllipticCurveJsonWebKey key = EcJwkGenerator.generateJwk(EllipticCurves.P256);
            Map<String, List<String>> request = Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE));

            OAuthTestClient.Response response = exchangeWithDPoP(request, key);

            assertEquals(200, response.status(), response.body().toString());

            JwtClaims claims = verify(response.string("access_token")).getJwtClaims();

            assertEquals(Map.of("jkt", key.calculateBase64urlEncodedThumbprint("SHA-256")),
                    claims.getClaimValue("cnf"));
        }
    }

    @Nested
    @DisplayName("Resource authorization server policy")
    class Policy
    {
        @Test
        @DisplayName("maps the client_id to the client's identifier at the resource authorization server")
        void clientMapping() throws Exception
        {
            JwtClaims claims = issue(Map.of(
                    "audience", List.of(STRICT_RAS),
                    "resource", List.of(STRICT_RESOURCE),
                    "scope", List.of("read"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))).getJwtClaims();

            assertEquals(STRICT_RAS, claims.getClaimValue("aud"));
            assertEquals("strict-ras-client-id", claims.getClaimValue("client_id"));
            assertFalse(claims.hasClaim("sub_id"), "sub_id is opt-in per resource authorization server");
        }

        @Test
        @DisplayName("narrows the scope to the allowed scopes and returns it")
        void scopeNarrowed() throws Exception
        {
            OAuthTestClient.Response response = exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(STRICT_RAS),
                    "resource", List.of(STRICT_RESOURCE),
                    "scope", List.of("read admin"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            assertEquals(200, response.status(), response.body().toString());
            assertEquals("read", response.string("scope"));
            assertEquals("read", verify(response.string("access_token")).getJwtClaims().getClaimValue("scope"));
        }

        @Test
        @DisplayName("rejects a client without a mapping with access_denied")
        void unmappedClient() throws Exception
        {
            assertError("access_denied", exchange(OTHER_CLIENT, OTHER_CLIENT_SECRET, Map.of(
                    "audience", List.of(STRICT_RAS),
                    "resource", List.of(STRICT_RESOURCE),
                    "subject_token", List.of(_bobAtOtherClient.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects a missing required resource with invalid_target")
        void missingResource() throws Exception
        {
            assertError("invalid_target", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(STRICT_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects a resource not governed by the audience with invalid_target")
        void resourceNotGoverned() throws Exception
        {
            assertError("invalid_target", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(STRICT_RAS),
                    "resource", List.of("https://api.elsewhere.example.com/mcp"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects a request without any allowed scope with invalid_scope")
        void noAllowedScope() throws Exception
        {
            assertError("invalid_scope", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(STRICT_RAS),
                    "resource", List.of(STRICT_RESOURCE),
                    "scope", List.of("admin"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }
    }

    @Nested
    @DisplayName("Request validation (section 4.3.3)")
    class RequestValidation
    {
        @Test
        @DisplayName("rejects a missing audience with invalid_request")
        void missingAudience() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects more than one audience with invalid_request")
        void twoAudiences() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS, STRICT_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an untrusted audience with invalid_target")
        void untrustedAudience() throws Exception
        {
            assertError("invalid_target", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of("https://ras-open.example.com"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects another requested_token_type with invalid_request")
        void otherRequestedTokenType() throws Exception
        {
            Map<String, List<String>> request = new LinkedHashMap<>(Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));
            request.put("requested_token_type", List.of(ACCESS_TOKEN_TYPE));

            assertError("invalid_request", _client.token(CLIENT, CLIENT_SECRET, withGrantType(request), Map.of()));
        }

        @Test
        @DisplayName("rejects an actor_token with invalid_request")
        void actorToken() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE),
                    "actor_token", List.of(_alice.accessToken()),
                    "actor_token_type", List.of(ACCESS_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects a client that fails authentication with invalid_client")
        void wrongClientSecret() throws Exception
        {
            OAuthTestClient.Response response = exchange(CLIENT, "wrong-secret", Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            assertEquals("invalid_client", response.error(), response.body().toString());
        }
    }

    @Nested
    @DisplayName("Subject token validation (section 4.3.3)")
    class SubjectTokenValidation
    {
        @Test
        @DisplayName("rejects an access token")
        void accessToken() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.accessToken()),
                    "subject_token_type", List.of(ACCESS_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an access token presented as ID token")
        void accessTokenAsIdToken() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.accessToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an access token presented as refresh token")
        void accessTokenAsRefreshToken() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.accessToken()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an ID-JAG presented as ID token")
        void idJagAsIdToken() throws Exception
        {
            OAuthTestClient.Response idJag = exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(idJag.string("access_token")),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an ID token issued to another client")
        void idTokenOfOtherClient() throws Exception
        {
            OAuthTestClient.Response response = exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_bobAtOtherClient.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE)));

            assertError("invalid_request", response);
            assertEquals("Audience validation failed", response.string("error_description"));
        }

        @Test
        @DisplayName("rejects a refresh token issued to another client")
        void refreshTokenOfOtherClient() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(_bobAtOtherClient.refreshToken()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an ID token with a modified signature")
        void tamperedIdToken() throws Exception
        {
            String[] parts = _alice.idToken().split("\\.");
            String tampered = parts[0] + "." + parts[1] + "." + new StringBuilder(parts[2]).reverse();

            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(tampered),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects an unknown refresh token")
        void unknownRefreshToken() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(UUID.randomUUID().toString()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE))));
        }

        @Test
        @DisplayName("rejects a revoked refresh token")
        void revokedRefreshToken() throws Exception
        {
            OAuthTestClient.Tokens tokens = _client.login(CLIENT, CLIENT_SECRET,
                    "http://client.example.com/callback", "dave", "openid offline_access");
            Map<String, List<String>> request = Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(tokens.refreshToken()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE));

            OAuthTestClient.Response beforeRevocation = exchange(CLIENT, CLIENT_SECRET, request);
            assertEquals(200, beforeRevocation.status(), beforeRevocation.body().toString());

            OAuthTestClient.Response revocation = _client.revoke(CLIENT, CLIENT_SECRET, tokens.refreshToken(),
                    "refresh_token");
            assertEquals(200, revocation.status(), String.valueOf(revocation.body()));

            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, request));
        }

        @Test
        @DisplayName("rejects a SAML assertion, which is not supported")
        void samlAssertion() throws Exception
        {
            assertError("invalid_request", exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of("PHNhbWw+"),
                    "subject_token_type", List.of("urn:ietf:params:oauth:token-type:saml2"))));
        }
    }

    @Nested
    @DisplayName("Redeeming at the Curity Identity Server as resource authorization server")
    class Redemption
    {
        @Test
        @DisplayName("an issued ID-JAG is accepted by the native JWT assertion grant")
        void redeem() throws Exception
        {
            String idJag = exchange(CLIENT, CLIENT_SECRET, Map.of(
                    "audience", List.of(OAuthTestClient.ISSUER),
                    "scope", List.of("read"),
                    "subject_token", List.of(_alice.idToken()),
                    "subject_token_type", List.of(ID_TOKEN_TYPE))).string("access_token");

            assertNotNull(idJag);

            OAuthTestClient.Response response = _client.token("redeem-client", "redeem-client-secret", Map.of(
                    "grant_type", List.of("urn:ietf:params:oauth:grant-type:jwt-bearer"),
                    "assertion", List.of(idJag),
                    "scope", List.of("read")), Map.of());

            assertEquals(200, response.status(), response.body().toString());
            assertNotNull(response.string("access_token"));
        }
    }

    @Nested
    @DisplayName("Refresh token from a login with DPoP")
    class DPoPLogin
    {
        /**
         * RFC 9449 section 5: the refresh token of a confidential client is bound to the client, not to the DPoP
         * key, and the Curity Identity Server reports no cnf for it. Should a version report one, the plugin must
         * demand proof of that key.
         */
        @Test
        @DisplayName("is accepted without a proof unless introspection reports a key binding")
        void refreshTokenFromDPoPLogin() throws Exception
        {
            EllipticCurveJsonWebKey key = EcJwkGenerator.generateJwk(EllipticCurves.P256);
            OAuthTestClient.Tokens tokens = _client.login(CLIENT, CLIENT_SECRET,
                    "http://client.example.com/callback", "carol", "openid offline_access read",
                    nonce -> dpopProof(key, nonce));

            String jkt = key.calculateBase64urlEncodedThumbprint("SHA-256");
            Map<String, Object> accessToken = _client.introspect(INTROSPECTION_CLIENT, INTROSPECTION_SECRET,
                    tokens.accessToken()).body();
            Map<String, Object> refreshToken = _client.introspect(INTROSPECTION_CLIENT, INTROSPECTION_SECRET,
                    tokens.refreshToken()).body();

            assertEquals(Map.of("jkt", jkt), accessToken.get("cnf"), "the login must have used DPoP");

            Map<String, List<String>> request = Map.of(
                    "audience", List.of(OPEN_RAS),
                    "subject_token", List.of(tokens.refreshToken()),
                    "subject_token_type", List.of(REFRESH_TOKEN_TYPE));

            OAuthTestClient.Response withoutProof = exchange(CLIENT, CLIENT_SECRET, request);
            OAuthTestClient.Response withOtherKey = exchangeWithDPoP(request,
                    EcJwkGenerator.generateJwk(EllipticCurves.P256));
            OAuthTestClient.Response withSameKey = exchangeWithDPoP(request, key);

            assertEquals(200, withSameKey.status(), withSameKey.body().toString());

            if (refreshToken.containsKey("cnf"))
            {
                assertEquals(Map.of("jkt", jkt), refreshToken.get("cnf"));
                assertError("invalid_request", withoutProof);
                assertError("invalid_request", withOtherKey);
            }
            else
            {
                assertEquals(200, withoutProof.status(), withoutProof.body().toString());
                assertEquals(200, withOtherKey.status(), withOtherKey.body().toString());
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private OAuthTestClient.Response exchange(String clientId, String secret, Map<String, List<String>> parameters)
            throws Exception
    {
        return exchange(clientId, secret, parameters, Map.of());
    }

    private OAuthTestClient.Response exchange(String clientId, String secret, Map<String, List<String>> parameters,
                                              Map<String, String> headers) throws Exception
    {
        Map<String, List<String>> request = new LinkedHashMap<>(parameters);
        request.putIfAbsent("requested_token_type", List.of(ID_JAG_TYPE));

        return _client.token(clientId, secret, withGrantType(request), headers);
    }

    private OAuthTestClient.Response exchangeWithDPoP(Map<String, List<String>> parameters,
                                                      EllipticCurveJsonWebKey key) throws Exception
    {
        OAuthTestClient.Response response = exchange(CLIENT, CLIENT_SECRET, parameters,
                Map.of("DPoP", dpopProof(key, null)));

        // RFC 9449 section 8: the server may require a nonce, which the client includes in a new proof.
        if ("use_dpop_nonce".equals(response.error()))
        {
            response = exchange(CLIENT, CLIENT_SECRET, parameters,
                    Map.of("DPoP", dpopProof(key, response.header("DPoP-Nonce"))));
        }

        return response;
    }

    private static Map<String, List<String>> withGrantType(Map<String, List<String>> parameters)
    {
        Map<String, List<String>> request = new LinkedHashMap<>();
        request.put("grant_type", List.of("urn:ietf:params:oauth:grant-type:token-exchange"));
        request.putAll(parameters);
        return request;
    }

    private JwtContext issue(Map<String, List<String>> parameters) throws Exception
    {
        OAuthTestClient.Response response = exchange(CLIENT, CLIENT_SECRET, parameters);

        assertEquals(200, response.status(), response.body().toString());

        return verify(response.string("access_token"));
    }

    /** Verifies the ID-JAG the way a resource authorization server would, with the IdP's published keys. */
    private JwtContext verify(String idJag) throws Exception
    {
        List<JsonWebKey> keys = new JsonWebKeySet(_client.jwks()).getJsonWebKeys();

        return new JwtConsumerBuilder()
                .setExpectedType(true, "oauth-id-jag+jwt")
                .setExpectedIssuer(OAuthTestClient.ISSUER)
                .setSkipDefaultAudienceValidation()
                .setRequireSubject()
                .setRequireJwtId()
                .setRequireIssuedAt()
                .setRequireExpirationTime()
                .setVerificationKeyResolver(new JwksVerificationKeyResolver(keys))
                .build()
                .process(idJag);
    }

    private static String dpopProof(EllipticCurveJsonWebKey key, String nonce) throws Exception
    {
        JwtClaims claims = new JwtClaims();

        if (nonce != null)
        {
            claims.setClaim("nonce", nonce);
        }

        claims.setJwtId(UUID.randomUUID().toString());
        claims.setClaim("htm", "POST");
        claims.setClaim("htu", CurityContainer.CONFIGURED_BASE_URL + OAuthTestClient.TOKEN_ENDPOINT_PATH);
        claims.setIssuedAtToNow();

        JsonWebSignature jws = new JsonWebSignature();
        jws.setPayload(claims.toJson());
        jws.setKey(key.getPrivateKey());
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256);
        jws.setHeader("typ", "dpop+jwt");
        jws.setJwkHeader(key);
        return jws.getCompactSerialization();
    }

    private static void assertError(String expected, OAuthTestClient.Response response)
    {
        assertEquals(400, response.status(), response.body().toString());
        assertEquals(expected, response.error(), response.body().toString());
    }
}
