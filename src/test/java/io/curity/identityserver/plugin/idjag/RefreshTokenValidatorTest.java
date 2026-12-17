package io.curity.identityserver.plugin.idjag;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RefreshTokenValidatorTest
{
    private static final RefreshTokenValidator.Proof NO_PROOF = new RefreshTokenValidator.Proof(null, null);

    @Test
    void acceptsActiveRefreshTokenOfClient()
    {
        SubjectInfo subject = RefreshTokenValidator.check(response(), "client-a", NO_PROOF);

        assertEquals("alice", subject.subject());
    }

    @Test
    void acceptsCurityIntrospectionResponse()
    {
        // The Curity Identity Server reports refresh tokens as token_type bearer with purpose refresh_token.
        Map<String, Object> response = response();
        response.put("token_type", "bearer");
        response.put("purpose", "refresh_token");

        assertEquals("alice", RefreshTokenValidator.check(response, "client-a", NO_PROOF).subject());
    }

    @Test
    void rejectsInactiveToken()
    {
        assertRejected(Map.of("active", false), NO_PROOF, "The subject_token is expired, revoked or unknown");
    }

    @Test
    void rejectsAccessToken()
    {
        Map<String, Object> response = response();
        response.put("token_type", "bearer");
        response.put("purpose", "access_token");

        assertRejected(response, NO_PROOF, "The subject_token is not a refresh token");
    }

    @Test
    void rejectsTokenOfOtherClient()
    {
        Map<String, Object> response = response();
        response.put("client_id", "client-b");

        assertRejected(response, NO_PROOF, "The subject_token was not issued to this client");
    }

    @Test
    void enforcesDPoPBinding()
    {
        Map<String, Object> response = response();
        response.put("cnf", Map.of("jkt", "abc"));

        assertRejected(response, NO_PROOF,
                "The subject_token is bound to a DPoP key that the request does not prove possession of");
        assertEquals("alice", RefreshTokenValidator.check(response, "client-a",
                new RefreshTokenValidator.Proof("abc", null)).subject());
    }

    @Test
    void enforcesCertificateBinding()
    {
        Map<String, Object> response = response();
        response.put("cnf", Map.of("x5t#S256", "xyz"));

        assertRejected(response, new RefreshTokenValidator.Proof(null, "other"),
                "The subject_token is bound to a client certificate that the request was not made with");
        assertEquals("alice", RefreshTokenValidator.check(response, "client-a",
                new RefreshTokenValidator.Proof(null, "xyz")).subject());
    }

    @Test
    void introspectsWithEncodedTokenAndHint() throws IOException
    {
        AtomicReference<String> form = new AtomicReference<>();

        var validator = new RefreshTokenValidator("introspector", "secret", (endpoint, body, id, secret) -> {
            form.set(body);
            assertEquals("introspector", id);
            assertEquals("secret", secret);
            return """
                    {"active":true,"token_type":"refresh_token","client_id":"client-a","sub":"alice",
                     "amr":["pwd"]}""";
        });

        SubjectInfo subject = validator.validate("a+b/c=", "client-a", NO_PROOF, "https://idp/introspect");

        assertEquals("token=a%2Bb%2Fc%3D&token_type_hint=refresh_token", form.get());
        assertEquals(List.of("pwd"), subject.authenticationClaims().get("amr"));
    }

    @Test
    void reportsUnparsableIntrospectionResponse()
    {
        var validator = new RefreshTokenValidator("i", "s", (endpoint, body, id, secret) -> "<html>");

        assertThrows(IOException.class, () -> validator.validate("t", "client-a", NO_PROOF, "https://idp/i"));
    }

    private static Map<String, Object> response()
    {
        Map<String, Object> response = new HashMap<>();
        response.put("active", true);
        response.put("token_type", "refresh_token");
        response.put("client_id", "client-a");
        response.put("sub", "alice");
        return response;
    }

    private static void assertRejected(Map<String, Object> response, RefreshTokenValidator.Proof proof,
                                       String description)
    {
        IdJagException e = assertThrows(IdJagException.class,
                () -> RefreshTokenValidator.check(response, "client-a", proof));
        assertEquals(IdJagException.Error.INVALID_REQUEST, e.getError());
        assertTrue(e.getDescription().equals(description), e.getDescription());
    }
}
