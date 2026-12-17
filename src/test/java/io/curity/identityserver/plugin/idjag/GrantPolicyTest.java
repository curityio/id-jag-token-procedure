package io.curity.identityserver.plugin.idjag;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GrantPolicyTest
{
    private static final String RAS = "https://ras.example.com/";

    private final TestConfig.Server _server = new TestConfig.Server(RAS);
    private final GrantPolicy _policy = new GrantPolicy(List.of(_server));

    @Test
    void grantsRequestedAudienceForUnmappedClient()
    {
        GrantPolicy.Grant grant = _policy.evaluate(List.of(RAS), List.of(), "read write", "client-a");

        assertEquals(RAS, grant.audience());
        assertEquals("client-a", grant.clientId());
        assertEquals("read write", grant.scope());
        assertFalse(grant.scopeChanged());
        assertTrue(grant.resources().isEmpty());
    }

    @Test
    void missingAudienceIsInvalidRequest()
    {
        assertError(IdJagException.Error.INVALID_REQUEST, () -> _policy.evaluate(List.of(), List.of(), null, "c"));
        assertError(IdJagException.Error.INVALID_REQUEST, () -> _policy.evaluate(null, null, null, "c"));
    }

    @Test
    void multipleAudiencesAreInvalidRequest()
    {
        assertError(IdJagException.Error.INVALID_REQUEST,
                () -> _policy.evaluate(List.of(RAS, "https://other.example.com"), List.of(), null, "c"));
    }

    @Test
    void untrustedAudienceIsInvalidTarget()
    {
        // Exact string comparison: no trailing slash is a different issuer.
        assertError(IdJagException.Error.INVALID_TARGET,
                () -> _policy.evaluate(List.of("https://ras.example.com"), List.of(), null, "c"));
    }

    @Test
    void mapsClientIdToResourceAuthorizationServerClientId()
    {
        _server.mapping("local-client", "ras-client");

        assertEquals("ras-client", _policy.evaluate(List.of(RAS), List.of(), null, "local-client").clientId());
        assertEquals("other", _policy.evaluate(List.of(RAS), List.of(), null, "other").clientId());
    }

    @Test
    void unmappedClientIsDeniedWhenMappingRequired()
    {
        _server.mapping("local-client", "ras-client");
        _server.requireClientMapping = true;

        assertError(IdJagException.Error.ACCESS_DENIED,
                () -> _policy.evaluate(List.of(RAS), List.of(), null, "other"));
    }

    @Test
    void resourcesArePassedThroughUnchangedAndDeduplicated()
    {
        GrantPolicy.Grant grant = _policy.evaluate(List.of(RAS),
                List.of("https://api.example.com/mcp", "https://api.example.com/mcp", "urn:example:api"), null, "c");

        assertEquals(List.of("https://api.example.com/mcp", "urn:example:api"), grant.resources());
    }

    @Test
    void resourceNotGovernedByAudienceIsInvalidTarget()
    {
        _server.resources.add("https://api.example.com/mcp");

        assertError(IdJagException.Error.INVALID_TARGET,
                () -> _policy.evaluate(List.of(RAS), List.of("https://api.example.com/other"), null, "c"));
    }

    @Test
    void invalidResourceIndicatorIsInvalidTarget()
    {
        assertError(IdJagException.Error.INVALID_TARGET,
                () -> _policy.evaluate(List.of(RAS), List.of("https://api.example.com/#frag"), null, "c"));
        assertError(IdJagException.Error.INVALID_TARGET,
                () -> _policy.evaluate(List.of(RAS), List.of("/relative"), null, "c"));
    }

    @Test
    void missingRequiredResourceIsInvalidTarget()
    {
        _server.requireResource = true;

        assertError(IdJagException.Error.INVALID_TARGET, () -> _policy.evaluate(List.of(RAS), List.of(), null, "c"));
    }

    @Test
    void scopeIsNarrowedToAllowedScopes()
    {
        _server.allowedScopes.addAll(List.of("read", "write"));

        GrantPolicy.Grant grant = _policy.evaluate(List.of(RAS), List.of(), "read admin", "c");

        assertEquals("read", grant.scope());
        assertTrue(grant.scopeChanged());
    }

    @Test
    void noGrantableScopeIsInvalidScope()
    {
        _server.allowedScopes.add("read");

        assertError(IdJagException.Error.INVALID_SCOPE,
                () -> _policy.evaluate(List.of(RAS), List.of(), "admin", "c"));
    }

    @Test
    void absentScopeIsOmitted()
    {
        _server.allowedScopes.add("read");

        GrantPolicy.Grant grant = _policy.evaluate(List.of(RAS), List.of(), "  ", "c");

        assertNull(grant.scope());
        assertFalse(grant.scopeChanged());
    }

    @Test
    void malformedScopeIsInvalidScope()
    {
        for (String scope : List.of("read\twrite", "read\nwrite", "re\"ad", "back\\slash", "caf\u00e9"))
        {
            assertError(IdJagException.Error.INVALID_SCOPE,
                    () -> _policy.evaluate(List.of(RAS), List.of(), scope, "c"));
        }
    }

    @Test
    void repeatedSpacesBetweenScopesAreTolerated()
    {
        assertEquals("read write", _policy.evaluate(List.of(RAS), List.of(), " read  write ", "c").scope());
    }

    static void assertError(IdJagException.Error expected, Runnable action)
    {
        IdJagException e = assertThrows(IdJagException.class, action::run);
        assertEquals(expected, e.getError());
    }
}
