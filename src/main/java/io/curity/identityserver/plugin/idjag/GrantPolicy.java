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

import io.curity.identityserver.plugin.idjag.IdJagTokenProcedureConfig.ClientMapping;
import io.curity.identityserver.plugin.idjag.IdJagTokenProcedureConfig.ResourceAuthorizationServer;
import se.curity.identityserver.sdk.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Decides what an ID-JAG may contain, given the audience, resource and scope parameters of a token exchange request
 * and the configured resource authorization servers. Implements the IdP processing rules of section 4.3.3 of
 * draft-ietf-oauth-identity-assertion-authz-grant.
 */
public final class GrantPolicy
{
    /**
     * What the ID-JAG is issued for.
     *
     * @param audience        issuer of the resource authorization server, the aud claim
     * @param clientId        client ID at the resource authorization server, the client_id claim
     * @param resources       granted resource identifiers, exactly as requested; empty to omit the claim
     * @param scopes          granted scopes; empty to omit the claim
     * @param scopeChanged    whether the granted scope differs from the requested one, in which case the token
     *                        response must include it
     * @param server          the matched resource authorization server configuration
     */
    public record Grant(String audience,
                        String clientId,
                        List<String> resources,
                        List<String> scopes,
                        boolean scopeChanged,
                        ResourceAuthorizationServer server)
    {
        public @Nullable String scope()
        {
            return scopes.isEmpty() ? null : String.join(" ", scopes);
        }
    }

    // RFC 6749 section 3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E )
    private static final Pattern SCOPE_TOKEN = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");

    private final List<? extends ResourceAuthorizationServer> _servers;

    public GrantPolicy(List<? extends ResourceAuthorizationServer> servers)
    {
        _servers = List.copyOf(servers);
    }

    /**
     * @param audiences     all values of the audience parameter
     * @param resources     all values of the resource parameter
     * @param scope         the scope parameter, or null when absent
     * @param localClientId the client_id of the authenticated client at this server
     * @throws IdJagException with the error code the draft prescribes when the request cannot be granted
     */
    public Grant evaluate(Collection<String> audiences,
                          Collection<String> resources,
                          @Nullable String scope,
                          String localClientId)
    {
        ResourceAuthorizationServer server = resolveAudience(audiences);
        String clientId = resolveClientId(server, localClientId);
        List<String> grantedResources = resolveResources(server, resources);

        Set<String> requestedScopes = parseScope(scope);
        Set<String> grantedScopes = resolveScopes(server, requestedScopes);

        return new Grant(server.getIssuer(),
                clientId,
                grantedResources,
                List.copyOf(grantedScopes),
                !grantedScopes.equals(requestedScopes),
                server);
    }

    private ResourceAuthorizationServer resolveAudience(Collection<String> audiences)
    {
        if (audiences == null || audiences.isEmpty())
        {
            throw IdJagException.invalidRequest("The audience parameter is required");
        }

        if (audiences.size() > 1)
        {
            throw IdJagException.invalidRequest("Exactly one audience must be requested");
        }

        String audience = audiences.iterator().next();

        // Simple string comparison, as for issuer identifiers in RFC 8414.
        for (ResourceAuthorizationServer server : _servers)
        {
            if (server.getIssuer().equals(audience))
            {
                return server;
            }
        }

        throw IdJagException.invalidTarget("The audience is not a trusted resource authorization server");
    }

    private static String resolveClientId(ResourceAuthorizationServer server, String localClientId)
    {
        for (ClientMapping mapping : server.getClientMappings())
        {
            if (mapping.getClientId().equals(localClientId))
            {
                return mapping.getResourceAuthorizationServerClientId();
            }
        }

        if (server.getRequireClientMapping())
        {
            throw IdJagException.accessDenied(
                    "Client is not authorized to access the target resource authorization server");
        }

        return localClientId;
    }

    private static List<String> resolveResources(ResourceAuthorizationServer server, Collection<String> requested)
    {
        Set<String> resources = new LinkedHashSet<>(requested == null ? List.of() : requested);

        if (resources.isEmpty())
        {
            if (server.getRequireResource())
            {
                throw IdJagException.invalidTarget("The resource parameter is required for this audience");
            }

            return List.of();
        }

        List<String> governed = server.getResources();

        for (String resource : resources)
        {
            if (!isValidResourceIndicator(resource))
            {
                throw IdJagException.invalidTarget("A resource must be an absolute URI without a fragment");
            }

            if (!governed.isEmpty() && !governed.contains(resource))
            {
                throw IdJagException.invalidTarget("Resource not governed by audience");
            }
        }

        return List.copyOf(resources);
    }

    private static Set<String> resolveScopes(ResourceAuthorizationServer server, Set<String> requested)
    {
        List<String> allowed = server.getAllowedScopes();

        if (allowed.isEmpty() || requested.isEmpty())
        {
            return requested;
        }

        Set<String> granted = new LinkedHashSet<>(requested);
        granted.retainAll(allowed);

        if (granted.isEmpty())
        {
            throw new IdJagException(IdJagException.Error.INVALID_SCOPE,
                    "None of the requested scopes may be granted for this audience");
        }

        return granted;
    }

    static Set<String> parseScope(@Nullable String scope)
    {
        Set<String> scopes = new LinkedHashSet<>();

        if (scope != null)
        {
            for (String value : scope.split(" +"))
            {
                if (value.isEmpty())
                {
                    continue;
                }

                if (!SCOPE_TOKEN.matcher(value).matches())
                {
                    throw new IdJagException(IdJagException.Error.INVALID_SCOPE,
                            "The scope parameter is malformed");
                }

                scopes.add(value);
            }
        }

        return scopes;
    }

    // RFC 8707 section 2: an absolute URI that must not include a fragment component.
    static boolean isValidResourceIndicator(String resource)
    {
        try
        {
            URI uri = new URI(resource);
            return uri.isAbsolute() && uri.getRawFragment() == null;
        }
        catch (URISyntaxException e)
        {
            return false;
        }
    }
}
