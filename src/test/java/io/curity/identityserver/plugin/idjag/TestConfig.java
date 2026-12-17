package io.curity.identityserver.plugin.idjag;

import io.curity.identityserver.plugin.idjag.IdJagTokenProcedureConfig.ClientMapping;
import io.curity.identityserver.plugin.idjag.IdJagTokenProcedureConfig.ResourceAuthorizationServer;

import java.util.ArrayList;
import java.util.List;

/**
 * Mutable stand-ins for the configuration the Curity Identity Server generates.
 */
final class TestConfig
{
    private TestConfig()
    {
    }

    static final class Server implements ResourceAuthorizationServer
    {
        String issuer;
        List<String> resources = new ArrayList<>();
        boolean requireResource;
        List<String> allowedScopes = new ArrayList<>();
        List<ClientMapping> clientMappings = new ArrayList<>();
        boolean requireClientMapping;
        boolean includeEmail;
        boolean includeSubjectIdentifier;

        Server(String issuer)
        {
            this.issuer = issuer;
        }

        Server mapping(String clientId, String rasClientId)
        {
            clientMappings.add(new Mapping(clientId, rasClientId));
            return this;
        }

        @Override public String getIssuer() { return issuer; }
        @Override public List<String> getResources() { return resources; }
        @Override public boolean getRequireResource() { return requireResource; }
        @Override public List<String> getAllowedScopes() { return allowedScopes; }
        @Override public List<ClientMapping> getClientMappings() { return clientMappings; }
        @Override public boolean getRequireClientMapping() { return requireClientMapping; }
        @Override public boolean getIncludeEmail() { return includeEmail; }
        @Override public boolean getIncludeSubjectIdentifier() { return includeSubjectIdentifier; }
        @Override public String id() { return issuer; }
    }

    record Mapping(String clientId, String rasClientId) implements ClientMapping
    {
        @Override public String getClientId() { return clientId; }
        @Override public String getResourceAuthorizationServerClientId() { return rasClientId; }
        @Override public String id() { return clientId; }
    }
}
