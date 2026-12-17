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

import se.curity.identityserver.sdk.plugin.descriptor.TokenProcedurePluginDescriptor;
import se.curity.identityserver.sdk.procedure.token.OAuthTokenExchangeTokenProcedure;

/**
 * Issues Identity Assertion JWT Authorization Grants (ID-JAG) from the RFC 8693 token exchange flow.
 *
 * <p>Only the IdP role is implemented. Redeeming an ID-JAG at a resource authorization server is
 * native in the Curity Identity Server through the JWT assertion grant.
 */
public final class IdJagTokenProcedureDescriptor implements TokenProcedurePluginDescriptor<IdJagTokenProcedureConfig>
{
    @Override
    public Class<? extends OAuthTokenExchangeTokenProcedure> getOAuthTokenEndpointOAuthTokenExchangeTokenProcedure()
    {
        return IdJagTokenExchangeTokenProcedure.class;
    }

    @Override
    public String getPluginImplementationType()
    {
        return "id-jag";
    }

    @Override
    public Class<? extends IdJagTokenProcedureConfig> getConfigurationType()
    {
        return IdJagTokenProcedureConfig.class;
    }
}
