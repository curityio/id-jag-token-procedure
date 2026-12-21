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

import org.jose4j.lang.JoseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;
import se.curity.identityserver.sdk.data.tokens.DPoPProof;
import se.curity.identityserver.sdk.errors.ErrorCode;
import se.curity.identityserver.sdk.oauth.OAuthClient;
import se.curity.identityserver.sdk.procedure.token.OAuthTokenExchangeTokenProcedure;
import se.curity.identityserver.sdk.procedure.token.context.OAuthTokenExchangeUnInitializedTokenProcedurePluginContext;
import se.curity.identityserver.sdk.service.ExceptionFactory;
import se.curity.identityserver.sdk.service.crypto.AsymmetricSigningCryptoStore;
import se.curity.identityserver.sdk.web.Request;
import se.curity.identityserver.sdk.web.ResponseModel;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Issues an Identity Assertion JWT Authorization Grant (ID-JAG) in response to an RFC 8693 token exchange request,
 * as the IdP of draft-ietf-oauth-identity-assertion-authz-grant (section 4.3).
 *
 * <p>Accepted subject tokens are ID tokens issued by this server to the requesting client and, when a refresh
 * token introspecter is configured, refresh tokens issued by this server to the requesting client. Both are
 * validated with the introspecters of custom token issuers of the token profile. Access tokens are never accepted,
 * as the draft requires.
 */
public final class IdJagTokenExchangeTokenProcedure implements OAuthTokenExchangeTokenProcedure
{
    public static final String ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
    public static final String ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
    public static final String REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";

    private static final Logger _logger = LoggerFactory.getLogger(IdJagTokenExchangeTokenProcedure.class);

    private final IdJagTokenProcedureConfig _config;
    private final ExceptionFactory _exceptionFactory;

    public IdJagTokenExchangeTokenProcedure(IdJagTokenProcedureConfig config)
    {
        _config = config;
        _exceptionFactory = config.getExceptionFactory();
    }

    @Override
    public ResponseModel run(OAuthTokenExchangeUnInitializedTokenProcedurePluginContext context)
    {
        try
        {
            return issue(context);
        }
        catch (IdJagException e)
        {
            // Section 9.2: record requests so that unusual patterns, such as a client probing for audiences, show.
            _logger.info("Rejected ID-JAG request: client={}, audience={}, error={}, reason={}",
                    context.getClient().getId(),
                    forLog(context.getRequest().getFormParameterValues("audience")),
                    e.getError().code(), e.getDescription());

            if (e.getError() == IdJagException.Error.INVALID_CLIENT)
            {
                throw _exceptionFactory.unauthorizedException(e.getError().code(), e.getDescription(), true);
            }

            throw _exceptionFactory.badRequestException(e.getError().code(), e.getDescription(), true);
        }
    }

    private ResponseModel issue(OAuthTokenExchangeUnInitializedTokenProcedurePluginContext context)
    {
        OAuthClient client = context.getClient();
        Request request = context.getRequest();

        // Section 4.3.3: the IdP MUST authenticate the client.
        if (client.isPublic())
        {
            throw new IdJagException(IdJagException.Error.INVALID_CLIENT,
                    "Client authentication is required to request an ID-JAG");
        }

        if (!ID_JAG_TOKEN_TYPE.equals(context.getRequestedTokenType()))
        {
            throw IdJagException.invalidRequest("Only requested_token_type " + ID_JAG_TOKEN_TYPE + " is supported");
        }

        // Neither has defined processing for ID-JAGs in this implementation. Rejecting them is safer than issuing
        // an ID-JAG that silently grants something other than what was asked for.
        if (isPresent(request, "actor_token"))
        {
            throw IdJagException.invalidRequest("actor_token is not supported");
        }

        if (isPresent(request, "authorization_details"))
        {
            throw IdJagException.invalidRequest("authorization_details is not supported");
        }

        GrantPolicy.Grant grant = new GrantPolicy(_config.getResourceAuthorizationServers()).evaluate(
                request.getFormParameterValues("audience"),
                request.getFormParameterValues("resource"),
                singleParameter(request, "scope"),
                client.getId());

        @Nullable String dpopJwkThumbprint = dpopJwkThumbprintOf(context.getDPoPProof());

        SubjectInfo subject = validateSubjectToken(context, client.getId(), dpopJwkThumbprint);
        String issuer = _config.getIssuer().orElse(subject.issuer());

        try
        {
            IdJagSigner.SignedIdJag idJag = signer().sign(
                    issuer,
                    subject,
                    grant,
                    dpopJwkThumbprint,
                    Duration.ofSeconds(_config.getIdJagLifetime()));

            // The subject is left out: it is personal data, and the jti identifies the ID-JAG that has it.
            _logger.info("Issued ID-JAG: jti={}, client={}, audience={}, client_id={}, resource={}, scope={}, "
                            + "subject_token_type={}, sender_constrained={}",
                    idJag.id(), client.getId(), grant.audience(), grant.clientId(), grant.resources(),
                    grant.scope(), context.getSubjectTokenType(), dpopJwkThumbprint != null);

            return ResponseModel.mapResponseModel(response(idJag, grant));
        }
        catch (JoseException e)
        {
            _logger.error("Could not sign the ID-JAG", e);
            throw _exceptionFactory.internalServerException(ErrorCode.TOKEN_ISSUANCE_ERROR,
                    "Could not issue the ID-JAG");
        }
    }

    // Section 4.3.4: token_type is N_A because an ID-JAG is not an access token. No refresh token is issued.
    private static Map<String, Object> response(IdJagSigner.SignedIdJag idJag, GrantPolicy.Grant grant)
    {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", idJag.value());
        response.put("issued_token_type", ID_JAG_TOKEN_TYPE);
        response.put("token_type", "N_A");
        response.put("expires_in", idJag.expiresIn());

        if (grant.scopeChanged() && grant.scope() != null)
        {
            response.put("scope", grant.scope());
        }

        return response;
    }

    private SubjectInfo validateSubjectToken(OAuthTokenExchangeUnInitializedTokenProcedurePluginContext context,
                                             String clientId,
                                             @Nullable String dpopJwkThumbprint)
    {
        @Nullable String subjectToken = context.getSubjectTokenValue();
        @Nullable String subjectTokenType = context.getSubjectTokenType();

        if (subjectToken == null || subjectToken.isBlank() || subjectTokenType == null)
        {
            throw IdJagException.invalidRequest("subject_token and subject_token_type are required");
        }

        if (ID_TOKEN_TYPE.equals(subjectTokenType))
        {
            return new IdTokenValidator(Clock.systemUTC())
                    .validate(subjectToken, clientId, _config.getIdTokenIntrospecter());
        }

        var refreshTokenIntrospecter = _config.getRefreshTokenIntrospecter();

        if (REFRESH_TOKEN_TYPE.equals(subjectTokenType) && refreshTokenIntrospecter.isPresent())
        {
            var proof = new RefreshTokenValidator.Proof(dpopJwkThumbprint,
                    certificateThumbprintOf(context.getRequest()));

            return new RefreshTokenValidator(Clock.systemUTC())
                    .validate(subjectToken, clientId, proof, refreshTokenIntrospecter.get());
        }

        throw IdJagException.invalidRequest("Unsupported subject_token_type");
    }

    // The JWKS of the token profile publishes a key with getExternalId() as kid: the External ID of the key, or
    // when it has none, an ID the server derives from the public key. So this is the kid a resource authorization
    // server finds the key under, whether or not the key has an External ID.
    private IdJagSigner signer()
    {
        AsymmetricSigningCryptoStore signingKey = _config.getSigningKey();
        @Nullable String keyId = signingKey.getExternalId();

        if (keyId == null || keyId.isBlank())
        {
            _logger.error("The server provided no key ID for the ID-JAG signing key");
            throw _exceptionFactory.internalServerException(ErrorCode.CONFIGURATION_ERROR,
                    "Invalid ID-JAG configuration");
        }

        try
        {
            return new IdJagSigner(signingKey.getPrivateKey(), keyId, _config.getSigningAlgorithm(),
                    Clock.systemUTC());
        }
        catch (IllegalArgumentException e)
        {
            _logger.error("Invalid ID-JAG signing configuration: {}", e.getMessage());
            throw _exceptionFactory.internalServerException(ErrorCode.CONFIGURATION_ERROR,
                    "Invalid ID-JAG configuration");
        }
    }

    // ------------------------------------------------------------------ request helpers

    // Request values are not trusted: keep them from forging log lines or flooding the log.
    private static String forLog(@Nullable Collection<String> values)
    {
        if (values == null || values.isEmpty())
        {
            return "-";
        }

        String joined = String.join(",", values).replaceAll("[\\p{Cntrl}\\s]", "_");
        return joined.length() > 200 ? joined.substring(0, 200) + "..." : joined;
    }

    private static boolean isPresent(Request request, String name)
    {
        Collection<String> values = request.getFormParameterValues(name);
        return values != null && values.stream().anyMatch(value -> value != null && !value.isEmpty());
    }

    private static @Nullable String singleParameter(Request request, String name)
    {
        Collection<String> values = request.getFormParameterValues(name);

        if (values == null || values.isEmpty())
        {
            return null;
        }

        if (values.size() > 1)
        {
            throw IdJagException.invalidRequest("The " + name + " parameter must not be repeated");
        }

        return values.iterator().next();
    }

    private static @Nullable String dpopJwkThumbprintOf(@Nullable DPoPProof proof)
    {
        return proof == null ? null : proof.getJwkThumbprint();
    }

    // RFC 8705 section 3.1: base64url-encoded SHA-256 of the DER encoded certificate.
    private static @Nullable String certificateThumbprintOf(Request request)
    {
        X509Certificate[] certificates = request.getClientCertificates();

        if (certificates == null || certificates.length == 0)
        {
            return null;
        }

        try
        {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificates[0].getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        }
        catch (NoSuchAlgorithmException | CertificateEncodingException e)
        {
            _logger.warn("Could not compute the client certificate thumbprint", e);
            return null;
        }
    }
}
