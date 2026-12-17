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
import se.curity.identityserver.sdk.http.HttpRequest;
import se.curity.identityserver.sdk.http.HttpResponse;
import se.curity.identityserver.sdk.oauth.OAuthClient;
import se.curity.identityserver.sdk.procedure.token.OAuthTokenExchangeTokenProcedure;
import se.curity.identityserver.sdk.procedure.token.context.OAuthTokenExchangeUnInitializedTokenProcedurePluginContext;
import se.curity.identityserver.sdk.service.ExceptionFactory;
import se.curity.identityserver.sdk.service.HttpClient;
import se.curity.identityserver.sdk.service.crypto.AsymmetricSigningCryptoStore;
import se.curity.identityserver.sdk.web.Request;
import se.curity.identityserver.sdk.web.ResponseModel;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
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
 * <p>Accepted subject tokens are ID tokens issued by this server to the requesting client and, when an
 * introspection client is configured, refresh tokens issued by this server to the requesting client. Access tokens
 * are never accepted, as the draft requires.
 */
public final class IdJagTokenExchangeTokenProcedure implements OAuthTokenExchangeTokenProcedure
{
    public static final String ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
    public static final String ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
    public static final String REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";

    private static final Logger _logger = LoggerFactory.getLogger(IdJagTokenExchangeTokenProcedure.class);

    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);
    private static final long MAX_RESPONSE_SIZE = 1024 * 1024;

    private final IdJagTokenProcedureConfig _config;
    private final ExceptionFactory _exceptionFactory;
    private final HttpClient _httpClient;
    private final ProviderMetadata _metadata;

    public IdJagTokenExchangeTokenProcedure(IdJagTokenProcedureConfig config)
    {
        _config = config;
        _exceptionFactory = config.getExceptionFactory();
        _httpClient = config.getHttpClient();
        _metadata = ProviderMetadata.forUrl(config.getMetadataUrl());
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

        requireSecureMetadataUrl();

        GrantPolicy.Grant grant = new GrantPolicy(_config.getResourceAuthorizationServers()).evaluate(
                request.getFormParameterValues("audience"),
                request.getFormParameterValues("resource"),
                singleParameter(request, "scope"),
                client.getId());

        @Nullable String dpopJwkThumbprint = dpopJwkThumbprintOf(context.getDPoPProof());

        try
        {
            SubjectInfo subject = validateSubjectToken(context, client.getId(), dpopJwkThumbprint);
            ProviderMetadata.Snapshot metadata = _metadata.get(this::get, metadataCacheTime());

            requirePublicSubjects(metadata);

            IdJagSigner.SignedIdJag idJag = signer(metadata).sign(
                    metadata.issuer(),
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
        catch (IOException e)
        {
            _logger.error("Could not issue an ID-JAG: {}", e.getMessage(), e);
            throw _exceptionFactory.internalServerException(ErrorCode.EXTERNAL_SERVICE_ERROR,
                    "Could not issue the ID-JAG");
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
                                             @Nullable String dpopJwkThumbprint) throws IOException
    {
        @Nullable String subjectToken = context.getSubjectTokenValue();
        @Nullable String subjectTokenType = context.getSubjectTokenType();

        if (subjectToken == null || subjectToken.isBlank() || subjectTokenType == null)
        {
            throw IdJagException.invalidRequest("subject_token and subject_token_type are required");
        }

        return switch (subjectTokenType)
        {
            case ID_TOKEN_TYPE -> new IdTokenValidator(_config.getClockSkew(), _config.getRequireIdTokenPurpose())
                    .validate(subjectToken, clientId, new IdTokenValidator.KeySource()
                    {
                        @Override
                        public ProviderMetadata.Snapshot current() throws IOException
                        {
                            return _metadata.get(IdJagTokenExchangeTokenProcedure.this::get, metadataCacheTime());
                        }

                        @Override
                        public ProviderMetadata.Snapshot refreshed() throws IOException
                        {
                            return _metadata.refresh(IdJagTokenExchangeTokenProcedure.this::get);
                        }
                    });

            case REFRESH_TOKEN_TYPE -> validateRefreshToken(context, subjectToken, clientId, dpopJwkThumbprint);

            default -> throw IdJagException.invalidRequest("Unsupported subject_token_type");
        };
    }

    private SubjectInfo validateRefreshToken(OAuthTokenExchangeUnInitializedTokenProcedurePluginContext context,
                                             String refreshToken,
                                             String clientId,
                                             @Nullable String dpopJwkThumbprint) throws IOException
    {
        var introspection = _config.getRefreshTokenIntrospection().orElseThrow(
                () -> IdJagException.invalidRequest("Unsupported subject_token_type"));

        @Nullable String introspectionEndpoint = _metadata.get(this::get, metadataCacheTime())
                .introspectionEndpoint();

        if (introspectionEndpoint == null)
        {
            throw new IOException("The metadata has no introspection_endpoint, so refresh tokens cannot be validated");
        }

        var proof = new RefreshTokenValidator.Proof(dpopJwkThumbprint,
                certificateThumbprintOf(context.getRequest()));

        return new RefreshTokenValidator(introspection.getClientId(), introspection.getClientSecret(), this::post)
                .validate(refreshToken, clientId, proof, introspectionEndpoint);
    }

    private IdJagSigner signer(ProviderMetadata.Snapshot metadata) throws IOException
    {
        AsymmetricSigningCryptoStore signingKey = _config.getSigningKey();
        PublicKey publicKey = signingKey.getCertificates().getFirst().getPublicKey();

        @Nullable String keyId = metadata.keyIdOf(publicKey);

        if (keyId == null)
        {
            keyId = _metadata.refresh(this::get).keyIdOf(publicKey);
        }

        if (keyId == null)
        {
            _logger.error("The ID-JAG signing key is not published with a kid at {}", metadata.jwksUri());
            throw _exceptionFactory.internalServerException(ErrorCode.CONFIGURATION_ERROR,
                    "The ID-JAG signing key is not published");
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
                    "Invalid ID-JAG signing configuration");
        }
    }

    // The JWKS and the introspection endpoint have the origin of the issuer, which has the origin of this URL.
    private void requireSecureMetadataUrl()
    {
        if (!_config.getAllowHttp() && !_config.getMetadataUrl().regionMatches(true, 0, "https://", 0, 8))
        {
            _logger.error("The metadata-url {} does not use HTTPS and allow-http is not enabled",
                    _config.getMetadataUrl());
            throw _exceptionFactory.internalServerException(ErrorCode.CONFIGURATION_ERROR,
                    "Invalid ID-JAG configuration");
        }
    }

    // Section 5.2: the sub of an ID-JAG must be the one the resource authorization server gets for the user, the
    // same whichever client asks. A pairwise sub is specific to the client and cannot be turned back into the
    // user ID, and a plugin cannot read which clients use them. A profile that requires them for every client is
    // the one case that shows, in the metadata.
    private void requirePublicSubjects(ProviderMetadata.Snapshot metadata)
    {
        if (metadata.pairwiseRequired())
        {
            _logger.error("ID-JAGs cannot be issued: the token profile requires pairwise subject identifiers, "
                    + "which this plugin does not support");
            throw _exceptionFactory.internalServerException(ErrorCode.CONFIGURATION_ERROR,
                    "Invalid ID-JAG configuration");
        }
    }

    private Duration metadataCacheTime()
    {
        return Duration.ofSeconds(_config.getMetadataCacheTime());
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

    // ------------------------------------------------------------------ HTTP

    private String get(String url) throws IOException
    {
        return send(_httpClient.request(URI.create(url))
                .accept("application/json")
                .timeout(HTTP_TIMEOUT)
                .maxResponseSize(MAX_RESPONSE_SIZE)
                .get(), url);
    }

    private String post(String url, String form, String clientId, String clientSecret) throws IOException
    {
        // RFC 6749 section 2.3.1: the client ID and secret are form-encoded before basic authentication.
        String credentials = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":"
                + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);

        return send(_httpClient.request(URI.create(url))
                .accept("application/json")
                .contentType("application/x-www-form-urlencoded")
                .header("Authorization", "Basic "
                        + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)))
                .timeout(HTTP_TIMEOUT)
                .maxResponseSize(MAX_RESPONSE_SIZE)
                .body(HttpRequest.fromString(form, StandardCharsets.UTF_8))
                .post(), url);
    }

    private static String send(HttpRequest request, String url) throws IOException
    {
        HttpResponse response;

        try
        {
            response = request.response();
        }
        catch (RuntimeException e)
        {
            throw new IOException("Request to " + url + " failed: " + e.getMessage(), e);
        }

        if (response.statusCode() != 200)
        {
            throw new IOException("HTTP " + response.statusCode() + " from " + url);
        }

        return response.body(HttpResponse.asString());
    }
}
