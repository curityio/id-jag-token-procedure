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

import org.jose4j.json.JsonUtil;
import org.jose4j.lang.JoseException;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A minimal OAuth client for the integration tests. Logs users in through the authorization code flow with the
 * username authenticator, which asks for a username only, and sends token endpoint requests.
 */
final class OAuthTestClient
{
    static final String ISSUER = CurityContainer.CONFIGURED_BASE_URL + "/oauth/v2/oauth-anonymous";
    static final String TOKEN_ENDPOINT_PATH = "/oauth/v2/oauth-token";

    private static final Pattern FORM = Pattern.compile("<form[^>]*action=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern INPUT = Pattern.compile("<input[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTRIBUTE = Pattern.compile("(name|value|type)=\"([^\"]*)\"",
            Pattern.CASE_INSENSITIVE);

    record Response(int status, Map<String, Object> body, java.net.http.HttpHeaders headers)
    {
        String header(String name)
        {
            return headers.firstValue(name).orElse(null);
        }

        String string(String name)
        {
            return body.get(name) instanceof String value ? value : null;
        }

        String error()
        {
            return string("error");
        }
    }

    record Tokens(String accessToken, String refreshToken, String idToken)
    {
    }

    /** Creates the DPoP proof for a token endpoint request, with the nonce the server asked for, or null. */
    @FunctionalInterface
    interface DPoPProofs
    {
        String proof(String nonce) throws Exception;
    }

    private final String _baseUrl;

    OAuthTestClient(String baseUrl)
    {
        _baseUrl = baseUrl;
    }

    String baseUrl()
    {
        return _baseUrl;
    }

    /**
     * Runs the authorization code flow for the user and redeems the code.
     */
    Tokens login(String clientId, String secret, String redirectUri, String username, String scope)
            throws Exception
    {
        return login(clientId, secret, redirectUri, username, scope, null);
    }

    /**
     * Runs the authorization code flow for the user and redeems the code with a DPoP proof, when proofs are given.
     */
    Tokens login(String clientId, String secret, String redirectUri, String username, String scope,
                 DPoPProofs proofs) throws Exception
    {
        HttpClient browser = HttpClient.newBuilder()
                .cookieHandler(new CookieManager())
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        String next = _baseUrl + "/oauth/v2/oauth-authorize?" + form(Map.of(
                "client_id", List.of(clientId),
                "response_type", List.of("code"),
                "scope", List.of(scope),
                "redirect_uri", List.of(redirectUri),
                "state", List.of("test-state")));

        HttpResponse<String> response = browser.send(HttpRequest.newBuilder(URI.create(next)).GET().build(),
                HttpResponse.BodyHandlers.ofString());

        for (int step = 0; step < 15; step++)
        {
            if (response.statusCode() / 100 == 3)
            {
                String location = response.headers().firstValue("Location").orElseThrow();

                if (location.startsWith(redirectUri))
                {
                    return redeemCode(clientId, secret, redirectUri, queryParameter(location, "code"), proofs);
                }

                response = browser.send(HttpRequest.newBuilder(resolve(location)).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                continue;
            }

            Matcher formMatcher = FORM.matcher(response.body());

            if (response.statusCode() != 200 || !formMatcher.find())
            {
                throw new IllegalStateException("Unexpected login response " + response.statusCode() + ": "
                        + response.body());
            }

            Map<String, List<String>> fields = new LinkedHashMap<>();
            Matcher inputs = INPUT.matcher(response.body());

            while (inputs.find())
            {
                Map<String, String> attributes = new LinkedHashMap<>();
                Matcher attribute = ATTRIBUTE.matcher(inputs.group());

                while (attribute.find())
                {
                    attributes.put(attribute.group(1).toLowerCase(), attribute.group(2));
                }

                String name = attributes.get("name");

                if (name != null)
                {
                    fields.put(name, List.of("username".equals(name)
                            ? username
                            : unescape(attributes.getOrDefault("value", ""))));
                }
            }

            response = browser.send(HttpRequest.newBuilder(resolve(unescape(formMatcher.group(1))))
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .POST(HttpRequest.BodyPublishers.ofString(form(fields)))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        throw new IllegalStateException("The login did not complete");
    }

    private Tokens redeemCode(String clientId, String secret, String redirectUri, String code, DPoPProofs proofs)
            throws Exception
    {
        Map<String, List<String>> request = Map.of(
                "grant_type", List.of("authorization_code"),
                "code", List.of(code),
                "redirect_uri", List.of(redirectUri));

        Response response = token(clientId, secret, request,
                proofs == null ? Map.of() : Map.of("DPoP", proofs.proof(null)));

        // RFC 9449 section 8: the server may require a nonce, which the client includes in a new proof.
        if (proofs != null && "use_dpop_nonce".equals(response.error()))
        {
            response = token(clientId, secret, request, Map.of("DPoP", proofs.proof(response.header("DPoP-Nonce"))));
        }

        if (response.status() != 200)
        {
            throw new IllegalStateException("Code redemption failed: " + response.body());
        }

        return new Tokens(response.string("access_token"), response.string("refresh_token"),
                response.string("id_token"));
    }

    /**
     * Sends a token endpoint request with HTTP basic client authentication.
     */
    Response token(String clientId, String secret, Map<String, List<String>> parameters, Map<String, String> headers)
            throws IOException, InterruptedException
    {
        return post(TOKEN_ENDPOINT_PATH, clientId, secret, parameters, headers);
    }

    /**
     * Introspects a token (RFC 7662) as the given client.
     */
    Response introspect(String clientId, String secret, String token) throws IOException, InterruptedException
    {
        return post("/oauth/v2/oauth-introspect", clientId, secret, Map.of("token", List.of(token)), Map.of());
    }

    /**
     * Revokes a token (RFC 7009) as the given client.
     */
    Response revoke(String clientId, String secret, String token, String tokenTypeHint)
            throws IOException, InterruptedException
    {
        return post("/oauth/v2/oauth-revoke", clientId, secret,
                Map.of("token", List.of(token), "token_type_hint", List.of(tokenTypeHint)), Map.of());
    }

    private Response post(String path, String clientId, String secret, Map<String, List<String>> parameters,
                          Map<String, String> headers) throws IOException, InterruptedException
    {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(_baseUrl + path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(form(parameters)));

        if (clientId != null)
        {
            String credentials = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":"
                    + URLEncoder.encode(secret, StandardCharsets.UTF_8);
            request.header("Authorization", "Basic "
                    + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
        }

        headers.forEach(request::header);

        return send(request.build());
    }

    String jwks() throws IOException, InterruptedException
    {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(_baseUrl + "/oauth/v2/oauth-anonymous/jwks")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        return response.body();
    }

    private static Response send(HttpRequest request) throws IOException, InterruptedException
    {
        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        try
        {
            Map<String, Object> body = response.body().isBlank() ? Map.of() : JsonUtil.parseJson(response.body());
            return new Response(response.statusCode(), body, response.headers());
        }
        catch (JoseException e)
        {
            throw new IllegalStateException("Not JSON (" + response.statusCode() + "): " + response.body(), e);
        }
    }

    /** URLs from the server name the configured base URL, which is mapped to another port on the host. */
    private URI resolve(String location)
    {
        if (location.startsWith(CurityContainer.CONFIGURED_BASE_URL))
        {
            return URI.create(_baseUrl + location.substring(CurityContainer.CONFIGURED_BASE_URL.length()));
        }

        return location.startsWith("/") ? URI.create(_baseUrl + location) : URI.create(location);
    }

    static String form(Map<String, List<String>> parameters)
    {
        List<String> pairs = new ArrayList<>();

        parameters.forEach((name, values) -> values.forEach(value -> pairs.add(
                URLEncoder.encode(name, StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(value, StandardCharsets.UTF_8))));

        return String.join("&", pairs);
    }

    private static String queryParameter(String url, String name)
    {
        String query = URI.create(url).getRawQuery();

        for (String pair : query.split("&"))
        {
            int separator = pair.indexOf('=');

            if (separator > 0 && pair.substring(0, separator).equals(name))
            {
                return URLDecoder.decode(pair.substring(separator + 1), StandardCharsets.UTF_8);
            }
        }

        throw new IllegalStateException("No " + name + " in " + url);
    }

    private static String unescape(String html)
    {
        return html.replace("&amp;", "&").replace("&quot;", "\"").replace("&#x3D;", "=").replace("&#61;", "=");
    }
}
