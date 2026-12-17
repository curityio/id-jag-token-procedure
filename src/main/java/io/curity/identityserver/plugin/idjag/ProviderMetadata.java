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

import org.jose4j.json.JsonUtil;
import org.jose4j.jwk.JsonWebKey;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.lang.JoseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * The OpenID Provider metadata and JWKS of this server, cached per metadata URL.
 *
 * <p>Procedure instances are short-lived, so the cache is shared across them. A failed refresh keeps serving the
 * last good copy for at most {@link #MAX_STALE} and is not repeated right away, so that an unavailable endpoint
 * does not turn every token request into a blocking HTTP call.
 *
 * <p>The document is only used when its issuer matches the URL it was fetched from (RFC 8414 section 3.3) and its
 * endpoints have the same origin as the issuer. The introspection client secret is sent to one of those endpoints.
 */
public final class ProviderMetadata
{
    static final Duration MIN_REFRESH_INTERVAL = Duration.ofSeconds(30);

    // Without a cached copy every request fails until a fetch succeeds, so the next attempt comes sooner.
    static final Duration COLD_RETRY_INTERVAL = Duration.ofSeconds(5);

    // How long past its normal lifetime a cached copy is used while fetching fails. Bounded so that a key that was
    // removed from the JWKS does not stay trusted indefinitely.
    static final Duration MAX_STALE = Duration.ofHours(1);

    private static final Logger _logger = LoggerFactory.getLogger(ProviderMetadata.class);
    private static final ConcurrentMap<String, ProviderMetadata> _instances = new ConcurrentHashMap<>();

    /**
     * Fetches a JSON document. Implemented with the SDK HttpClient so that the configured truststore applies.
     */
    @FunctionalInterface
    public interface Fetcher
    {
        String fetch(String url) throws IOException;
    }

    public record Snapshot(String issuer,
                           String jwksUri,
                           @Nullable String introspectionEndpoint,
                           boolean pairwiseRequired,
                           JsonWebKeySet jwks)
    {
        /**
         * The kid under which a public key is published, or null when it is not published with a kid. A resource
         * authorization server selects the verification key by kid, so an ID-JAG must only be signed with a key
         * that has one.
         */
        public @Nullable String keyIdOf(PublicKey publicKey)
        {
            for (JsonWebKey jwk : jwks.getJsonWebKeys())
            {
                if (jwk instanceof PublicJsonWebKey published
                        && publicKey.equals(published.getPublicKey())
                        && jwk.getKeyId() != null
                        && !jwk.getKeyId().isBlank())
                {
                    return jwk.getKeyId();
                }
            }

            return null;
        }
    }

    private final String _metadataUrl;
    private final Clock _clock;

    private @Nullable Snapshot _snapshot;
    private Instant _fetchedAt = Instant.MIN;
    private Instant _nextAttempt = Instant.MIN;
    private Duration _maxAge = Duration.ZERO;

    ProviderMetadata(String metadataUrl, Clock clock)
    {
        _metadataUrl = metadataUrl;
        _clock = clock;
    }

    public static ProviderMetadata forUrl(String metadataUrl)
    {
        return _instances.computeIfAbsent(metadataUrl, url -> new ProviderMetadata(url, Clock.systemUTC()));
    }

    /**
     * Returns the cached metadata, fetching it when it is older than {@code maxAge}.
     */
    public synchronized Snapshot get(Fetcher fetcher, Duration maxAge) throws IOException
    {
        Instant now = _clock.instant();
        _maxAge = maxAge;

        if (_snapshot != null && now.isBefore(_fetchedAt.plus(maxAge)))
        {
            return _snapshot;
        }

        return load(fetcher, now);
    }

    /**
     * Fetches the metadata again unless that was done less than {@link #MIN_REFRESH_INTERVAL} ago. Used when a key
     * is not found in the cached JWKS, which is what happens right after a key rotation.
     */
    public synchronized Snapshot refresh(Fetcher fetcher) throws IOException
    {
        Instant now = _clock.instant();

        if (_snapshot != null && now.isBefore(_fetchedAt.plus(MIN_REFRESH_INTERVAL)))
        {
            return _snapshot;
        }

        return load(fetcher, now);
    }

    private Snapshot load(Fetcher fetcher, Instant now) throws IOException
    {
        if (now.isBefore(_nextAttempt))
        {
            if (_snapshot != null)
            {
                return _snapshot;
            }

            throw new IOException("The metadata at " + _metadataUrl + " could not be loaded, next attempt at "
                    + _nextAttempt);
        }

        try
        {
            _snapshot = fetch(fetcher);
            _fetchedAt = now;
            return _snapshot;
        }
        catch (IOException | RuntimeException e)
        {
            if (_snapshot != null && now.isBefore(_fetchedAt.plus(_maxAge).plus(MAX_STALE)))
            {
                _nextAttempt = now.plus(MIN_REFRESH_INTERVAL);
                _logger.warn("Could not refresh the metadata from {}, keeping the cached copy: {}",
                        _metadataUrl, e.getMessage());
                return _snapshot;
            }

            _snapshot = null;
            _nextAttempt = now.plus(COLD_RETRY_INTERVAL);

            throw e instanceof IOException io ? io : new IOException(e.getMessage(), e);
        }
    }

    private Snapshot fetch(Fetcher fetcher) throws IOException
    {
        Map<String, Object> metadata = parseObject(fetcher.fetch(_metadataUrl), _metadataUrl);

        String issuer = requiredString(metadata, "issuer");
        String jwksUri = requiredString(metadata, "jwks_uri");
        @Nullable String introspectionEndpoint = metadata.get("introspection_endpoint") instanceof String s
                ? s : null;

        if (!isMetadataUrlOf(issuer, _metadataUrl))
        {
            throw new IOException("The issuer " + issuer + " does not match the metadata URL " + _metadataUrl);
        }

        if (!isSameOrigin(issuer, jwksUri))
        {
            throw new IOException("The jwks_uri " + jwksUri + " is not at the issuer " + issuer);
        }

        if (introspectionEndpoint != null && !isSameOrigin(issuer, introspectionEndpoint))
        {
            throw new IOException("The introspection_endpoint " + introspectionEndpoint
                    + " is not at the issuer " + issuer);
        }

        JsonWebKeySet jwks;

        try
        {
            jwks = new JsonWebKeySet(fetcher.fetch(jwksUri));
        }
        catch (JoseException e)
        {
            throw new IOException("Could not parse the JWKS at " + jwksUri, e);
        }

        _logger.debug("Loaded metadata of {} with {} keys", issuer, jwks.getJsonWebKeys().size());

        // The token profile requires pairwise subject identifiers when it no longer lists the public type.
        boolean pairwiseRequired = metadata.get("subject_types_supported") instanceof List<?> types
                && types.contains("pairwise") && !types.contains("public");

        return new Snapshot(issuer, jwksUri, introspectionEndpoint, pairwiseRequired, jwks);
    }

    private String requiredString(Map<String, Object> metadata, String name) throws IOException
    {
        if (metadata.get(name) instanceof String value && !value.isBlank())
        {
            return value;
        }

        throw new IOException("The metadata at " + _metadataUrl + " has no " + name);
    }

    /**
     * Whether a metadata URL is the one that belongs to an issuer: the OpenID Connect Discovery form
     * ({issuer}/.well-known/openid-configuration) or the RFC 8414 form, where the well-known segment comes before
     * the path of the issuer.
     */
    static boolean isMetadataUrlOf(String issuer, String metadataUrl)
    {
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;

        if (metadataUrl.equals(base + "/.well-known/openid-configuration"))
        {
            return true;
        }

        try
        {
            URI uri = new URI(base);

            if (uri.getScheme() == null || uri.getRawAuthority() == null
                    || uri.getRawQuery() != null || uri.getRawFragment() != null)
            {
                return false;
            }

            String origin = uri.getScheme() + "://" + uri.getRawAuthority();
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();

            return metadataUrl.equals(origin + "/.well-known/oauth-authorization-server" + path)
                    || metadataUrl.equals(origin + "/.well-known/openid-configuration" + path);
        }
        catch (URISyntaxException e)
        {
            return false;
        }
    }

    static boolean isSameOrigin(String first, String second)
    {
        try
        {
            URI a = new URI(first);
            URI b = new URI(second);

            return a.getScheme() != null && a.getHost() != null
                    && a.getScheme().equalsIgnoreCase(b.getScheme())
                    && a.getHost().equalsIgnoreCase(b.getHost())
                    && portOf(a) == portOf(b);
        }
        catch (URISyntaxException e)
        {
            return false;
        }
    }

    private static int portOf(URI uri)
    {
        if (uri.getPort() != -1)
        {
            return uri.getPort();
        }

        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    static Map<String, Object> parseObject(String json, String source) throws IOException
    {
        try
        {
            return JsonUtil.parseJson(json);
        }
        catch (JoseException | RuntimeException e)
        {
            throw new IOException("Could not parse the JSON from " + source, e);
        }
    }
}
