package io.curity.identityserver.plugin.idjag;

import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.jwk.RsaJsonWebKey;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ProviderMetadataTest
{
    private static final String METADATA_URL = Keys.ISSUER + "/.well-known/openid-configuration";
    private static final Duration TTL = Duration.ofMinutes(5);

    private final MutableClock _clock = new MutableClock();
    private final ProviderMetadata _metadata = new ProviderMetadata(METADATA_URL, _clock);
    private final RsaJsonWebKey _key = Keys.rsa("key-1");
    private final AtomicInteger _fetches = new AtomicInteger();
    private boolean _failing;

    private final ProviderMetadata.Fetcher _fetcher = url -> {
        _fetches.incrementAndGet();

        if (_failing)
        {
            throw new IOException("unavailable");
        }

        if (url.equals(METADATA_URL))
        {
            return """
                    {"issuer":"%s","jwks_uri":"https://idp.example.com/jwks",
                     "introspection_endpoint":"https://idp.example.com/introspect"}""".formatted(Keys.ISSUER);
        }

        try
        {
            return new JsonWebKeySet(PublicJsonWebKey.Factory.newPublicJwk(_key.getPublicKey())).toJson();
        }
        catch (org.jose4j.lang.JoseException e)
        {
            throw new IOException(e);
        }
    };

    @Test
    void parsesMetadataAndJwks() throws IOException
    {
        ProviderMetadata.Snapshot snapshot = _metadata.get(_fetcher, TTL);

        assertEquals(Keys.ISSUER, snapshot.issuer());
        assertEquals("https://idp.example.com/introspect", snapshot.introspectionEndpoint());
        assertEquals(1, snapshot.jwks().getJsonWebKeys().size());
    }

    @Test
    void cachesUntilMaxAge() throws IOException
    {
        ProviderMetadata.Snapshot first = _metadata.get(_fetcher, TTL);
        _clock.advance(TTL.minusSeconds(1));
        assertSame(first, _metadata.get(_fetcher, TTL));
        assertEquals(2, _fetches.get());

        _clock.advance(Duration.ofSeconds(1));
        _metadata.get(_fetcher, TTL);
        assertEquals(4, _fetches.get());
    }

    @Test
    void rateLimitsForcedRefresh() throws IOException
    {
        _metadata.get(_fetcher, TTL);
        _metadata.refresh(_fetcher);
        assertEquals(2, _fetches.get());

        _clock.advance(ProviderMetadata.MIN_REFRESH_INTERVAL);
        _metadata.refresh(_fetcher);
        assertEquals(4, _fetches.get());
    }

    @Test
    void servesStaleCopyWhenRefreshFails() throws IOException
    {
        ProviderMetadata.Snapshot first = _metadata.get(_fetcher, TTL);

        _failing = true;
        _clock.advance(TTL);
        assertSame(first, _metadata.get(_fetcher, TTL));

        // No new attempt until the back-off has passed.
        int fetches = _fetches.get();
        assertSame(first, _metadata.get(_fetcher, TTL));
        assertEquals(fetches, _fetches.get());
    }

    @Test
    void failsWithoutCachedCopy()
    {
        _failing = true;
        assertThrows(IOException.class, () -> _metadata.get(_fetcher, TTL));
    }

    @Test
    void rejectsMetadataWithoutJwksUri()
    {
        ProviderMetadata.Fetcher fetcher = url -> "{\"issuer\":\"x\"}";
        assertThrows(IOException.class, () -> _metadata.get(fetcher, TTL));
    }

    @Test
    void findsKeyIdOfPublishedKey() throws IOException
    {
        ProviderMetadata.Snapshot snapshot = _metadata.get(_fetcher, TTL);

        // The fetched JWKS has no kid, so the key cannot be used to sign.
        assertNull(snapshot.keyIdOf(_key.getPublicKey()));
        assertEquals("key-1", Keys.snapshot(_key).keyIdOf(_key.getPublicKey()));
        assertNull(Keys.snapshot(_key).keyIdOf(Keys.rsa("other").getPublicKey()));
    }

    @Test
    void rejectsIssuerThatDoesNotMatchTheMetadataUrl()
    {
        assertThrows(IOException.class, () -> _metadata.get(metadata("https://idp.example.com/other",
                "https://idp.example.com/jwks", "https://idp.example.com/introspect"), TTL));
    }

    @Test
    void rejectsEndpointsAtAnotherOrigin()
    {
        assertThrows(IOException.class, () -> _metadata.get(metadata(Keys.ISSUER,
                "https://evil.example.com/jwks", "https://idp.example.com/introspect"), TTL));
        _clock.advance(ProviderMetadata.COLD_RETRY_INTERVAL);
        assertThrows(IOException.class, () -> _metadata.get(metadata(Keys.ISSUER,
                "https://idp.example.com/jwks", "https://evil.example.com/introspect"), TTL));
        _clock.advance(ProviderMetadata.COLD_RETRY_INTERVAL);
        assertThrows(IOException.class, () -> _metadata.get(metadata(Keys.ISSUER,
                "http://idp.example.com/jwks", "https://idp.example.com/introspect"), TTL));
        _clock.advance(ProviderMetadata.COLD_RETRY_INTERVAL);
        assertThrows(IOException.class, () -> _metadata.get(metadata(Keys.ISSUER,
                "https://idp.example.com:8443/jwks", "https://idp.example.com/introspect"), TTL));
    }

    @Test
    void keepsCachedCopyWhenRefreshedMetadataIsInvalid() throws IOException
    {
        ProviderMetadata.Snapshot first = _metadata.get(_fetcher, TTL);

        _clock.advance(TTL);
        assertSame(first, _metadata.get(metadata(Keys.ISSUER,
                "https://evil.example.com/jwks", "https://evil.example.com/introspect"), TTL));
    }

    @Test
    void detectsThatPairwiseSubjectsAreRequired() throws IOException
    {
        assertFalse(_metadata.get(_fetcher, TTL).pairwiseRequired());

        for (var expectation : java.util.Map.of(
                "[\"public\",\"pairwise\"]", false, "[\"pairwise\"]", true, "[\"public\"]", false).entrySet())
        {
            ProviderMetadata metadata = new ProviderMetadata(METADATA_URL, _clock);
            ProviderMetadata.Fetcher fetcher = url -> url.equals(METADATA_URL)
                    ? "{\"issuer\":\"%s\",\"jwks_uri\":\"https://idp.example.com/jwks\",\"subject_types_supported\":%s}"
                            .formatted(Keys.ISSUER, expectation.getKey())
                    : _fetcher.fetch(url);

            assertEquals(expectation.getValue(), metadata.get(fetcher, TTL).pairwiseRequired(), expectation.getKey());
        }
    }

    @Test
    void recognizesMetadataUrlForms()
    {
        String issuer = "https://idp.example.com/oauth/v2/oauth-anonymous";

        assertTrue(ProviderMetadata.isMetadataUrlOf(issuer, issuer + "/.well-known/openid-configuration"));
        assertTrue(ProviderMetadata.isMetadataUrlOf(issuer + "/", issuer + "/.well-known/openid-configuration"));
        assertTrue(ProviderMetadata.isMetadataUrlOf(issuer,
                "https://idp.example.com/.well-known/oauth-authorization-server/oauth/v2/oauth-anonymous"));
        assertTrue(ProviderMetadata.isMetadataUrlOf("https://idp.example.com",
                "https://idp.example.com/.well-known/oauth-authorization-server"));

        assertFalse(ProviderMetadata.isMetadataUrlOf(issuer,
                "https://evil.example.com/oauth/v2/oauth-anonymous/.well-known/openid-configuration"));
        assertFalse(ProviderMetadata.isMetadataUrlOf(issuer,
                "http://idp.example.com/oauth/v2/oauth-anonymous/.well-known/openid-configuration"));
        assertFalse(ProviderMetadata.isMetadataUrlOf(issuer,
                "https://idp.example.com/.well-known/openid-configuration"));
    }

    @Test
    void failsFastWhileThereIsNoCopyAndTheLastAttemptFailed()
    {
        _failing = true;
        assertThrows(IOException.class, () -> _metadata.get(_fetcher, TTL));
        int fetches = _fetches.get();

        assertThrows(IOException.class, () -> _metadata.get(_fetcher, TTL));
        assertThrows(IOException.class, () -> _metadata.refresh(_fetcher));
        assertEquals(fetches, _fetches.get());

        _failing = false;
        _clock.advance(ProviderMetadata.COLD_RETRY_INTERVAL);
        assertDoesNotThrow(() -> _metadata.get(_fetcher, TTL));
    }

    @Test
    void dropsStaleCopyWhenRefreshKeepsFailing() throws IOException
    {
        ProviderMetadata.Snapshot first = _metadata.get(_fetcher, TTL);
        _failing = true;

        _clock.advance(TTL.plus(ProviderMetadata.MAX_STALE).minusSeconds(1));
        assertSame(first, _metadata.get(_fetcher, TTL));

        _clock.advance(ProviderMetadata.MIN_REFRESH_INTERVAL);
        assertThrows(IOException.class, () -> _metadata.get(_fetcher, TTL));
    }

    private ProviderMetadata.Fetcher metadata(String issuer, String jwksUri, String introspectionEndpoint)
    {
        return url -> url.equals(METADATA_URL)
                ? """
                  {"issuer":"%s","jwks_uri":"%s","introspection_endpoint":"%s"}"""
                        .formatted(issuer, jwksUri, introspectionEndpoint)
                : _fetcher.fetch(url);
    }

    private static final class MutableClock extends Clock
    {
        private Instant _now = Instant.parse("2026-12-10T12:00:00Z");

        void advance(Duration duration)
        {
            _now = _now.plus(duration);
        }

        @Override
        public ZoneId getZone()
        {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone)
        {
            return this;
        }

        @Override
        public Instant instant()
        {
            return _now;
        }
    }
}
