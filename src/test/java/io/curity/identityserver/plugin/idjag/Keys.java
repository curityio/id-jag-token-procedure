package io.curity.identityserver.plugin.idjag;

import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.jwk.RsaJsonWebKey;
import org.jose4j.jwk.RsaJwkGenerator;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.lang.JoseException;

import java.util.Map;
import java.util.function.Consumer;

final class Keys
{
    static final String ISSUER = "https://idp.example.com/oauth/v2/oauth-anonymous";

    private Keys()
    {
    }

    static RsaJsonWebKey rsa(String kid)
    {
        try
        {
            RsaJsonWebKey key = RsaJwkGenerator.generateJwk(2048);
            key.setKeyId(kid);
            return key;
        }
        catch (JoseException e)
        {
            throw new IllegalStateException(e);
        }
    }

    static ProviderMetadata.Snapshot snapshot(PublicJsonWebKey... keys)
    {
        JsonWebKeySet jwks = new JsonWebKeySet();

        for (PublicJsonWebKey key : keys)
        {
            try
            {
                jwks.addJsonWebKey(PublicJsonWebKey.Factory.newPublicJwk(key.getPublicKey()));
                jwks.getJsonWebKeys().getLast().setKeyId(key.getKeyId());
            }
            catch (JoseException e)
            {
                throw new IllegalStateException(e);
            }
        }

        return new ProviderMetadata.Snapshot(ISSUER, ISSUER + "/jwks", ISSUER + "/introspect", false, jwks);
    }

    static String sign(PublicJsonWebKey key, Map<String, String> headers, Consumer<JwtClaims> claims)
    {
        JwtClaims jwtClaims = new JwtClaims();
        claims.accept(jwtClaims);

        JsonWebSignature jws = new JsonWebSignature();
        jws.setPayload(jwtClaims.toJson());
        jws.setKey(key.getPrivateKey());
        jws.setKeyIdHeaderValue(key.getKeyId());
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
        headers.forEach(jws::setHeader);

        try
        {
            return jws.getCompactSerialization();
        }
        catch (JoseException e)
        {
            throw new IllegalStateException(e);
        }
    }
}
