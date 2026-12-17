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

import org.jose4j.jws.AlgorithmIdentifiers;

import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;

/**
 * JWS algorithms an ID-JAG can be signed with.
 */
public enum SigningAlgorithm
{
    RS256(AlgorithmIdentifiers.RSA_USING_SHA256, "RSA", 0),
    RS384(AlgorithmIdentifiers.RSA_USING_SHA384, "RSA", 0),
    RS512(AlgorithmIdentifiers.RSA_USING_SHA512, "RSA", 0),
    PS256(AlgorithmIdentifiers.RSA_PSS_USING_SHA256, "RSA", 0),
    PS384(AlgorithmIdentifiers.RSA_PSS_USING_SHA384, "RSA", 0),
    PS512(AlgorithmIdentifiers.RSA_PSS_USING_SHA512, "RSA", 0),
    ES256(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256, "EC", 256),
    ES384(AlgorithmIdentifiers.ECDSA_USING_P384_CURVE_AND_SHA384, "EC", 384),
    ES512(AlgorithmIdentifiers.ECDSA_USING_P521_CURVE_AND_SHA512, "EC", 521);

    private final String _jwsName;
    private final String _keyType;
    private final int _curveBits;

    SigningAlgorithm(String jwsName, String keyType, int curveBits)
    {
        _jwsName = jwsName;
        _keyType = keyType;
        _curveBits = curveBits;
    }

    public String jwsName()
    {
        return _jwsName;
    }

    /**
     * Whether the key can produce signatures of this algorithm. Checked up front, so that a mismatch is reported
     * as a configuration problem rather than a signing failure.
     */
    public boolean isCompatibleWith(Key key)
    {
        if ("RSA".equals(_keyType))
        {
            return key instanceof RSAKey rsa && rsa.getModulus().bitLength() >= 2048;
        }

        return key instanceof ECKey ec && ec.getParams().getCurve().getField().getFieldSize() == _curveBits;
    }
}
