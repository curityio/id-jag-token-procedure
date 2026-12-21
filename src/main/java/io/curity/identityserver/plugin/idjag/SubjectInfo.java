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

import se.curity.identityserver.sdk.Nullable;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The end user that a validated subject token identifies, and the claims about the authentication that can be
 * carried over into the ID-JAG.
 *
 * @param issuer              the iss claim of the subject token
 * @param subject             the sub claim
 * @param authenticationClaims auth_time, acr and amr, when the subject token has them
 * @param email               the email claim, when the subject token has one
 */
public record SubjectInfo(String issuer,
                          String subject,
                          Map<String, Object> authenticationClaims,
                          @Nullable String email)
{
    static final List<String> AUTHENTICATION_CLAIM_NAMES = List.of("auth_time", "acr", "amr");

    public SubjectInfo
    {
        authenticationClaims = Collections.unmodifiableMap(new LinkedHashMap<>(authenticationClaims));
    }

    static SubjectInfo fromClaims(String issuer, String subject, Map<String, ?> claims)
    {
        Map<String, Object> authenticationClaims = new LinkedHashMap<>();

        if (claims.get("auth_time") instanceof Number authTime)
        {
            authenticationClaims.put("auth_time", authTime.longValue());
        }
        else if (claims.get("auth_time") instanceof Instant authTime)
        {
            authenticationClaims.put("auth_time", authTime.getEpochSecond());
        }

        if (claims.get("acr") instanceof String acr && !acr.isBlank())
        {
            authenticationClaims.put("acr", acr);
        }

        // amr is a JSON array (OpenID Connect Core 2), but the Curity Identity Server issues a single method as a
        // string. The ID-JAG always gets an array.
        if (claims.get("amr") instanceof List<?> amr && !amr.isEmpty()
                && amr.stream().allMatch(String.class::isInstance))
        {
            authenticationClaims.put("amr", List.copyOf(amr));
        }
        else if (claims.get("amr") instanceof String amr && !amr.isBlank())
        {
            authenticationClaims.put("amr", List.of(amr));
        }

        @Nullable String email = claims.get("email") instanceof String e && !e.isBlank() ? e : null;

        return new SubjectInfo(issuer, subject, authenticationClaims, email);
    }
}
