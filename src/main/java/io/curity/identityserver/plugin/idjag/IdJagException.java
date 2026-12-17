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

/**
 * An OAuth error response for the token exchange request, with an error code from RFC 6749, RFC 8693, RFC 8707 or
 * the ID-JAG draft (section 4.3.4.3).
 *
 * <p>The description is returned to the client, so it must never contain token values or other secrets.
 */
public final class IdJagException extends RuntimeException
{
    public enum Error
    {
        INVALID_REQUEST("invalid_request", 400),
        INVALID_CLIENT("invalid_client", 401),
        INVALID_TARGET("invalid_target", 400),
        INVALID_SCOPE("invalid_scope", 400),
        ACCESS_DENIED("access_denied", 400);

        private final String _code;
        private final int _status;

        Error(String code, int status)
        {
            _code = code;
            _status = status;
        }

        public String code()
        {
            return _code;
        }

        public int status()
        {
            return _status;
        }
    }

    private final Error _error;

    public IdJagException(Error error, String description)
    {
        super(description);
        _error = error;
    }

    public IdJagException(Error error, String description, Throwable cause)
    {
        super(description, cause);
        _error = error;
    }

    public Error getError()
    {
        return _error;
    }

    public String getDescription()
    {
        return getMessage();
    }

    static IdJagException invalidRequest(String description)
    {
        return new IdJagException(Error.INVALID_REQUEST, description);
    }

    static IdJagException invalidTarget(String description)
    {
        return new IdJagException(Error.INVALID_TARGET, description);
    }

    static IdJagException accessDenied(String description)
    {
        return new IdJagException(Error.ACCESS_DENIED, description);
    }
}
