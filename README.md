# ID-JAG Issuance Token Procedure Plugin

[![Quality](https://img.shields.io/badge/quality-demo-red)](https://curity.io/resources/code-examples/status/)
[![Availability](https://img.shields.io/badge/availability-source-blue)](https://curity.io/resources/code-examples/status/)

A token procedure plugin for the Curity Identity Server that issues **Identity Assertion JWT Authorization Grants**
(ID-JAG, [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/))
from the RFC 8693 token exchange flow. It implements the **IdP** role: a client exchanges an identity assertion from
this server for an ID-JAG, which it then redeems for an access token at a resource authorization server in another
trust domain.

Redeeming an ID-JAG (the resource authorization server role) is not part of this plugin. The Curity Identity Server
supports it natively through the JWT assertion grant, see
[Configure Login with ID-JAG](https://curity.io/resources/learn/configure-id-jag-assertion-grant/).

## Requirements

- Curity Identity Server 11.5 or later.
- Java 21 to build.

## Token Exchange Request

```http
POST /oauth/v2/oauth-token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <client credentials>

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&requested_token_type=urn:ietf:params:oauth:token-type:id-jag
&audience=https://ras.example.com/
&resource=https://api.example.com/mcp
&scope=read
&subject_token=<ID token>
&subject_token_type=urn:ietf:params:oauth:token-type:id_token
```

| Parameter              | Handling |
|------------------------|----------|
| `requested_token_type` | Must be `urn:ietf:params:oauth:token-type:id-jag`. |
| `audience`             | Required, exactly once. Must equal the issuer of a configured resource authorization server (exact string comparison). Becomes `aud`. |
| `resource`             | Optional, may be repeated. Absolute URIs without fragment. When the resource authorization server has a list of resources, each must be on it. Copied unchanged into `resource`. |
| `scope`                | Optional. Narrowed to the allowed scopes of the resource authorization server, when configured. Becomes `scope`. |
| `subject_token_type`   | `urn:ietf:params:oauth:token-type:id_token`, or `urn:ietf:params:oauth:token-type:refresh_token` when `refresh-token-introspecter` is configured. |
| `actor_token`, `authorization_details` | Not supported, rejected with `invalid_request`. |

The client must be confidential and is authenticated by the token endpoint.

### Subject Token Validation

Subject tokens are validated in the server, with the introspecters of custom token issuers of the token profile
(see [Configuration](#configuration)). The plugin makes no HTTP requests.

**ID token** (always accepted). The ID token introspecter checks that the token is signed with its key. The
plugin then checks that it:

- is not expired,
- has the requesting client as audience (and as `azp` when there are several audiences),
- has no `typ` header, or `JWT`, so that access tokens (`at+jwt`) and ID-JAGs are not accepted,
- has the claim `purpose` = `id`, which the Curity Identity Server adds to ID tokens, so that its JWT access tokens
  are not accepted.

An ID token stays valid as subject token until it expires, also after the user has logged out. Keep ID token
lifetimes short.

**Refresh token** (accepted only when `refresh-token-introspecter` is configured). The refresh token introspecter
finds the token in its data source, so a revoked or expired token is rejected. The token must have the requesting
client as its only audience, which is how the Curity Identity Server records the client a refresh token was issued
to. When it is sender-constrained (`cnf.jkt` or `cnf.x5t#S256`), the request must use the same DPoP key or client
certificate. Note that the Curity Identity Server binds the refresh token of a confidential client to the client
and not to its DPoP key (RFC 9449 section 5), so such a refresh token is accepted without a DPoP proof, as at the
token endpoint itself.

**Access tokens are never accepted**, as section 4.3.3 of the draft requires.

## Token Exchange Response

```json
{
  "access_token": "<the ID-JAG>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:id-jag",
  "token_type": "N_A",
  "expires_in": 300
}
```

`scope` is added when the granted scope differs from the requested one. No refresh token is issued.

### Errors

| Error            | When |
|------------------|------|
| `invalid_client` | The client is a public client. |
| `invalid_request`| Wrong `requested_token_type`, missing or repeated `audience`, unsupported subject token type, or the subject token failed validation (expired, wrong audience, wrong token type, revoked, other client). |
| `invalid_target` | The audience is not a configured resource authorization server, a resource is invalid or not governed by it, or a required resource is missing. |
| `invalid_scope`  | The scope is malformed (RFC 6749 section 3.3), or none of the requested scopes is allowed for the audience. |
| `access_denied`  | The client is not in the `client-mappings` of the audience (unless `require-client-mapping` is disabled). |

## The ID-JAG

Header:

```json
{ "typ": "oauth-id-jag+jwt", "alg": "RS256", "kid": "<kid of the signing key in the JWKS>" }
```

| Claim                     | Value |
|---------------------------|-------|
| `iss`                     | The `issuer` setting, or else the `iss` of the subject token. |
| `sub`                     | `sub` of the subject token. |
| `aud`                     | The requested audience, as a single string. |
| `client_id`               | The client's ID at the resource authorization server (from `client-mappings`), or its ID here. |
| `jti`, `iat`, `exp`       | Unique ID, issue time, issue time + `id-jag-lifetime`. |
| `scope`, `resource`       | The granted values, omitted when there are none. |
| `auth_time`, `acr`, `amr` | Copied from the subject token when present. |
| `email`                   | Copied from the subject token when `include-email` is enabled for the audience. |
| `sub_id`                  | RFC 9493 `iss_sub` identifier when `include-subject-identifier` is enabled for the audience. |
| `cnf.jkt`                 | When the token exchange request carried a valid DPoP proof (section 9.11.1). |

## Configuration

| Setting | Description |
|---------|-------------|
| `id-token-introspecter` | A custom token issuer of the token profile with issuer type `jwt` and purpose `id_token`, used to validate ID tokens. It verifies with its own signing key, so give it the key the profile signs ID tokens with. |
| `refresh-token-introspecter` | Optional. A custom token issuer with issuer type `opaque` and purpose `refresh_token`, used to validate refresh tokens. Give it the data source the profile stores refresh tokens in. Enables refresh tokens as subject token. |
| `issuer` | Optional `iss` of ID-JAGs. Defaults to the `iss` of the subject token, which is the issuer of the token profile. Set it when the profile has additional issuers, so that ID-JAGs always get the current one. |
| `signing-key` | Signing key for ID-JAGs. **It must be the signing key of a JWT token issuer of the token profile**, for example the custom ID token issuer of `id-token-introspecter`, because the profile's JWKS only has those keys. Otherwise resource authorization servers cannot verify ID-JAGs. The `kid` is the one the JWKS publishes the key under: its External ID, or an ID derived from the key when it has none. |
| `signing-algorithm` | `RS256` (default), `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` or `ES512`. RS256 is mandatory to implement for resource authorization servers. |
| `id-jag-lifetime` | ID-JAG lifetime in seconds (default 300). |
| `resource-authorization-servers` | List of trusted resource authorization servers, see below. |

The custom token issuers are only used for validation; they do not change how the profile issues tokens. With the
default token issuers, they look like this:

```xml
<token-issuers>
  <custom-token-issuer>
    <id>idjag-id-tokens</id>
    <issuer-type>jwt</issuer-type>
    <purpose-type>id_token</purpose-type>
    <jwt>
      <signing-key-id>default-signing-key</signing-key-id>
    </jwt>
  </custom-token-issuer>
  <custom-token-issuer>
    <id>idjag-refresh-tokens</id>
    <issuer-type>opaque</issuer-type>
    <purpose-type>refresh_token</purpose-type>
    <data-sources>
      <tokens-data-source-id>default-datasource</tokens-data-source-id>
    </data-sources>
  </custom-token-issuer>
  <default-token-issuer>...</default-token-issuer>
</token-issuers>
```

Each resource authorization server has:

| Setting | Description |
|---------|-------------|
| `issuer` | Issuer identifier, exactly as published in its metadata (a trailing slash matters). |
| `resources` | Resource identifiers it governs. Empty accepts any absolute URI. |
| `require-resource` | Reject requests without `resource` (default false). |
| `allowed-scopes` | Scopes clients may request. Empty passes the requested scope through. |
| `client-mappings` | The clients that may request ID-JAGs for this server: `client-id` here mapped to `resource-authorization-server-client-id` there. |
| `require-client-mapping` | Only issue to clients in `client-mappings` (default true). When disabled, every client with the token exchange capability can get ID-JAGs for this server, with its client ID here as `client_id`. |
| `include-email` | Add `email` (default false). |
| `include-subject-identifier` | Add `sub_id` (default false). |

The scopes and audiences configured on a client in the Curity Identity Server are not applied to ID-JAG requests.
Which clients, resources and scopes are allowed is decided by the settings above, per resource authorization
server.

Then select the plugin as the procedure of the **OAuth Token Exchange** flow on the token endpoint, and enable the
token exchange capability on the clients that may request ID-JAGs. Note that the procedure handles every RFC 8693
token exchange on that endpoint, and only issues ID-JAGs.

### Logging

Every issued ID-JAG is logged at INFO level with its `jti`, the client, audience, mapped client ID, resources, scope,
subject token type and whether it is sender-constrained. Every rejected request is logged at INFO level with the
client, the requested audience and the error. The subject is not logged.

### Advertising Support

Section 7.1 of the draft recommends that the IdP lists `urn:ietf:params:oauth:token-type:id-jag` in
`identity_chaining_requested_token_types_supported` of its authorization server metadata. Add it with the metadata
customization of the token profile if your clients use it for discovery.

## Not Supported

- SAML 2.0 assertions as subject token.
- `authorization_details` (RFC 9396) and `actor_token`.
- [Pairwise subject identifiers](https://curity.io/docs/identity-server/profiles/token-profile/clients/pairwise-subject-identifiers/).
  The `sub` of an ID-JAG is the `sub` of the subject token, so a client with *Use Pairwise Subject Identifiers*
  enabled gets ID-JAGs with its own pairwise identifier, which the resource authorization server will not
  recognize (section 5.2 of the draft requires the identifier that server gets at single sign-on). Do not enable
  the token exchange capability for such clients, and do not use the plugin in a token profile that has *Require
  Pairwise Subject Identifiers* enabled.
- Multi-tenant claims (`tenant`, `aud_tenant`, `aud_sub`).
- Binding the ID-JAG to an mTLS client certificate (`cnf.x5t#S256`). DPoP binding is supported.

## Building and Installing

```bash
mvn package
```

Copy `target/id-jag-token-procedure-<version>.jar` and the dependencies in `target/id-jag-token-procedure/` to
`${IDSVR_HOME}/usr/share/plugins/id-jag/` on every node, including the admin node, and restart the server. In the
official Docker image, `${IDSVR_HOME}` is `/opt/idsvr`. See [plugin installation](https://curity.io/docs/identity-server/developer-guide/plugins/#plugin-installation).

## Testing

Unit tests run with `mvn test`.

The integration tests start a Curity Identity Server container, install the packaged plugin, and run token
exchange requests against it:

```bash
CURITY_LICENSE_FILE=/path/to/license.json mvn verify -Pintegration-tests
```

They need Docker and a Curity license (`license.json` in the project directory also works; it is git-ignored).
Without a license or Docker the integration tests are skipped. The base image is
`curity.azurecr.io/curity/idsvr:latest`, which is pulled again on every run. Set `CURITY_IMAGE` to test another
version, for example `CURITY_IMAGE=curity.azurecr.io/curity/idsvr:11.6`.

The container is configured by `src/test/resources/curity/idjag-test-config.xml`. It uses the username
authenticator, so the tests can log users in without a browser. The tests cover:

- the response and the ID-JAG for ID token and refresh token subject tokens, verified with the published JWKS
- DPoP binding (`cnf.jkt`), and refresh tokens from a login with DPoP
- client ID mapping, resource and scope policy per resource authorization server
- every rejection: access tokens, ID-JAGs, other clients' tokens, tampered, unknown or revoked tokens, audience
  errors
- redeeming an issued ID-JAG at the same server with the native JWT assertion grant

## More Information

Please visit [curity.io](https://curity.io/) for more information about the Curity Identity Server.

Copyright (C) 2026 Curity AB.
