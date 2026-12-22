# Platform Configuration

This guide provides details about the configuration setup for the platform, including the logger, services , and server configurations.

The platform leverages [viper](https://github.com/spf13/viper) to help load configuration.

- [Platform Configuration](#platform-configuration)
  - [Deployment Mode](#deployment-mode)
    - [Service Negation](#service-negation)
  - [SDK Configuration](#sdk-configuration)
  - [Logger Configuration](#logger-configuration)
  - [Server Configuration](#server-configuration)
    - [CORS Configuration](#cors-configuration)
      - [Additive Configuration](#additive-configuration)
      - [Programmatic Configuration](#programmatic-configuration)
    - [Custom Interceptors](#custom-interceptors)
    - [Crypto Provider](#crypto-provider)
    - [Tracing Configuration](#tracing-configuration)
  - [Database Configuration](#database-configuration)
  - [Security Configuration](#security-configuration)
  - [Services Configuration](#services-configuration)
    - [Key Access Server (KAS)](#key-access-server-kas)
    - [Authorization](#authorization)
      - [Shared Keys (v1 \& v2)](#shared-keys-v1--v2)
      - [Authorization v1 Only](#authorization-v1-only)
      - [Authorization v2 Only](#authorization-v2-only)
      - [Example: Authorization v1](#example-authorization-v1)
      - [Example: Authorization v2](#example-authorization-v2)
    - [Entity Resolution](#entity-resolution)
      - [Shared Keys (v1 \& v2)](#shared-keys-v1--v2-1)
      - [Entity Resolution v1 Only](#entity-resolution-v1-only)
      - [Entity Resolution v2 Only](#entity-resolution-v2-only)
      - [Example: Entity Resolution v1](#example-entity-resolution-v1)
      - [Example: Entity Resolution v2](#example-entity-resolution-v2)
    - [Policy](#policy)
    - [Casbin Endpoint Authorization](#casbin-endpoint-authorization)
      - [Key Aspects of Authorization Configuration](#key-aspects-of-authorization-configuration)
      - [Configuration in opentdf-example.yaml](#configuration-in-opentdf-exampleyaml)
      - [Role Permissions](#role-permissions)
      - [Managing Authorization Policy](#managing-authorization-policy)
  - [Cache Configuration](#cache-configuration)

## Deployment Mode

The platform is designed as a modular monolith, meaning that all services are built into and run from the same binary. However, these services can be grouped and run together based on specific needs. The available service groups are:

- all: Runs every service that is registered within the platform.
- core: Runs essential services, including policy, authorization, and wellknown services.
- kas: Runs the Key Access Server (KAS) service.

### Service Negation

You can exclude specific services from any mode using the negation syntax `-servicename`:

- **Syntax**: `mode: <base-mode>,-<service1>,-<service2>`
- **Constraint**: At least one positive mode must be specified (negation-only modes like `-kas` will result in an error)
- **Available services**: `policy`, `authorization`, `kas`, `entityresolution`, `wellknown`

**Examples:**
```yaml
# Run all services except Entity Resolution Service
mode: all,-entityresolution

# Run core services except Policy Service  
mode: core,-policy

# Run all services except both KAS and Entity Resolution
mode: all,-kas,-entityresolution
```

| Field  | Description                                                                                                                                          | Default | Environment Variable |
| ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ------- | -------------------- |
| `mode` | Drives which services to run. Supported modes: `all`, `core`, `kas`. Use `-servicename` to exclude specific services (e.g., `all,-entityresolution`) | `all`   | OPENTDF_MODE         |

## SDK Configuration

The sdk configuration is used when operating the service in mode `kas`. When running in mode `core` or `all` an in-process communication is leveraged over an in-memory grpc server.

Root level key `sdk_config`

| Field                        | Description                                 | Default | Environment Variable             |
| ---------------------------- | ------------------------------------------- | ------- | -------------------------------- |
| `core.endpoint`              | The core platform endpoint to connect to    |         | OPENTDF_SDK_CONFIG_ENDPOINT      |
| `core.plaintext`             | Use a plaintext grpc connection             | `false` | OPENTDF_SDK_CONFIG_PLAINTEXT     |
| `core.insecure`              | Use an insecure tls connection              | `false` |                                  |
| `entityresolution.endpoint`  | The entityresolution endpoint to connect to |         |                                  |
| `entityresolution.plaintext` | Use a plaintext ERS grpc connection         | `false` |                                  |
| `entityresolution.insecure`  | Use an insecure tls connection              | `false` |                                  |
| `client_id`                  | OAuth client id                             |         | OPENTDF_SDK_CONFIG_CLIENT_ID     |
| `client_secret`              | The clients credentials                     |         | OPENTDF_SDK_CONFIG_CLIENT_SECRET |

## Logger Configuration

The logger configuration is used to define how the application logs its output.

Root level key `logger`

| Field               | Description                                                | Default  | Environment Variable             |
| ------------------- | ---------------------------------------------------------- | -------- | -------------------------------- |
| `level`             | The logging level.                                           | `info`   | OPENTDF_LOGGER_LEVEL             |
| `type`              | The format of the log output.                                | `json`   | OPENTDF_LOGGER_TYPE              |
| `output`            | Stream output for logs, stderr or stdout                     | `stdout` | OPENTDF_LOGGER_OUTPUT            |
| `audit_timeout` | Audit processing budget; non-positive values use the default | `5s` | OPENTDF_LOGGER_AUDIT_TIMEOUT |
| `trace_correlation` | Add the active trace and span IDs to log and audit records   | `true`   | OPENTDF_LOGGER_TRACE_CORRELATION |

Example:

```yaml
logger:
  level: debug
  type: text
  output: stderr
  audit_timeout: 5s
```

`trace_correlation` emits fields only when the request carries trace context; see
[Tracing Configuration](#tracing-configuration).

## Server Configuration

The server configuration is used to define how the application runs its server.

Root level key `server`

> [!NOTE]
> `server.auth` configures OpenTDF as an OIDC token consumer, not as the identity provider itself. See [OpenTDF and OpenID Connect (OIDC)](./OIDC.md) for the deployment boundary and end-to-end flow.

| Field                   | Description                                                                                                   | Default | Environment Variable                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------ |
| `auth.audience`         | The audience for the IDP.                                                                                     |         | OPENTDF_SERVER_AUTH_AUDIENCE         |
| `auth.issuer`           | The issuer for the IDP.                                                                                       |         | OPENTDF_SERVER_AUTH_ISSUER           |
| `auth.policy`           | The Casbin policy for enforcing authorization on endpoints. Described [below](#casbin-endpoint-authorization) |         |                                      |
| `auth.cache_refresh`    | Interval in which the IDP jwks should be refreshed                                                            | `15m`   | OPENTDF_SERVER_AUTH_CACHE_REFRESH    |
| `auth.dpopskew`         | The maximum age of a DPoP proof: how long after its `iat` the server still accepts it.                         | `1h`    | OPENTDF_SERVER_AUTH_DPOPSKEW         |
| `auth.skew`             | The clock drift allowed between clients and the server: applied to access token time claims (`exp`, `nbf`, `iat`) and to how far in the future a DPoP proof's `iat` may be. | `1m`    | OPENTDF_SERVER_AUTH_SKEW             |
| `auth.public_client_id` | [DEPRECATED] The oidc client id. This is leveraged by otdfctl.                                                |         | OPENTDF_SERVER_AUTH_PUBLIC_CLIENT_ID |
| `auth.dpop.enforce`     | If true, DPoP bindings on Access Tokens are enforced.                                                         | `false` | OPENTDF_SERVER_AUTH_DPOP_ENFORCE     |
| `auth.dpop.htu.strict`  | If true, the `htu` claim of a DPoP proof must be a full URL; a path-only `htu` is rejected. When false, a path-only `htu` is accepted if its path matches. Requires `auth.dpop.htu.origins`: with authentication enabled, the server will not start if it is empty. | `false` | OPENTDF_SERVER_AUTH_DPOP_HTU_STRICT |
| `auth.dpop.htu.origins` | Public origins (`scheme://host[:port]`) that clients use to reach this server; in the environment variable, separate origins with commas. When set, a full-URL DPoP `htu` must use one of these origins, including its scheme, whatever `Host` the request arrives with. Each entry must be `http` or `https` with a host and optional port, and no path, query, fragment, user info, or wildcard; with authentication enabled, the server will not start if any entry is invalid. Entries are normalized (lowercased, default ports dropped). Required when `auth.dpop.htu.strict` is enabled; recommended behind a reverse proxy or load balancer. Does not apply to in-process reauthorization (e.g. KAS Rewrap called from within the platform). When empty, the expected origin is built from the request's `Host` (`:authority` on HTTP/2): HTTP routes expect `https` only when this server terminates TLS itself (`server.tls.enabled`), and Connect and gRPC routes accept either `http` or `https`. `X-Forwarded-*` headers are not used to determine the expected origin. Load balancers should be configured to reject (403) requests with unrecognized `Host` values. The normalized origins are published as `dpop.htu_origins` in `/.well-known/opentdf-configuration` (an empty list when unset). | `[]` | OPENTDF_SERVER_AUTH_DPOP_HTU_ORIGINS |
| `auth.dpop.strict_htu`  | [DEPRECATED] Use `auth.dpop.htu.strict`. Still honored: strict matching applies when either field is true, and unlike `auth.dpop.htu.strict` it does not require `auth.dpop.htu.origins`. | `false` |                                      |
| `auth.enforceDPoP`      | [DEPRECATED] Use `auth.dpop.enforce`. Still honored: DPoP is enforced when either field is true.              | `false` | OPENTDF_SERVER_AUTH_ENFORCEDPOP      |
| `cryptoProvider`        | A list of public/private keypairs and their use. Described [below](#crypto-provider)                          | empty   |                                      |
| `enable_pprof`          | Enable Go performance profiling under `/debug/pprof/`; uses HTTP authentication and authorization when server authentication is enabled, with collection durations capped at 30 seconds | `false` | OPENTDF_SERVER_ENABLE_PPROF          |
| `grpc.reflection`       | The configuration for the grpc server.                                                                        | `true`  | OPENTDF_SERVER_GRPC_REFLECTION       |
| `grpc.maxRecvMsgSize`   | Maximum size in bytes of a request message from external Connect, gRPC, and gRPC-Web clients, measured after decompression. Larger messages fail with `resource_exhausted` (HTTP 429 for Connect). Values of zero or less use the default. Services can raise or lower their own limits. In-process calls between platform services are not limited. | `4194304` | OPENTDF_SERVER_GRPC_MAXRECVMSGSIZE |
| `grpc.maxCallRecvMsgSize` | Maximum size in bytes of a response message the in-process client accepts when platform services call each other. | `4194304` | OPENTDF_SERVER_GRPC_MAXCALLRECVMSGSIZE |
| `grpc.maxCallSendMsgSize` | Maximum size in bytes of a request message the in-process client sends when platform services call each other. | `4194304` | OPENTDF_SERVER_GRPC_MAXCALLSENDMSGSIZE |
| `public_hostname`       | The public facing hostname for the server.                                                                    |         | OPENTDF_SERVER_PUBLIC_HOSTNAME       |
| `host`                  | The host address for the server.                                                                              | `""`    | OPENTDF_SERVER_HOST                  |
| `http.trustedProxies`   | Proxy CIDRs allowed to supply client-IP forwarding headers.                                                   | `[]`    | OPENTDF_SERVER_HTTP_TRUSTEDPROXIES   |
| `port`                  | The port number for the server.                                                                               | `9000`  | OPENTDF_SERVER_PORT                  |
| `tls.enabled`           | Enable tls.                                                                                                   | `false` | OPENTDF_SERVER_TLS_ENABLED           |
| `tls.cert`              | The path to the tls certificate.                                                                              |         | OPENTDF_SERVER_TLS_CERT              |
| `tls.key`               | The path to the tls key.                                                                                      |         | OPENTDF_SERVER_TLS_KEY               |

OpenTDF expects the configured `auth.issuer` and the discovery document's `issuer` value to agree. If they differ, the discovery document's issuer value is used for token validation.

Example:

```yaml
server:
  grpc:
    reflection: true
  port: 8081
  tls:
    enabled: true
    cert: /path/to/cert
    key: /path/to/key
  auth:
    enabled: true
    audience: https://example.com
    issuer: https://example.com
  cryptoProvider:
    standard:
      keys:
        - kid: r1
          alg: rsa:2048
          private: kas-private.pem
          cert: kas-cert.pem
        - kid: e1
          alg: ec:secp256r1
          private: kas-ec-private.pem
          cert: kas-ec-cert.pem
```

Set `OPENTDF_SERVER_HTTP_TRUSTEDPROXIES` to a comma-separated CIDR list.
Surrounding whitespace and empty entries are ignored; invalid nonempty CIDRs prevent startup.

With no trusted proxies, Platform records the direct socket peer. When the peer
matches a trusted CIDR, it scans `X-Forwarded-For` from right to left, skipping
trusted hops. Entries can be bare IPs, `IPv4:port`, or `[IPv6]:port`. An absent
header or an invalid entry encountered during the scan falls back to the socket
peer. `X-Real-IP` and `True-Client-IP` are not used.

Trust only proxies that overwrite XFF or append their observed client address,
not proxies that merely preserve client-supplied headers. For [AWS ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/x-forwarded-headers.html), use XFF
`append` mode. Broad private-network ranges weaken audit attribution.

[Google Application Load Balancers](https://docs.cloud.google.com/load-balancing/docs/https#x-forwarded-for_header) append `client-ip,frontend-ip`. Include the
specific frontend IP as a `/32` or `/128`, along with the connecting proxy ranges,
or the scan will stop at the frontend IP. For CDN/proxy chains, configure every
trusted hop between Platform and the client.

```yaml
server:
  http:
    trustedProxies:
      - 10.20.0.0/24 # Example connecting proxy subnet; replace for your deployment
      - 192.0.2.20/32 # Example Google frontend IP, if applicable
```

### CORS Configuration

Root level key `server.cors`

| Field                      | Description                                       | Default                                                                                                                                                                          | Environment Variable                         |
| -------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `enabled`                  | Enable CORS for the server                        | `true`                                                                                                                                                                           | OPENTDF_SERVER_CORS_ENABLED                  |
| `allowedorigins`           | List of allowed origins (`*` for any)             | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ALLOWEDORIGINS           |
| `allowedmethods`           | List of allowed HTTP methods                      | `["GET","POST","PATCH","DELETE","OPTIONS"]`                                                                                                                                      | OPENTDF_SERVER_CORS_ALLOWEDMETHODS           |
| `allowedheaders`           | List of allowed request headers                   | `["Accept","Accept-Encoding","Authorization","Connect-Protocol-Version","Content-Length","Content-Type","Dpop","X-CSRF-Token","X-Requested-With","X-Rewrap-Additional-Context"]` | OPENTDF_SERVER_CORS_ALLOWEDHEADERS           |
| `exposedheaders`           | List of response headers browsers can access      | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_EXPOSEDHEADERS           |
| `allowcredentials`         | Whether credentials are included in CORS requests | `true`                                                                                                                                                                           | OPENTDF_SERVER_CORS_ALLOWCREDENTIALS         |
| `maxage`                   | Maximum age (seconds) of preflight cache          | `3600`                                                                                                                                                                           | OPENTDF_SERVER_CORS_MAXAGE                   |
| `additionalmethods`        | Additional methods to append to defaults          | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALMETHODS        |
| `additionalheaders`        | Additional headers to append to defaults          | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALHEADERS        |
| `additionalexposedheaders` | Additional exposed headers to append              | `[]`                                                                                                                                                                             | OPENTDF_SERVER_CORS_ADDITIONALEXPOSEDHEADERS |

#### Additive Configuration

The `additional*` fields allow operators to extend the default lists without replacing them entirely:

```yaml
server:
  cors:
    enabled: true
    # Add custom headers without copying all defaults
    additionalheaders:
      - X-Custom-Header
      - X-Another-Header
```

To completely replace defaults, use the base fields directly:

```yaml
server:
  cors:
    allowedheaders:
      - Authorization
      - Content-Type
      # Only these headers will be allowed
```

#### Programmatic Configuration

For applications embedding the OpenTDF platform, CORS can also be configured programmatically using functional options. These are applied after YAML/environment configuration and follow the same additive semantics:

```go
import "github.com/opentdf/platform/service/pkg/server"

err := server.Start(
    server.WithConfigFile("opentdf.yaml"),
    // Add custom headers for your application
    server.WithAdditionalCORSHeaders("X-Custom-Header", "X-App-Version"),
    // Add custom methods if needed
    server.WithAdditionalCORSMethods("CUSTOM"),
    // Expose additional response headers to browsers
    server.WithAdditionalCORSExposedHeaders("X-Request-Id", "X-Trace-Id"),
)
```

**Configuration Precedence:**

1. **Defaults** - Built-in default values
2. **YAML/Environment** - Operator configuration via `server.cors.*` fields
3. **Programmatic Options** - Developer overlays via `WithAdditionalCORS*` functions

All layers are additive. Deduplication is handled automatically (case-insensitive for headers per RFC 7230, case-sensitive for methods per RFC 7231).

### Custom Interceptors

Applications that embed the OpenTDF platform can inject custom [Connect interceptors](https://connectrpc.com/docs/go/interceptors/) into the server at startup. These interceptors run on every RPC after the built-in auth, validation, and audit interceptors.

Platform services run on connect-go v2, and services an application registers can run on connect-go v1 or v2. Each service runs the interceptor form for its connect-go version, so an interceptor takes both forms:

| Option | Description |
| --- | --- |
| `WithConnectInterceptors(interceptors ...server.ConnectServerInterceptor)` | Appends server-side interceptors to all external RPCs. |
| `WithIPCInterceptors(interceptors ...server.ConnectServerInterceptor)` | Appends server-side interceptors to the in-process IPC server used by the SDK in `all`/`core` mode. |
| `WithExternalInterceptorFactories(factories ...server.InterceptorFactory)` | Builds external interceptors after the SDK is created. `Factory` returns both forms, and the factory's `Name` names the interceptor. |

All options are variadic and additive: calling them multiple times accumulates interceptors in order.

The platform fails to start when an interceptor has no form for the connect-go version of a registered service, so an interceptor never silently skips a service. An interceptor without a v1 form is fine when every service runs on v2.

```go
import (
    "github.com/opentdf/platform/service/pkg/server"
)

err := server.Start(
    server.WithConfigFile("opentdf.yaml"),
    // Add a logging interceptor to all external RPCs
    server.WithConnectInterceptors(server.ConnectServerInterceptor{
        Name: "logging",
        V1:   loggingInterceptor,       // connect.Interceptor
        V2:   loggingServerInterceptor, // connectv2.ServerInterceptor
    }),
)
```

### Crypto Provider

To configure the Key Access Server,
you must define a set of one or more public keypairs
and a method for loading and using them.

The crypto provider is implemented as an interface,
allowing multiple implementations.

Root level key `cryptoProvider`

Environment Variable: `OPENTDF_SERVER_CRYPTOPROVIDER_STANDARD='[{"alg":"rsa:2048","kid":"k1","private":"kas-private.pem","cert":"kas-cert.pem"}]'`

| Field                               | Description                                                               | Default    |
| ----------------------------------- | ------------------------------------------------------------------------- | ---------- |
| `cryptoProvider.type`               | The type of crypto provider to use.                                       | `standard` |
| `cryptoProvider.standard.*.alg`     | An enum for the associated crypto type. E.g. `rsa:2048` or `ec:secp256r1` |            |
| `cryptoProvider.standard.*.kid`     | A short, globally unique, stable identifier for this keypair.             |            |
| `cryptoProvider.standard.*.private` | Path to the private key as a PEM file.                                    |            |
| `cryptoProvider.standard.*.cert`    | (Optional) Path to a public cert for the keypair.                         |            |

### Tracing Configuration

Root level key `server.trace`

| Field                        | Description                     | Default | Environment Variable               |
| ---------------------------- | ------------------------------- | ------- | ---------------------------------- |
| `server.trace.enabled`       | Enable OpenTelemetry export      | `false` | OPENTDF_SERVER_TRACE_ENABLED       |
| `server.trace.provider.name` | Tracing provider (file or otlp) | `otlp`  | OPENTDF_SERVER_TRACE_PROVIDER_NAME |

For file provider:
- `server.trace.provider.file.path`: Path to trace file output
- `server.trace.provider.file.prettyPrint`: Enable pretty-printed JSON
- `server.trace.provider.file.maxSize`: Maximum file size in MB
- `server.trace.provider.file.maxBackups`: Maximum number of backup files
- `server.trace.provider.file.maxAge`: Maximum age of files in days
- `server.trace.provider.file.compress`: Enable compression of trace files

For OTLP provider:
- `server.trace.provider.otlp.protocol`: Protocol to use (grpc or http/protobuf)
- `server.trace.provider.otlp.endpoint`: Endpoint URL for the collector
- `server.trace.provider.otlp.insecure`: Whether to use an insecure connection
- `server.trace.provider.otlp.headers`: Headers to include in OTLP requests

The OTLP provider sends traces and metrics to the same collector. The file
provider writes traces only. Set `OTEL_METRIC_EXPORT_INTERVAL` to control the
metric export interval in milliseconds. The default interval is 60000.

Tracing covers incoming Connect RPCs, outbound IPC/ERS/external-core RPCs,
and PostgreSQL queries and connection-pool acquisition under recorded requests.
Database spans include SQL statements but do not include bind parameter values.
Query duration includes reading the result rows, not just database execution.
The database metrics use the `pgxpool.*` prefix. They describe pool capacity,
usage, connection creation, and acquisition waits. Setting `server.trace.enabled`
to `false` disables span and metric export for these paths.

Example:

```yaml
server:
  trace:
    enabled: true
    provider:
      name: otlp
      otlp:
        protocol: grpc
        endpoint: "localhost:4317"
        insecure: true
```

While tracing is enabled, every log and audit record emitted during a traced
request also carries the trace context of the active span, so a backend can
link a span to the logs it produced:

```json
{
  "level": "AUDIT",
  "msg": "rewrap",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "span_id": "00f067aa0ba902b7",
  "audit": { "...": "..." }
}
```

`trace_id` and `span_id` are lowercase hex, 32 and 16 characters respectively,
following the OpenTelemetry logging convention. Records emitted outside a
request (startup, background work) have no active span and carry no trace
fields. Set `logger.trace_correlation` to `false` to disable this; see
[Logger Configuration](#logger-configuration).

Backends generally also require the log's service tag to match the span's
`service.name`, which defaults to `opentdf-platform` and can be overridden with
`OTEL_SERVICE_NAME` or `OTEL_RESOURCE_ATTRIBUTES`.

## Database Configuration

The database configuration is used to define how the application connects to its database.

Root level key `db`

| Field                                  | Description                                   | Default     | Environment Variables                           |
| -------------------------------------- | --------------------------------------------- | ----------- | ----------------------------------------------- |
| `host`                                 | The host address for the database.            | `localhost` | OPENTDF_DB_HOST                                 |
| `port`                                 | The port number for the database.             | `5432`      | OPENTDF_DB_PORT                                 |
| `database`                             | The name of the database.                     | `opentdf`   | OPENTDF_DB_DATABASE                             |
| `user`                                 | The username for the database.                | `postgres`  | OPENTDF_DB_USER                                 |
| `password`                             | The password for the database.                | `changeme`  | OPENTDF_DB_PASSWORD                             |
| `sslmode`                              | The ssl mode for the database                 | `prefer`    | OPENTDF_DB_SSLMODE                              |
| `schema`                               | The schema for the database.                  | `opentdf`   | OPENTDF_DB_SCHEMA                               |
| `runMigration`                         | Whether to run the database migration or not. | `true`      | OPENTDF_DB_RUNMIGRATION                         |
| `connect_timeout_seconds`              | Connection timeout duration (seconds).        | `15`        | OPENTDF_DB_CONNECT_TIMEOUT_SECONDS              |
| `pool`                                 | Pool configuration settings.                  |             |                                                 |
| `pool.max_connection_count`            | Maximum number of connections per pool.       | `4`         | OPENTDF_DB_POOL_MAX_CONNECTION_COUNT            |
| `pool.min_connection_count`            | Minimum number of connections per pool.       | `0`         | OPENTDF_DB_POOL_MIN_CONNECTION_COUNT            |
| `pool.max_connection_lifetime_seconds` | Maximum seconds per connection lifetime.      | `3600`      | OPENTDF_DB_POOL_MAX_CONNECTION_LIFETIME_SECONDS |
| `pool.min_idle_connections_count`      | Minimum number of idle connections per pool.  | `0`         | OPENTDF_DB_POOL_MIN_IDLE_CONNECTIONS_COUNT      |
| `pool.max_connection_idle_seconds`     | Maximum seconds allowed for idle connection.  | `1800`      | OPENTDF_DB_POOL_MAX_CONNECTION_IDLE_SECONDS     |
| `pool.health_check_period_seconds`     | Interval seconds per health check.            | `60`        | OPENTDF_DB_POOL_HEALTH_CHECK_PERIOD_SECONDS     |




Example:

```yaml
db:
  host: localhost
  port: 5432
  database: opentdf
  user: postgres
  password: changeme
  sslmode: require
  schema: opentdf
  runMigration: false
  connect_timeout_seconds: 15
  pool:
    max_connection_count: 4
    min_connection_count: 0
    max_connection_lifetime_seconds: 3600
    min_idle_connections_count: 0
    max_connection_idle_seconds: 1800
    health_check_period_seconds: 60
```

## Security Configuration

Root level key `security`

| Field               | Description                                                                                     | Default |
| ------------------- | ----------------------------------------------------------------------------------------------- | ------- |
| `unsafe.clock_skew` | Platform-wide maximum tolerated clock skew for token verification (Go duration, use cautiously) | `1m`    |

> **Warning:** Increasing `unsafe.clock_skew` weakens token freshness guarantees. Only raise this value temporarily while you correct clock drift.

## Services Configuration

Root level key `services`

### Key Access Server (KAS)

Root level key `kas`

Environment Variables:

```shell
OPENTDF_SERVICES_KAS_KEYRING='[{"kid":"k1","alg":"rsa:2048"},{"kid":"k2","alg":"ec:secp256r1"}]'
```

| Field                    | Description                                                                     | Default  |
| ------------------------ | ------------------------------------------------------------------------------- | -------- |
| `key_management`         | Whether stable, policy-backed key management is enabled.                        | `false`  |
| `keyring.*.kid`          | Which static key id this is binding.                                            |          |
| `keyring.*.alg`          | (Optional) Associated algorithm. (Allows reusing KID with different algorithms) |          |
| `keyring.*.legacy`       | Indicates this may be used for TDFs with no key ID; default if all unspecified. | inferred |
| `preview.ec_tdf_enabled` | Whether tdf based ecc support is enabled.                                       | `false`  |
| `preview.key_management` | Deprecated alias for `key_management`.                                          |          |
| `root_key`               | Key needed when key management uses the built-in basic key manager.             |          |

The deprecated `preview.key_management` setting remains supported and logs a warning whenever it is configured. A value of `true` enables key management even if the top-level `key_management` field is `false`; a value of `false` does not override the top-level setting.

Example:

```yaml
security:
  unsafe:
    # Increase only when diagnosing clock drift issues
    # clock_skew: 90s

services:
  kas:
    key_management: false
    keyring:
      - kid: e2
        alg: ec:secp256r1
      - kid: e1
        alg: ec:secp256r1
        legacy: true
      - kid: r2f
        alg: rsa:2048
      - kid: r1
        alg: rsa:2048
        legacy: true
```

### Authorization

Root level key `authorization`

> **Note:** Both Authorization v1 and v2 use the same configuration section, but some keys are version-specific. See below for details.

#### Shared Keys (v1 & v2)

| Field                                             | Description | Default | Environment Variables |
| ------------------------------------------------- | ----------- | ------- | --------------------- |
| *(none currently; all keys are version-specific)* |             |         |                       |

#### Authorization v1 Only

| Field        | Description              | Default                                | Environment Variables                     |
| ------------ | ------------------------ | -------------------------------------- | ----------------------------------------- |
| `rego.path`  | Path to rego policy file | Leverages embedded rego policy         | OPENTDF_SERVICES_AUTHORIZATION_REGO_PATH  |
| `rego.query` | Rego query to execute    | `data.opentdf.entitlements.attributes` | OPENTDF_SERVICES_AUTHORIZATION_REGO_QUERY |

#### Authorization v2 Only

| Field                                       | Description                                                    | Default | Environment Variables |
| ------------------------------------------- | -------------------------------------------------------------- | ------- | --------------------- |
| `entitlement_policy_cache.enabled`          | Enable the entitlement policy cache                            | `false` |                       |
| `entitlement_policy_cache.refresh_interval` | How often to refresh the entitlement policy cache (e.g. `30s`) |         |                       |
| `request_limits.resource_attribute_values_fqns_max` | Maximum attribute value FQNs allowed in Decision Requests | `20` | |
| `request_limits.entity_identifier_entity_chain_entities_max` | Maximum entities allowed in Decision Request entity chains | `10` | |
| `request_limits.decision_request_fulfillable_obligation_fqns_max` | Maximum fulfillable obligation FQNs allowed per Decision Request | `50` | |
| `request_limits.get_decision_multi_resource_resources_max` | Maximum resources allowed in `GetDecisionMultiResourceRequest` | `1000` | |
| `request_limits.get_decision_bulk_decision_requests_max` | Maximum decision requests allowed in `GetDecisionBulkRequest` | `200` | |

#### Example: Authorization v1

```yaml
services:
  authorization:
    rego:
      path: /path/to/policy.rego
      query: data.opentdf.entitlements.attributes
```

#### Example: Authorization v2

```yaml
services:
  authorization:
    entitlement_policy_cache:
      enabled: false
      refresh_interval: 30s
    request_limits:
      resource_attribute_values_fqns_max: 20
      entity_identifier_entity_chain_entities_max: 10
      decision_request_fulfillable_obligation_fqns_max: 50
      get_decision_multi_resource_resources_max: 1000
      get_decision_bulk_decision_requests_max: 200
```

### Entity Resolution

Root level key `entityresolution`

> **Note:** Both Entity Resolution v1 and v2 use the same configuration section. All configuration keys are shared between v1 and v2, except `cache_expiration`, which is only used in v2.

#### Shared Keys (v1 & v2)

| Field                   | Description                                                                                    | Default    | Environment Variable                                    |
| ----------------------- | ---------------------------------------------------------------------------------------------- | ---------- | ------------------------------------------------------- |
| `mode`                  | The mode in which to run ERS (`keycloak`, `claims`, `multi-strategy`, or a registered custom provider name). Matching is exact; an unrecognized value logs a warning and falls back to `keycloak`. | `keycloak` | OPENTDF_SERVICES_ENTITYRESOLUTION_MODE                  |
| `url`                   | Endpoint URL for the entity resolution service (specific to `keycloak` mode)                   | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_URL                   |
| `clientid`              | Keycloak client ID for authentication (specific to `keycloak` mode)                            | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_CLIENTID              |
| `clientsecret`          | Keycloak client secret for authentication(specific to `keycloak` mode)                         | `""`       | OPENTDF_SERVICES_ENTITYRESOLUTION_CLIENTSECRET          |
| `realm`                 | Keycloak realm for authentication (specific to `keycloak` mode)                                |            | OPENTDF_SERVICES_ENTITYRESOLUTION_REALM                 |
| `legacykeycloak`        | Enables legacy Keycloak compatibility (`/auth` as base endpoint) (specific to `keycloak` mode) | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_LEGACYKEYCLOAK        |
| `inferid.from.email`    | Infer entity IDs from email addresses (specific to `keycloak` mode)                            | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_EMAIL    |
| `inferid.from.username` | Infer entity IDs from usernames (specific to `keycloak` mode)                                  | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_USERNAME |
| `inferid.from.clientid` | Infer entity IDs from client IDs (specific to `keycloak` mode)                                 | `false`    | OPENTDF_SERVICES_ENTITYRESOLUTION_INFERID_FROM_CLIENTID |

#### Entity Resolution v1 Only

| Field              | Description | Default | Environment Variables |
| ------------------ | ----------- | ------- | --------------------- |
| *(none currently)* |             |         |                       |

#### Entity Resolution v2 Only

| Field              | Description                                                                                                            | Default  | Environment Variable |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------- | -------- | -------------------- |
| `cache_expiration` | Cache duration for entity resolution results (e.g., `30s`). Disabled if not set or zero. (specific to `keycloak` mode) | disabled |                      |
| `chain_transformers` | Ordered list of entity chain transformers applied to `CreateEntityChainsFromTokens` results. Each entry has a `name` and an optional `config` map. See [Delegation chain transformer](#delegation-chain-transformer). | none (off) |                      |

#### Example: Entity Resolution v1

```yaml
services:
  entityresolution:
    url: http://localhost:8888/auth
    clientid: "tdf-entity-resolution"
    clientsecret: "secret"
    realm: "opentdf"
    legacykeycloak: true
    inferid:
      from:
        email: true
        username: true
```

#### Example: Entity Resolution v2

```yaml
services:
  entityresolution:
    url: http://localhost:8888/auth
    clientid: "tdf-entity-resolution"
    clientsecret: "secret"
    realm: "opentdf"
    legacykeycloak: true
    inferid:
      from:
        email: true
        username: true
    cache_expiration: 30s
```

#### Delegation chain transformer

The built-in `delegation` chain transformer adds RFC 8693 delegation support to
ERS v2. It is off unless listed under `chain_transformers`. When enabled, a token
with an `act` claim produces an entity chain that contains the token's own
entities followed by one entity per actor:

- Actors are `Entity_Claims` entities. Their claims are the claims of the `act`
  object, without the nested `act`, plus a `delegation_depth` claim.
- The outermost `act` is the current actor (`delegation_depth: 1`). Nested `act`
  claims are earlier actors with increasing depth (RFC 8693 section 4.1).
- Actor ephemeral IDs are `<chain-id>-act-<depth>`.
- Tokens without an `act` claim are returned unchanged.

No protocol change is involved: actors use the existing entity types and
categories. With `actor_category: SUBJECT` the v2 PDP decides on every subject
entity, so access is permitted only when the user **and** every actor are
entitled. Write subject mappings for actors against their claims, for example
`.sub` or `.client_id`. With `actor_category: ENVIRONMENT` actors are recorded
in the chain but skipped by decisions.

In `keycloak` mode, keycloak cannot resolve `Entity_Claims` entities, so ERS
resolves them locally from their claims when any chain transformer is
configured. Keycloak still resolves the user. As in `claims` mode, this means
claims entities in caller-supplied entity chains are also taken as-is.

| Field               | Description                                                                                                                                | Default   |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------- |
| `max_depth`         | Maximum `act` nesting depth. Deeper chains are rejected.                                                                                   | `1`       |
| `actor_category`    | `SUBJECT` (actors must be entitled) or `ENVIRONMENT` (actors are recorded only).                                                           | `SUBJECT` |
| `actor_claims_from` | Name of the claim that carries the actor object.                                                                                           | `act`     |
| `require_may_act`   | Require `may_act` authorization. The token's top-level `may_act` must match the least recent (deepest) actor. Each later hop must match a `may_act` nested in the previous one, or the `may_act` inside the previous actor's `act` object. The nested forms are an OpenTDF convention; RFC 8693 defines only the top-level claim. | `false`   |

A `may_act` object matches an actor when every claim in it, other than a nested
`may_act`, equals the actor's claim of the same name. Depth, `may_act` and
malformed-claim failures fail closed: `CreateEntityChainsFromTokens` returns
`PermissionDenied` and decisions on the token fail.

```yaml
services:
  entityresolution:
    # ... provider settings (keycloak, claims, or multi-strategy) ...
    chain_transformers:
      - name: delegation
        config:
          max_depth: 1
          actor_category: SUBJECT
          require_may_act: false
```

Platforms embedding the server can also register providers and transformers in
code with `server.WithEntityResolutionProviders` and
`server.WithEntityChainTransformers`. Programmatic transformers run after those
from `chain_transformers`. A custom provider whose `ResolveEntities` cannot handle
`Entity_Claims` entities can wrap itself with
`entityresolution.WrapWithClaimsPassthrough` from `service/pkg/entityresolution`.


### Policy

Root level key `policy`

| Field                        | Description                                            | Default | Environment Variables                              |
| ---------------------------- | ------------------------------------------------------ | ------- | -------------------------------------------------- |
| `list_request_limit_default` | Policy List request limit default when not provided    | 1000    | OPENTDF_SERVICES_POLICY_LIST_REQUEST_LIMIT_DEFAULT |
| `list_request_limit_max`     | Policy List request limit maximum enforced by services | 2500    | OPENTDF_SERVICES_POLICY_LIST_REQUEST_LIMIT_MAX     |
| `namespaced_policy`          | When enabled, new actions, subject mappings, subject condition sets, and registered resources require a namespace. When disabled (default), namespace fields are accepted but not enforced — objects may be created without a namespace (legacy behavior). Non-namespaced versions are deprecated and this flag will become the default in a future version. | `false` | OPENTDF_SERVICES_POLICY_NAMESPACED_POLICY          |

New dynamic value mappings always require a namespace, regardless of `namespaced_policy`. Existing
dynamic value mappings with a null `namespace_id` remain readable and removable for backward
compatibility.

Example:

```yaml
services:
  policy:
    list_request_limit_default: 1000
    list_request_limit_max: 2500
    namespaced_policy: false
```

### Casbin Endpoint Authorization

OpenTDF uses Casbin to manage authorization policies. This document provides an overview of how to configure and manage the default authorization policy in OpenTDF.

#### Key Aspects of Authorization Configuration

1. **Username Claim**: The claim in the OIDC token used to extract a username.
2. **Group Claim**: The claim in the OIDC token used to find group claims.
3. **Client ID Claim**: The claim in the OIDC token used to extract the IdP client ID (default `azp`; see [Client ID Claim Extraction](#client-id-claim-extraction)).
4. **Map (Deprecated)**: Mapping between policy roles and IdP roles.
5. **Extension**: Policy that will extend the builtin policy.
6. **CSV**: The authorization policy in CSV format. This will override the builtin policy.
7. **Model**: The Casbin policy model. This should only be set if you have a deep understanding of how casbin works.

#### Client ID Claim Extraction

`server.auth.policy.client_id_claim` (default `azp`) supports dot notation and accepts a string or a single-element string array (e.g. single-valued `aud`). Empty, multi-element, or non-string values are rejected: normal requests still authenticate without a client ID (warning logged), while paths requiring a client ID (such as in-process KAS reauth and authorization v2 decisions) fail. For distinct per-client IDs (e.g. Casbin v2 `client:<id>` rules), use a dedicated client claim rather than a shared `aud`.

#### Configuration in opentdf-example.yaml

Below is an example configuration snippet from
opentdf-example.yaml:

```yaml
server:
  auth:
    enabled: true
    dpop:
      enforce: false
    # public_client_id: 'opentdf-public' # DEPRECATED
    audience: 'http://localhost:8080'
    issuer: http://keycloak:8888/auth/realms/opentdf
    policy:
      
      ## Deprecated
      ## Dot notation is used to access nested claims (i.e. realm_access.roles)
      claim: "realm_access.roles"

      ## Dot notation is used to access the username claim
      username_claim: "email"

      ## Dot notation is used to access the groups claim
      groups_claim: "realm_access.roles"

      # Dot notation is used to access the claim that represents the IdP client ID.
      # Accepts a string or a single-element string array (for example, a single-valued aud claim).
      client_id_claim: # azp
      
      ## Deprecated: Use standard casbin policy groupings (g, <user/group>, <role>)
      ## Maps the external role to the OpenTDF role
      ## Note: left side is used in the policy, right side is the external role
      map:
        standard: opentdf-standard
        admin: opentdf-admin

      ## Policy that will extend the builtin policy.
      extension: |
        p, role:admin, *, *, allow
        p, role:standard, policy:attributes, read, allow
        p, role:standard, policy:subject-mappings, read, allow
        g, opentdf-admin, role:admin
        g, alice@opentdf.io, role:standard

      ## Custom policy (see examples https://github.com/casbin/casbin/tree/master/examples)
      ## This will overwrite the builtin policy. Use with caution. 
      csv: |
        p, role:admin, *, *, allow
        p, role:standard, policy:attributes, read, allow
        p, role:standard, policy:subject-mappings, read, allow
        p, role:standard, policy:resource-mappings, read, allow
        p, role:standard, policy:kas-registry, read, allow
        p, role:unknown, entityresolution.EntityResolutionService.ResolveEntities, write, allow
        p, role:unknown, kas.AccessService/Rewrap, *, allow

      ## Custom model (see https://casbin.org/docs/syntax-for-models/)
      ## Avoid setting this unless you have a deep understanding of how casbin works. 
      model: |
        [request_definition]
        r = sub, res, act, obj
        
        [policy_definition]
        p = sub, res, act, obj, eft
        
        [role_definition]
        g = _, _
        
        [policy_effect]
        e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
        
        [matchers]
        m = g(r.sub, p.sub) && globOrRegexMatch(r.res, p.res) && globOrRegexMatch(r.act, p.act) && globOrRegexMatch(r.obj, p.obj)
```

#### Role Permissions

- **Admin**: Can perform all operations.
- **Standard User**: Can read.
- **Public Endpoints**: Accessible without specific roles.

#### Managing Authorization Policy

Admins can manage the authorization policy directly in the YAML configuration file. For detailed configuration options, refer to the [Casbin documentation](https://casbin.org/docs/en/syntax-for-models).

## Cache Configuration

The platform supports a cache manager to improve performance for frequently accessed data. You can configure the cache backend and its resource usage.

Root level key `cache`

| Field                | Description                                  | Default |
| -------------------- | -------------------------------------------- | ------- |
| `ristretto.max_cost` | Maximum cost for the cache (e.g. 100mb, 1gb) | `1gb`   |

Example:

```yaml
cache:
  ristretto:
    max_cost: 1gb              # Maximum cost (i.e. 1mb, 1gb) for the cache (default: 1gb)
```
