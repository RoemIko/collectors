# OpenAEV Elastic Security Collector

An Elastic Security integration for OpenAEV that validates security expectations by querying the
Elastic Security detection alerts indices and correlating matching alerts back to OpenAEV injects.

**Note**: Requires read access to an Elasticsearch cluster running Elastic Security (Elastic Defend
detection alerts).

## Overview

This collector validates OpenAEV expectations by querying your Elasticsearch cluster for matching
Elastic Security detection alerts (`.alerts-security.alerts-*`) through the Elasticsearch Search API.
When OpenAEV runs security exercises, the collector checks whether the expected security activity was
detected (or prevented) by Elastic Security, providing visibility into your detection and prevention
capabilities.

Correlation to a specific OpenAEV inject is done through the implant process naming convention:
OpenAEV implants run under a process named `oaev-implant-<inject-id>`. The collector looks for this
process name across the relevant Elastic Common Schema (ECS) process fields (e.g. `process.name`,
`process.parent.name`, `process.command_line`) to tie an alert to the inject that produced it.

The collector reports two outcomes:

- **Detection** — an Elastic Security detection alert matched the inject. This is the primary,
  validated path.
- **Prevention** — an alert whose `event.type` indicates the action was blocked/denied (see
  *Known limitations* below).

## Features

- **Detection Validation**: Queries Elastic Security detection alerts to verify security detections.
- **Inject Correlation**: Matches alerts to injects via the `oaev-implant-<inject-id>` process name
  found across ECS process fields.
- **Prevention Mapping**: Maps blocked/denied alerts (`event.type` containing `denied`) to a
  Prevention outcome.
- **Retry Mechanism**: Built-in retry logic with a configurable offset to handle alert ingestion
  latency.
- **Trace Generation**: Creates detailed traces with links back to the Elasticsearch results.
- **Flexible Configuration**: Supports YAML, environment variables, and multiple deployment
  scenarios.

## Requirements

- OpenAEV Platform
- An Elasticsearch cluster running Elastic Security (Elastic Defend)
- Python 3.11+ (for manual deployment)
- A dedicated, read-only Elasticsearch API key (see *Security* below)

## Configuration

There are a number of configuration options, which are set either in `docker-compose.yml` (for
Docker) or in `config.yml` (for manual deployment).

The collector supports multiple configuration sources in order of precedence:
1. Environment variables
2. YAML configuration file (`src/config.yml`)
3. Default values

### OpenAEV environment variables

| Parameter         | config.yml        | Docker environment variable | Mandatory | Description                                           |
|-------------------|-------------------|-----------------------------|-----------|-------------------------------------------------------|
| OpenAEV URL       | openaev.url       | `OPENAEV_URL`               | Yes       | The URL of the OpenAEV platform.                      |
| OpenAEV Token     | openaev.token     | `OPENAEV_TOKEN`             | Yes       | The default admin token set in the OpenAEV platform.  |
| OpenAEV Tenant ID | openaev.tenant_id | `OPENAEV_TENANT_ID`         | No        | Identifier of the tenant within the OpenAEV platform. |

> ⚠️ Warning ⚠️
>
> The `tenant_id` parameter is a new configuration option. A period of backward compatibility is ensured: if this key is not defined,
> existing configurations will not be affected, and the default value will be `None`. However, if a value is provided, it will be
> validated by Pydantic and must conform to a valid UUID format, otherwise, a validation error will be returned.

### Base collector environment variables

| Parameter        | config.yml          | Docker environment variable | Default                                              | Mandatory | Description                                                                                   |
|------------------|---------------------|-----------------------------|------------------------------------------------------|-----------|-----------------------------------------------------------------------------------------------|
| Collector ID     | collector.id        | `COLLECTOR_ID`              | elastic-security--0b13e3f7-5c9e-46f5-acc4-33032e9b4921 | Yes       | A unique `UUIDv4` identifier for this collector instance.                                     |
| Collector Name   | collector.name      | `COLLECTOR_NAME`            | Elastic Security                                     | No        | Name of the collector.                                                                        |
| Collector Period | collector.period    | `COLLECTOR_PERIOD`          | PT1M                                                 | No        | Collection interval (ISO 8601 format).                                                        |
| Log Level        | collector.log_level | `COLLECTOR_LOG_LEVEL`       | error                                                | No        | Determines the verbosity of the logs. Options are `debug`, `info`, `warn`, or `error`.        |
| Platform         | collector.platform  | `COLLECTOR_PLATFORM`        | EDR                                                  | No        | Type of security platform this collector works for. One of: `EDR, XDR, SIEM, SOAR, NDR, ISPM` |

### Collector extra parameters (Elastic Security) environment variables

| Parameter      | config.yml                       | Docker environment variable | Default                          | Mandatory | Description                                                                              |
|----------------|----------------------------------|-----------------------------|----------------------------------|-----------|------------------------------------------------------------------------------------------|
| Elastic URL    | elastic_security.url             | `ELASTIC_URL`               | http://elastic.company.com:9200  | Yes       | Base URL of the Elasticsearch cluster (e.g. `http://10.0.4.98:9200`).                    |
| API Key        | elastic_security.api_key         | `ELASTIC_API_KEY`           |                                  | Yes       | Base64 `id:api_key` used in the `Authorization: ApiKey <key>` header. Treat as a secret. |
| Alerts Index   | elastic_security.alerts_index    | `ELASTIC_ALERTS_INDEX`      | .alerts-security.alerts-default  | No        | Index or alias holding Elastic Security detection alerts.                                |
| Time Window    | elastic_security.time_window     | `ELASTIC_TIME_WINDOW`       | PT45M                            | No        | Lookback window for alert searches (ISO 8601 duration).                                  |
| Verify TLS     | elastic_security.verify_tls      | `ELASTIC_VERIFY_TLS`        | true                             | No        | Verify TLS certificates (set `false` for self-signed/HTTP).                              |
| Max Retry      | elastic_security.max_retry       | `ELASTIC_MAX_RETRY`         | 3                                | No        | Maximum retry attempts after the initial search returns no results.                      |
| Offset         | elastic_security.offset          | `ELASTIC_OFFSET`            | PT30S                            | No        | Delay between retries to account for alert ingestion latency (ISO 8601 duration).        |
| Query Template | elastic_security.query_template  | `ELASTIC_QUERY_TEMPLATE`    | *(default query)*                | No        | Optional JSON ES query body template with placeholders. Leave empty for the default.     |

## Security

This collector only needs to **read** detection alerts. Provision a **dedicated, read-only
Elasticsearch API key** for it — do **not** use a superuser key or cluster-admin credentials.

The API key should be scoped to the minimum privileges required:

- `read` and `view_index_metadata` index privileges
- on the `.alerts-security.alerts-*` indices (or the specific `ELASTIC_ALERTS_INDEX` you configure)

Example role definition (`elastic-security-collector-ro`):

```json
{
  "indices": [
    {
      "names": [".alerts-security.alerts-*"],
      "privileges": ["read", "view_index_metadata"]
    }
  ]
}
```

### Creating the read-only API key, step by step

You only do this once. Run it as a user who is allowed to manage API keys (e.g. a one-off use of
an admin credential to *mint* the scoped key — the collector itself then never uses admin rights).

**Option A — single Elasticsearch API call (recommended, fully reproducible).**
The `role_descriptors` field inlines the least-privilege role, so you don't need to create a
separate role first:

```bash
curl -s -X POST "$ELASTIC_URL/_security/api_key" \
  -H "Content-Type: application/json" \
  -u 'elastic:<admin-password>' \
  -d '{
    "name": "openaev-elastic-security-collector",
    "role_descriptors": {
      "elastic-security-collector-ro": {
        "cluster": [],
        "indices": [
          {
            "names": [".alerts-security.alerts-*"],
            "privileges": ["read", "view_index_metadata"]
          }
        ]
      }
    }
  }'
```

The response looks like:

```json
{ "id": "AbCdEf...", "name": "openaev-elastic-security-collector", "api_key": "x9Y...", "encoded": "QWJDZEVm...==" }
```

- If the response includes an **`encoded`** field, that value is already the Base64 `id:api_key`
  the collector needs — set `ELASTIC_API_KEY` to it directly.
- If your Elastic version does **not** return `encoded`, build it yourself from `id` and `api_key`:

  ```bash
  echo -n '<id>:<api_key>' | base64 -w0
  ```

  Use that Base64 string as `ELASTIC_API_KEY`. (The collector sends it as `Authorization: ApiKey <ELASTIC_API_KEY>`.)

**Option B — Kibana UI.** Stack Management → Security → **API keys** → *Create API key* →
give it a name, toggle **Restrict privileges**, and paste the `role_descriptors` object from
Option A. Copy the **Base64** form of the key when shown (you cannot retrieve it again later) and
set it as `ELASTIC_API_KEY`.

**Verify the key works and is correctly scoped** before deploying:

```bash
# Should return 200 and a count (read works on the alerts indices)
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: ApiKey $ELASTIC_API_KEY" \
  "$ELASTIC_URL/.alerts-security.alerts-*/_count"

# Should be FORBIDDEN (403) — proves the key is NOT over-privileged
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: ApiKey $ELASTIC_API_KEY" \
  "$ELASTIC_URL/_cluster/health"
```

Pass the resulting Base64 `id:api_key` value via `ELASTIC_API_KEY` (and keep it out of source
control — use a Docker secret or environment substitution such as `${ELASTIC_API_KEY}`).

**Rotation.** To revoke a key later: `DELETE /_security/api_key` with `{"name": ["openaev-elastic-security-collector"]}`,
or invalidate it from the Kibana API keys page, then mint a fresh one with the steps above.

## Known limitations

- **Prevention mapping is heuristic.** Prevention is inferred from `event.type` containing `denied`.
  This follows the Elastic Defend convention and has been validated against cluster-wide block
  alerts, but it has **not** yet been validated end-to-end against an OpenAEV-triggered *prevented*
  alert. Treat Prevention results as best-effort.
- **Detection is the primary validated path.** Detection correlation via the
  `oaev-implant-<inject-id>` process name is the path that has been validated end-to-end.
- **`.env.sample`** may still contain stale Splunk placeholders — it is being cleaned up separately
  and does not affect runtime behaviour.

## API Permissions and Endpoints Used

- **API Permissions Required:**
  - `read` and `view_index_metadata` on `.alerts-security.alerts-*`
- **API Endpoints Used:**
  - `POST /<alerts_index>/_search`
- **Reference:** [Elastic Security](https://www.elastic.co/security)
