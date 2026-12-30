# Cloud APIM – Webhook Validator – Otoroshi plugin

An [Otoroshi](https://github.com/MAIF/otoroshi) plugin that validates webhook payloads before they reach your backend using body payload signature validation.

## How it works

The plugin is provider-agnostic: the signature header, HMAC algorithm, prefix and signing payload template are all configurable.

The plugin:

1. Reads the raw request body.
2. Optionally resolves a timestamp (from a dedicated header or extracted from the signature header via regex).
3. Builds the signing payload by applying the `signing_payload_template` (e.g. `{timestamp}.{body}` for Stripe, `v0:{timestamp}:{body}` for Slack, or plain `{body}` for most providers).
4. Computes `HMAC-<algorithm>(secret, signingPayload)` using the configured secret and algorithm.
5. Prepends the configured prefix to the hex-encoded hash to form the expected signature.
6. Optionally extracts the actual signatures from the header value using a regex (e.g. `v1=([^,]+)` for Stripe, which sends several of them while a secret is being replaced).
7. When `timestamp_tolerance` is set, refuses the webhooks whose timestamp is too far from now.
8. Compares the result (constant-time, to prevent timing attacks) against the extracted signatures, one of them being enough, or against the raw signature header value.
9. Forwards the request to your backend unchanged when the signature is valid.
10. Returns **401 Unauthorized** when the signature is missing, the timestamp cannot be resolved or is out of tolerance, or the signature is invalid.

## Create a route to receive GitHub webhooks

```shell
$ curl -X POST 'http://otoroshi-api.oto.tools:8080/api/routes' \
  -H "Content-type: application/json" \
  -u 'admin-api-apikey-id:admin-api-apikey-secret' \
  -d '{
    "name": "github-webhook-receiver",
    "frontend": {
      "domains": ["webhooks.oto.tools/github"]
    },
    "backend": {
      "targets": [{
        "hostname": "my-backend.example.com",
        "port": 443,
        "tls": true
      }]
    },
    "plugins": [
      {
        "enabled": true,
        "plugin": "cp:otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook.WebhookPayloadValidator",
        "config": {
          "secret": "your-github-webhook-secret",
          "signature_header": "X-Hub-Signature-256",
          "algorithm": "HmacSHA256",
          "prefix": "sha256="
        }
      }
    ]
  }'
```

## Create a route to receive YouSign webhooks

```shell
$ curl -X POST 'http://otoroshi-api.oto.tools:8080/api/routes' \
  -H "Content-type: application/json" \
  -u 'admin-api-apikey-id:admin-api-apikey-secret' \
  -d '{
    "name": "yousign-webhook-receiver",
    "frontend": {
      "domains": ["webhooks.oto.tools/yousign"]
    },
    "backend": {
      "targets": [{
        "hostname": "my-backend.example.com",
        "port": 443,
        "tls": true
      }]
    },
    "plugins": [
      {
        "enabled": true,
        "plugin": "cp:otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook.WebhookPayloadValidator",
        "config": {
          "secret": "your-yousign-webhook-secret",
          "signature_header": "X-Yousign-Signature-256",
          "algorithm": "HmacSHA256",
          "prefix": "sha256="
        }
      }
    ]
  }'
```

## Create a route to receive Stripe webhooks

Stripe signs the payload as `{timestamp}.{body}` and sends the signature as `t=<timestamp>,v1=<sig>` in the `Stripe-Signature` header. Both the timestamp and the signature must be extracted from that header with a regex.

```shell
$ curl -X POST 'http://otoroshi-api.oto.tools:8080/api/routes' \
  -H "Content-type: application/json" \
  -u 'admin-api-apikey-id:admin-api-apikey-secret' \
  -d '{
    "name": "stripe-webhook-receiver",
    "frontend": {
      "domains": ["webhooks.oto.tools/stripe"]
    },
    "backend": {
      "targets": [{
        "hostname": "my-backend.example.com",
        "port": 443,
        "tls": true
      }]
    },
    "plugins": [
      {
        "enabled": true,
        "plugin": "cp:otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook.WebhookPayloadValidator",
        "config": {
          "secret": "whsec_your-stripe-webhook-secret",
          "signature_header": "Stripe-Signature",
          "algorithm": "HmacSHA256",
          "prefix": "",
          "signing_payload_template": "{timestamp}.{body}",
          "timestamp_extraction_regex": "t=([^,]+)",
          "timestamp_tolerance": 300,
          "signature_extraction_regex": "v1=([^,]+)"
        }
      }
    ]
  }'
```

## Create a route to receive Slack webhooks

Slack signs the payload as `v0:{timestamp}:{body}` and sends the timestamp in a separate `X-Slack-Request-Timestamp` header. The signature header value is `v0=<sig>`.

```shell
$ curl -X POST 'http://otoroshi-api.oto.tools:8080/api/routes' \
  -H "Content-type: application/json" \
  -u 'admin-api-apikey-id:admin-api-apikey-secret' \
  -d '{
    "name": "slack-webhook-receiver",
    "frontend": {
      "domains": ["webhooks.oto.tools/slack"]
    },
    "backend": {
      "targets": [{
        "hostname": "my-backend.example.com",
        "port": 443,
        "tls": true
      }]
    },
    "plugins": [
      {
        "enabled": true,
        "plugin": "cp:otoroshi_plugins.com.cloud.apim.otoroshi.plugins.webhook.WebhookPayloadValidator",
        "config": {
          "secret": "your-slack-signing-secret",
          "signature_header": "X-Slack-Signature",
          "algorithm": "HmacSHA256",
          "prefix": "v0=",
          "signing_payload_template": "v0:{timestamp}:{body}",
          "timestamp_header": "X-Slack-Request-Timestamp",
          "timestamp_tolerance": 300
        }
      }
    ]
  }'
```

## Plugin configuration

| Field                        | Type     | Required | Default                  | Description                                                                                                                          |
|------------------------------|----------|----------|--------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| `secret`                     | `string` | yes      | –                        | The HMAC secret shared with the webhook provider.                                                                                    |
| `signature_header`           | `string` | no       | `X-Hub-Signature-256`    | Name of the HTTP header that carries the signature.                                                                                  |
| `algorithm`                  | `string` | no       | `HmacSHA256`             | Java HMAC algorithm name. Supported values: `HmacSHA256`, `HmacSHA512`, `HmacSHA384`, `HmacSHA1`.                                   |
| `prefix`                     | `string` | no       | derived from `algorithm` | String prepended to the hex hash before comparison (e.g. `sha256=`). Use `""` when the comparison value is raw hex (Stripe).         |
| `signing_payload_template`   | `string` | no       | `{body}`                 | Template for the HMAC input. Supports `{body}` (raw body) and `{timestamp}`. Examples: `{timestamp}.{body}` (Stripe), `v0:{timestamp}:{body}` (Slack). |
| `timestamp_header`           | `string` | no       | `""`                     | Name of a separate HTTP header containing the timestamp (e.g. `X-Slack-Request-Timestamp` for Slack).                               |
| `timestamp_extraction_regex` | `string` | no       | `""`                     | Regex with one capture group to extract the timestamp from the **signature header** value (e.g. `t=([^,]+)` for Stripe).             |
| `timestamp_tolerance`        | `number` | no       | `0`                      | How far from now the timestamp can be, in seconds, before or after (e.g. `300`). `0` accepts a webhook whatever its age. Needs `{timestamp}` in `signing_payload_template`. |
| `signature_extraction_regex` | `string` | no       | `""`                     | Regex with one capture group to extract the actual signature from the **signature header** value (e.g. `v1=([^,]+)` for Stripe). Every match is tried. When empty the full header value is used. |

```json
{
  "secret": "your-webhook-secret",
  "signature_header": "X-Hub-Signature-256",
  "algorithm": "HmacSHA256",
  "signing_payload_template": "{body}",
  "timestamp_header": "",
  "timestamp_extraction_regex": "",
  "timestamp_tolerance": 0,
  "signature_extraction_regex": ""
}
```

### Algorithm / prefix defaults

| `algorithm`  | Default `prefix` |
|--------------|-----------------|
| `HmacSHA256` | `sha256=`       |
| `HmacSHA512` | `sha512=`       |
| `HmacSHA384` | `sha384=`       |
| `HmacSHA1`   | `sha1=`         |

## Responses

| Status | Body                                           | Meaning |
|--------|------------------------------------------------|---------|
| forwarded to backend | –                                              | Signature is valid, request is passed through unchanged. |
| `401 Unauthorized` | `{ "error": "missing xxxx header" }`           | The signature header was not present in the incoming request. |
| `401 Unauthorized` | `{ "error": "missing timestamp" }`             | The timestamp could not be resolved (missing header or regex did not match), or `timestamp_tolerance` is set and `signing_payload_template` has no `{timestamp}`. |
| `401 Unauthorized` | `{ "error": "invalid timestamp" }`             | `timestamp_tolerance` is set and the timestamp is not a number of seconds or milliseconds since 1970. |
| `401 Unauthorized` | `{ "error": "timestamp out of tolerance" }`    | The timestamp is further from now than `timestamp_tolerance`. |
| `401 Unauthorized` | `{ "error": "invalid signature" }`             | The computed HMAC does not match the header value. |
| `401 Unauthorized` | `{ "error": "webhook secret not configured" }` | The plugin `secret` field is empty. |
| `401 Unauthorized` | `{ "error": "invalid webhook configuration" }` | The `algorithm` does not exist, or a regex or the `timestamp_tolerance` cannot be read: the logs say which. |


## Security notes

- The plugin uses **constant-time byte comparison** (`MessageDigest.isEqual`) to prevent timing-based side-channel attacks.
- Set `timestamp_tolerance` when the provider signs a timestamp (Stripe and Slack do, and use 5 minutes in their documentation): a webhook that somebody has seen cannot be sent again later. Within the tolerance a webhook can still come twice, so your backend should look at its identifier.

## Build

```shell
sbt package
```

The resulting jar is placed in `target/scala-3.8.4/otoroshi-plugin-webhook-validator_3-dev.jar`.

Copy it to your Otoroshi `plugins/` directory (or reference it via the classpath loader) and restart Otoroshi.
