# Webhook Barrelman

<a href="#contributors"><img src="https://img.shields.io/badge/all_contributors-0-orange.svg?style=flat-square" alt="All Contributors"></a>

POSTs (or PUTs) each alert as a JSON body to a configured URL — for chat systems, incident tools, automation endpoints, or anything that accepts webhooks.

Request headers: `Content-Type: application/json`, your custom `headers`, and — when a `secret` is set — `X-HarborMaster-Signature: <hex HMAC-SHA256 of the raw body>`.

Payload (the full alert):

```json
{
  "id": "9f2c…",
  "event": "job.failed",
  "severity": "critical",
  "title": "deploy failed on edge-1",
  "body": "…job error or rendered template…",
  "clusterId": "…",
  "clusterName": "edge-1",
  "domain": "prod",
  "jobId": "…",
  "action": "deploy",
  "error": "…",
  "timestamp": "2026-12-13T10:00:00Z",
  "labels": {"state": "failed", "action": "deploy", "domain": "prod", "scope": "cluster"}
}
```

## Installation via HarborMaster CLI

Install this barrelman into HarborMaster from its GitHub release
(SHA-256-verified) with one command:

```bash
harbormaster barrelman install goharbormaster/barrelmen-webhook
# or by bare name via the plugin index (latest release):
harbormaster barrelman install webhook
```

Requires the `barrelmen:manage` permission on the HarborMaster server.
Afterwards the barrelman appears in the Barrelmen view — configure its
connection and routing in Settings → Barrelmen (global scope), a domain's
detail view, or a cluster's Barrelmen tab. Building from source is covered
below.

## Connection fields

| Field | Required | Default | Description |
|---|---|---|---|
| `url` | yes | — | Endpoint URL, e.g. `https://hooks.example.com/alerts` |
| `method` | no | `POST` | `POST` or `PUT` |
| `headers` | no | — | Extra headers as a JSON object string, e.g. `{"Authorization":"Bearer …","X-Team":"ops"}` |
| `secret` | no | — | HMAC-SHA256 signing secret; when set, the hex signature of the exact request body is sent as `X-HarborMaster-Signature` |

## Setup

1. Verify the signature on the receiving side before trusting payloads:

   ```go
   mac := hmac.New(sha256.New, []byte(secret))
   mac.Write(rawBody)
   expected := hex.EncodeToString(mac.Sum(nil))
   // compare with r.Header.Get("X-HarborMaster-Signature") using hmac.Equal
   ```

2. In HarborMaster, add this barrelman to a scope (Settings → Barrelmen for the global scope, a domain detail, or a cluster's Barrelmen tab), fill in `url` (and `secret`/`headers` as needed), add a routing rule targeting `webhook`, and use the editor's **Send test alert** button to verify delivery (any non-2xx response is reported as a delivery failure).

## Example rule

```json
{
  "name": "all-prod-events",
  "events": ["job.*"],
  "domains": ["prod"],
  "targets": ["webhook"]
}
```

## Binary

Built by `cmd/tools/buildplugins` into `plugins/barrelmen/<os>/<arch>/webhook.hbp` (+ this README as `webhook.md`) like every plugin, or upload the binary in the Barrelmen view / `harbormaster barrelman install`.

## Notes

- **Scopes are unique:** point each scope at its own endpoint/secret. Settings never inherit between scopes.
- **Message templates:** the reserved `template` connection key (same editor) replaces the alert `body` field with a Go `text/template` rendering over the alert fields (`.Title`, `.Severity`, `.Domain`, `.Labels.scope`, …) — see the [Barrelmen documentation](../../../docs/barrelmen.md#message-templates). The rest of the JSON payload is unchanged.
- Requests time out after 30s; the host retries a failed delivery once.
- The secret and any credential headers are stored write-only (redacted in API responses).


## Contributors

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!
