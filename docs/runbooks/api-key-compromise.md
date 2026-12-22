# Runbook: API key and webhook secret compromise

This runbook covers detecting, containing, rotating, and verifying recovery from
a compromised Observatory API key or webhook signing secret. Commands use
placeholders such as `<API_BASE>`, `<ADMIN_KEY>`, and `<KEY_ID>`; substitute the
values for your deployment.

Current capabilities are called out explicitly. Where an automated capability
does not exist (atomic key rotation, webhook secret rotation, persistent audit
logs, or CLI wiring for `FileKeyStore`), the manual step is described instead.

## Scope and current behavior

- **API keys**: only a SHA-256 hash is stored. The plaintext `sco_<id>_<secret>`
  is returned once when the key is created by `POST /api/v1/keys` and is never
  returned by list/read operations.
- **Key metadata**: listing returns `id`, `role`, optional `scopes`, `label`,
  and `revoked`. Hashes and plaintext are never serialized in responses.
- **Key store persistence**: the HTTP API supports a pluggable `KeyStore`. The
  CLI `api serve` always constructs the in-memory `ApiKeyStore`, and has no
  key-store path flag. Keys created through the API or configured with `--key`
  exist in process memory only and are lost on restart; `--key` entries are
  re-registered from the launch arguments on every start. Library embedders can
  pass `observatory_platform::FileKeyStore::open(path)` to
  `Api::with_key_store`/`Api::with_stores`; it persists only ids, hashes, roles,
  scopes, labels, and revocation state, never plaintext.
- **Revocation**: `DELETE /api/v1/keys/{id}` revokes a key immediately; the next
  request using it receives `401 unauthorized`. Revocation state survives a
  restart only when a `FileKeyStore` is used (and then persists to its file).
- **Audit events**: privileged actions are recorded in a bounded, in-memory log
  (1024 events, oldest evicted). Events contain `schema_version`, `timestamp`,
  `actor` (public key id), `action`, `resource`, `outcome`, and `request_id`,
  and are redacted before display. Relevant actions include `key.create`,
  `key.revoke`, `key.role_change`, `auth.failure`, `auth.forbidden`,
  `analysis.run`, `job.cancel`, and `request.rate_limited`. The log is lost on
  restart; there is no persistent audit sink or per-key activity history.
- **Webhook secrets**: the signing secret is returned once by
  `POST /api/v1/webhooks`; get/list/update responses never include it. There is
  no dedicated webhook secret-rotation endpoint. `PATCH` can set `active: false`
  to stop deliveries; `DELETE` removes the subscription and its secret.
  Webhooks are persisted only when the project config sets
  `api.webhook_store_path`; that JSON file stores signing secrets and should be
  protected as a secret. Without it, webhooks are in memory and lost on restart.
- **Metrics**: `GET /api/v1/metrics` (or `?format=json`) exposes process-local
  aggregate counters such as `auth_failures_total` and per-route status counts,
  but no per-key or secret data.

## 1. Detect and identify

1. Treat any of the following as suspected compromise: a key or webhook secret
   appearing in logs, CI output, shell history, a ticket, or a public
   repository; unexpected `auth.failure`/`auth.forbidden` spikes; unexpected
   `key.create` or `key.revoke` events; or unexplained `analysis.run` activity
   by an `actor` key id.
2. Query aggregate counters (public):

   ```bash
   curl -sS "$API_BASE/api/v1/metrics?format=json"
   ```

3. If you have an admin key (`admin` role or a key scoped with `manage_keys`),
   list key metadata. Pagination uses `limit` (1-1000, default 100) and
   `cursor`; the response `data` is a `Page` with `items`, `count`, `has_more`,
   and `next_cursor`:

   ```bash
   curl -sS "$API_BASE/api/v1/keys?limit=100" \
     -H "X-API-Key: $ADMIN_KEY"
   ```

   Identify the suspect key by its public `id`, `label`, `role`, `scopes`, and
   `revoked` state. Do not expect a hash or plaintext in the response; neither
   is returned by design.
4. Inspect recent audit events (requires `manage_keys`):

   ```bash
   curl -sS "$API_BASE/api/v1/audit/events?limit=1000" \
     -H "X-API-Key: $ADMIN_KEY"
   ```

   Events are returned oldest-first as a `Page` (`items`, `count`, `has_more`,
   `next_cursor`); follow `next_cursor` with `&cursor=<value>` when the log
   spans more than one page (the maximum `limit` is 1000 and the in-memory log
   holds 1024 events). Filter mentally or with `jq` on `action`, `actor` (key
   id), `resource`, `outcome`, and `request_id`. Remember the log is bounded and
   in-memory, so restart loses evidence; export what you need before restarting.
5. Correlate `X-Request-Id` response headers with audit event `request_id`
   values when reviewing edge/proxy logs. The bundled adapter emits
   `X-Request-Id` on every response.
6. For webhooks, list subscriptions (requires `manage_webhooks`, i.e.
   `maintainer` or `admin`). Responses include `id`, `url`, `events`, and
   `active`, but never the signing secret:

   ```bash
   curl -sS "$API_BASE/api/v1/webhooks?limit=100" \
     -H "X-API-Key: $ADMIN_KEY"
   ```

   A subscription that is no longer recognized, or whose receiver endpoint was
   changed unexpectedly, should be treated as compromised.

## 2. Contain

Choose the fastest safe action for the compromised credential.

### Revoke an API key through the API

Requires `manage_keys` (`admin` role, or a key whose role and scopes include
`manage_keys`):

```bash
curl -sS -X DELETE "$API_BASE/api/v1/keys/$KEY_ID" \
  -H "X-API-Key: $ADMIN_KEY"
```

Expected success response (`200`):

```json
{
  "schema_version": "1.1",
  "kind": "api_key_revoked",
  "tool": "stellar-contract-platform",
  "version": "0.1.0",
  "data": { "id": "<KEY_ID>", "revoked": true }
}
```

Unknown ids return `404` with `code: "not_found"`. Revoked keys receive
`401 unauthorized` on subsequent requests. If the compromised key itself was
the only admin key, create or register a replacement admin key first (see
Rotation) or restart with a fresh `--key admin:sco_<id>_<secret>`.

### Revoke or replace CLI-registered keys

`api serve` accepts repeatable `--key ROLE:PLAINTEXT` flags with roles `viewer`,
`developer`, `maintainer`, or `admin`; these keys are labeled `cli` at startup.

1. Stop the server.
2. Remove the compromised `--key` argument from the launch command,
   container definition, or orchestrator secret mapping. If the key was supplied
   through an environment variable wrapper (as in the container docs), rotate
   the underlying secret in the secret store and update the variable.
3. Regenerate any replacement key with `POST /api/v1/keys` or by providing a
   new `--key` value, then restart. A restart also clears all in-memory keys
   and audit events, so plan to re-register every required key in the launch
   arguments.
4. Never start with `--no-auth` as a containment shortcut on a reachable
   interface; it disables authentication for all routes.

If you run an embedder using `FileKeyStore`, do not rely on restart alone:
call the revocation API (which persists the `revoked: true` state), or remove
the compromised record before restarting. Back up the key store file before any
manual intervention; it contains hashes and metadata, not plaintext.

### Contain a webhook secret

Requires `manage_webhooks` (`maintainer` or `admin`).

- Pause deliveries while investigating:

  ```bash
  curl -sS -X PATCH "$API_BASE/api/v1/webhooks/$WEBHOOK_ID" \
    -H "X-API-Key: $ADMIN_KEY" \
    -H "Content-Type: application/json" \
    -d '{"active":false}'
  ```

- Delete the compromised subscription (removes the stored secret immediately):

  ```bash
  curl -sS -X DELETE "$API_BASE/api/v1/webhooks/$WEBHOOK_ID" \
    -H "X-API-Key: $ADMIN_KEY"
  ```

If webhooks are file-backed (`api.webhook_store_path`), deletion is persisted
to the file. If they are in-memory, deletion is immediate and also lost on
restart.

## 3. Rotate

There is no atomic rotate endpoint or CLI command for API keys yet; rotation is
a manual create-then-revoke sequence. Atomic key rotation is tracked separately.
Similarly, there is no dedicated webhook secret-rotation endpoint; rotate a
webhook by creating a new subscription (new secret) and deleting the old one.

### API key rotation (create new, deploy, revoke old)

1. Create a replacement key with the same role, optional scopes, and a new
   label (for example `ci-rotated-<date>`). Requires `manage_keys`:

   ```bash
   curl -sS -X POST "$API_BASE/api/v1/keys" \
     -H "X-API-Key: $ADMIN_KEY" \
     -H "Content-Type: application/json" \
     -d '{"role":"developer","label":"ci-rotated-2026-01","scopes":["run_analysis"]}'
   ```

   The response (`201`, `kind: "api_key"`) includes `id`, `role`, `scopes`,
   `label`, `plaintext`, and a note that the plaintext is shown once. Store it
   directly in your secret manager; do not paste it into logs or tickets.
   `scopes`, when present, must be a subset of the role's permissions; omit it
   to grant the full role.
2. Deploy the new key to consumers and verify they succeed.
3. Revoke the old key (`DELETE /api/v1/keys/$OLD_KEY_ID`).
4. If the compromised key was registered through CLI `--key`, update the
   launch arguments/secret mapping to the new value and restart so the old
   value is no longer accepted.
5. If you use `FileKeyStore`, confirm the new key and old revocation survived a
   controlled restart (or verify through `GET /api/v1/keys` that the old id is
   `revoked: true`).

### Webhook secret rotation (recreate)

1. Create a new subscription to the same URL and events
   (`POST /api/v1/webhooks`, requires `manage_webhooks`):

   ```bash
   curl -sS -X POST "$API_BASE/api/v1/webhooks" \
     -H "X-API-Key: $ADMIN_KEY" \
     -H "Content-Type: application/json" \
     -d '{"url":"https://example.com/hook","events":["analysis_completed"]}'
   ```

   The response (`201`, `kind: "webhook"`) includes `secret` once. URLs must use
   `https` and must not embed credentials.
2. Deploy the new secret to the receiving service so it accepts signatures from
   the new secret (and, during overlap, optionally the old one for in-flight
   retries).
3. Delete the old subscription so deliveries stop using the compromised secret.
4. The secret is used as `X-Observatory-Signature: sha256=<hex>` over
   `<timestamp>.<body>` with `X-Observatory-Timestamp`; see
   [webhooks.md](../webhooks.md). Receivers should verify in constant time,
   reject stale timestamps, and deduplicate on `X-Observatory-Delivery-Id`.

## 4. Verify and audit

1. Confirm the old key is rejected (`401` with `code: "unauthorized"`):

   ```bash
   curl -sS -o /dev/null -w '%{http_code}\n' \
     "$API_BASE/api/v1/contracts/inspect" \
     -H "X-API-Key: $COMPROMISED_KEY" \
     -H "Content-Type: application/json" \
     -d '{"wasm_base64":"AA=="}'
   ```

2. Confirm the replacement key works for its intended permission and fails with
   `403 forbidden` for permissions outside its role/scopes.
3. Re-read `GET /api/v1/keys` and verify the compromised id shows
   `"revoked": true` (while the process remains up, or after restart with a
   persistent store) and that no unexpected keys remain.
4. Re-read `GET /api/v1/audit/events` (admin) and look for `key.revoke`,
   `auth.failure`, `auth.forbidden`, and unexpected `key.create` or
   `analysis.run` actions. Preserve exported events outside the process before
   any restart.
5. Confirm webhook state: old subscription is absent (or `active: false` while
   draining), new subscription is active with the expected `url` and `events`,
   and a test delivery verifies with the new secret.
6. Check metrics (`auth_failures_total`, route status counts) for a return to
   expected baseline.

## 5. Post-incident follow-up checklist

- [ ] Compromised API key revoked, removed from launch arguments, or deleted
      from the persistent key store; replacement key created and deployed.
- [ ] Compromised webhook secret removed by deleting the subscription (or
      subscription paused while a replacement is created and cut over).
- [ ] Every consumer that used the compromised credential updated to the new
      credential; no secret committed, logged, or left in shell history.
- [ ] `GET /api/v1/keys` reviewed; unknown keys removed, roles and scopes
      minimized, labels updated for traceability.
- [ ] Audit events and request ids reviewed and exported; note that the
      in-memory audit log is bounded (1024 entries) and lost on restart.
- [ ] Restart behavior understood: in-memory CLI keys/webhooks and audit events
      are recreated/lost on restart; file-backed webhooks (`api.webhook_store_path`)
      and library `FileKeyStore` keys/revocations survive.
- [ ] `--no-auth` confirmed absent from production launch commands;
      `api.require_auth` remains enabled.
- [ ] Secret ownership, access controls, and redaction in CI/monitoring
      improved to prevent recurrence; incident record updated with timeline,
      key ids, and follow-up owners.
