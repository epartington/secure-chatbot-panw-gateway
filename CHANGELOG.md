# Changelog

## [Unreleased]

### Changed
- `POST /api/chat` now returns HTTP `446` on guardrail blocks and passes through
  upstream `4xx`/`5xx` gateway errors (`502` on network failure) instead of
  always returning `200`.
- `Dockerfile` now runs `web_app:app` under `gunicorn` (2 workers, 32 threads,
  90s timeout, `HOME=/tmp`) as non-root UID `10001` instead of Flask's development server as
  `root`.
- `gateway_chat.py` reuses a shared `requests.Session()` for outbound HTTP
  calls and reports invalid `CHAT_MAX_TOKENS` / `REQUEST_TIMEOUT` values via
  `validate_config()` instead of raising at import time.
- `secure_chatbot_gateway.py` caps conversation history to `CHAT_MAX_HISTORY`
  and rejects `AUTH_MODE=header` at startup.

### Fixed
- `AUTH_MODE=header` now rejects whitespace-only and bare `Bearer` header values
  with HTTP `401`.
- Empty model replies on HTTP `200`/`246` (silent safety refusals or
  reasoning-only `max_tokens` truncation) now log `finish_reason`/`refusal`/
  `usage`, preserve `finish_reason` in the response, and return non-empty text
  instead of `text: ""`.

## [1.1.0] - 2026-11-19

Changes developed and validated against a real GKE deployment of this app
(behind Traefik + Okta, with a path-scoped, IP-allowlisted bypass route for
API/redteam callers), then ported back here.

### Added
- `AUTH_MODE` (`api_key` default, or `header`): lets an upstream reverse
  proxy authenticate the caller and forward a per-request bearer token
  (`AUTH_HEADER_NAME`, default `X-Auth-Request-Access-Token`) instead of a
  static `AIGW_API_KEY`. See README "Auth modes".
- `GET /healthz`: local-only liveness check for container/k8s probes — does
  not call the real gateway.
- `x-portkey-metadata.source` (`"ui"` or `"api"`): differentiates calls made
  through this app's own chat UI from direct `POST /api/chat` calls, read
  from an `X-Chatbot-Entry` header a fronting reverse proxy can set per
  route. See README "Caller-supplied attribution".
- `POST /api/chat` now honors an inbound `x-portkey-metadata` header's
  `_user` field (string only), letting a direct API caller attribute its own
  turns. Every other key in that header is ignored — `app` and `source`
  stay server-controlled.

### Fixed
- `AIGW_USER` no longer crashes at import under a UID with no `/etc/passwd`
  entry (e.g. a Kubernetes `runAsUser` securityContext) — `getpass.getuser()`
  failures now fall back to `"unknown"` instead of raising `KeyError`.

## [1.0.1] - 2026-10-22

First run against a live Prisma AIRS AI Gateway tenant (aigw.portkey.ai,
gateway 2.30.0, two PANW Prisma AIRS guardrails attached at workspace level).

### Fixed
- A denied request on hosted gateway 2.30+ comes back as HTTP 200 with the
  canned "guardrail checks ... failed" text in `choices`, zero usage and
  `model: "unknown"`, not HTTP 446. The app showed that text as an assistant
  reply. It now reads `deny: true` on the failed hook in `hook_results` and
  reports a block on either shape (`hooks.denied`).
- A 401 passed through from the provider ("anthropic error: invalid
  x-api-key") was labeled as a bad gateway key. The hint now distinguishes a
  provider-integration key problem from an "Error Code 03" gateway key problem.

### Added
- Mock gateway rule for the 200 + canned denial shape ("system prompt" in the
  prompt) and a selftest case for it.
- README note on the two denial shapes and why to key on `hook_results`.

## [1.0.0] - 2026-10-22

### Added
- Terminal chatbot (`secure_chatbot_gateway.py`) that sends each turn through
  the Prisma AIRS AI Gateway with one HTTP call and renders the gateway's
  guardrail verdicts (`hook_results`), diagnostic headers, and token usage.
- Web front end (`web_app.py` + `static/index.html`): single-page chat with a
  verdict panel, quick test prompts (benign, injection, sensitive data,
  malicious URL, malicious code), and a config/health endpoint. Runs on a
  laptop or a VM with Flask, no build step.
- Optional side-by-side comparison with a direct Prisma AIRS scan API call
  (`PANW_AI_SEC_API_KEY` + `PANW_AI_SEC_PROFILE_NAME`) for "API vs gateway"
  demos.
- `tools/mock_gateway.py`: a stand-in gateway that returns the real
  200/246/446 shapes so the UI can be tried with no tenant or keys.
- `tools/selftest.py`: starts the mock and the web app and checks every
  verdict path end to end.
- Dockerfile and docker-compose for VM deployment.

[1.0.0]: https://github.com/scthornton/secure-chatbot-panw-gateway/releases/tag/v1.0.0
