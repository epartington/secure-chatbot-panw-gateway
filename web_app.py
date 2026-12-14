#!/usr/bin/env python3
"""
Web front end for the Prisma AIRS AI Gateway chatbot.

A single-page chat UI plus JSON endpoints, all served by Flask from one
process. Nothing else to install or build. Run it on a laptop and open
http://127.0.0.1:8000, or set WEB_HOST=0.0.0.0 on a VM and open it from your
browser.

Endpoints
  GET  /            the chat page
  GET  /healthz     local-only liveness probe (unauthenticated, no gateway call)
  GET  /api/config  non-secret configuration summary + gateway health
  POST /api/chat    {"messages": [...]} -> gateway result (HTTP 446 when blocked,
                    200 otherwise; honors AUTH_MODE=header, X-Chatbot-Entry, and
                    inbound x-portkey-metadata._user)
"""

import json
import os
import uuid

from flask import Flask, jsonify, request, send_from_directory

import gateway_chat as gw

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")

MAX_HISTORY = int(os.getenv("CHAT_MAX_HISTORY", "20"))


@app.get("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/healthz")
def healthz():
    # Local-only check for k8s probes — no outbound call to the real gateway
    # (gw.gateway_health() hits an external host and shouldn't gate liveness).
    return jsonify({"status": "ok"})


@app.get("/api/config")
def api_config():
    ok, detail = gw.gateway_health()
    return jsonify({
        "config": gw.config_summary(),
        "problems": gw.validate_config(),
        "gateway_health": {"ok": ok, "detail": detail},
    })


@app.post("/api/chat")
def api_chat():
    body = request.get_json(silent=True) or {}
    messages = body.get("messages") or []
    trace_id = body.get("trace_id") or str(uuid.uuid4())

    # Keep only well-formed user/assistant turns, and only the recent ones.
    clean = [
        {"role": m["role"], "content": str(m["content"])[:20000]}
        for m in messages
        if isinstance(m, dict) and m.get("role") in ("user", "assistant") and m.get("content")
    ][-MAX_HISTORY:]
    if not clean or clean[-1]["role"] != "user":
        return jsonify({"error": "messages must end with a user turn"}), 400

    problems = gw.validate_config()
    if problems:
        return jsonify({"error": "configuration problems", "problems": problems}), 500

    override_key = None
    if gw.AUTH_MODE == "header":
        value = (request.headers.get(gw.AUTH_HEADER_NAME) or "").strip()
        if value.lower() == "bearer":
            value = ""
        elif value.lower().startswith("bearer "):
            value = value[len("bearer "):].strip()
        if not value:
            return jsonify({"error": "Not authenticated"}), 401
        override_key = value

    # X-Chatbot-Entry lets a reverse proxy in front of this app (in a deployment that puts one
    # there) distinguish its two routes — e.g. "ui" for a session-authenticated route serving this
    # app's own chat page, "api" for a separately-gated route meant for direct API callers — by
    # having the proxy set/overwrite this header per route (so it's not just echoing whatever the
    # client sent). Defaults to "ui" when nothing sets it (e.g. running locally, or behind a proxy
    # that doesn't implement this convention).
    source = "api" if request.headers.get("X-Chatbot-Entry") == "api" else "ui"

    # A direct API caller may set its own x-portkey-metadata._user for attribution (e.g. a
    # script or another service tagging its own runs) — but ONLY _user. Every other key,
    # including "app" and "source" above, stays server-controlled; an inbound x-portkey-metadata
    # is otherwise ignored, not merged, so a caller can't inject arbitrary gateway-side metadata.
    user = None
    raw_metadata = request.headers.get("x-portkey-metadata")
    if raw_metadata:
        try:
            parsed = json.loads(raw_metadata)
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict) and isinstance(parsed.get("_user"), str):
            user = parsed["_user"][:200]

    result = gw.chat(clean, trace_id=trace_id, override_key=override_key, source=source, user=user)

    # Optional side-by-side direct scan (prompt, and prompt + reply when there is one).
    prompt = clean[-1]["content"]
    result["direct"] = None
    if gw.compare_enabled():
        result["direct"] = {
            "prompt": gw.direct_airs_scan(prompt, trace_id=trace_id),
            "response": gw.direct_airs_scan(prompt, response=result["text"], trace_id=trace_id) if result["text"] else None,
        }
    # The UI reads the verdict from the JSON body (res.status/res.blocked), not the real HTTP
    # status, so it's unaffected by this. Direct API callers (e.g. a redteam harness) get 446 on
    # guardrail blocks and the upstream error status (or 502 on network failure) instead of 200.
    gw_status = result.get("status")
    if result.get("blocked"):
        http_status = 446
    elif gw_status in (200, 246):
        http_status = 200
    elif isinstance(gw_status, int) and 400 <= gw_status <= 599:
        http_status = gw_status
    else:
        http_status = 502
    return jsonify(result), http_status


if __name__ == "__main__":
    host = os.getenv("WEB_HOST", "127.0.0.1")
    port = int(os.getenv("WEB_PORT", "8000"))
    print(f"Secure chatbot web UI on http://{host}:{port}  (gateway {gw.AIGW_BASE_URL})")
    for p in gw.validate_config():
        print(f"  CONFIG PROBLEM: {p}")
    app.run(host=host, port=port, debug=os.getenv("FLASK_DEBUG") == "1")
