#!/usr/bin/env python3
"""
ACP v0.1 - Agent Call Protocol gateway.

An application calls an agent the way it would call a model provider:
submit a task, get a result, keep context across calls with a server-minted
handle. The app holds no model key; it holds a capability.

Wire:      MCP 2026-07-28 (Streamable HTTP, stateless, tools/call,
           server/discover, multi round-trip requests).
Auth:      OAuth 2.1 bearer profile (protected resource metadata,
           scope challenges) with a capability token as the access token.
ACP layer: task submit / task get / context handle - the part MCP does not
           define, modelled on A2A's message/send + tasks/get.

Stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PROTO = "2026-07-28"
SERVER_NAME = "acp-gateway"
SERVER_VERSION = "1.2.0"

ROOT = os.environ.get("ACP_ROOT", "/data/acp")
CFG_DIR = os.path.join(ROOT, "config")
DATA_DIR = os.path.join(ROOT, "data")
WORK_DIR = os.path.join(ROOT, "workspace")
DB_PATH = os.path.join(DATA_DIR, "acp.db")
AUDIT_PATH = os.path.join(DATA_DIR, "audit.jsonl")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(WORK_DIR, exist_ok=True)

PUBLIC_BASE = os.environ.get("ACP_PUBLIC_BASE", "http://127.0.0.1:4100").rstrip("/")
RESOURCE = PUBLIC_BASE + "/mcp"
MAIN_PORT = int(os.environ.get("ACP_PORT", "4100"))

_lock = threading.Lock()


def load_config():
    path = os.path.join(CFG_DIR, "config.json")
    if not os.path.exists(path):
        os.makedirs(CFG_DIR, exist_ok=True)
        cfg = {"handle_key": secrets.token_hex(32), "bridge_key": secrets.token_hex(32),
               "default_brain": "stub", "bridge_enabled": True, "bridge_wait_seconds": 90}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(path, 0o600)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_issuers():
    path = os.path.join(CFG_DIR, "issuers.json")
    if not os.path.exists(path):
        os.makedirs(CFG_DIR, exist_ok=True)
        data = {"sys_demo": {"iss": "sys:demo-app", "name": "demo application",
                             "secret": secrets.token_hex(32)}}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.chmod(path, 0o600)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


CONFIG = load_config()
ISSUERS = load_issuers()

# WASLA/1.1: when sealing is on, the gateway carries opaque envelopes and holds
# only the agent's PUBLIC key. It can check an envelope's shape; it can never
# open one, because the private key lives on the agent side and never arrives here.
SEAL = CONFIG.get("seal") or {}
SEAL_ENABLED = bool(SEAL.get("enabled"))
SEAL_KID = str(SEAL.get("kid") or "")
SEAL_PUBLIC = str(SEAL.get("public_key") or "")
SEAL_ALG = "X25519-HKDF-SHA256-AES256GCM"


# --------------------------------------------------------------------------
# crypto helpers
# --------------------------------------------------------------------------
def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_dec(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign(key: str, msg: str) -> str:
    return b64u(hmac.new(key.encode(), msg.encode(), hashlib.sha256).digest())


def issue_token(claims: dict, kid: str) -> str:
    """Mint a capability token (used by the calling system, not by the gateway)."""
    issuer = ISSUERS[kid]
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    return f"{h}.{p}.{sign(issuer['secret'], h + '.' + p)}"


class AuthError(Exception):
    def __init__(self, status: int, code: str, description: str, scope: str | None = None):
        self.status = status
        self.code = code
        self.description = description
        self.scope = scope
        super().__init__(description)


def verify_token(token: str) -> dict:
    try:
        h, p, s = token.split(".")
    except ValueError:
        raise AuthError(401, "invalid_token", "token is not a compact JWS")
    try:
        header = json.loads(b64u_dec(h))
        claims = json.loads(b64u_dec(p))
    except Exception:
        raise AuthError(401, "invalid_token", "token header or payload is not JSON")
    kid = header.get("kid")
    issuer = ISSUERS.get(kid)
    if not issuer:
        raise AuthError(401, "invalid_token", f"unknown signing key {kid!r}")
    if not hmac.compare_digest(sign(issuer["secret"], h + "." + p), s):
        raise AuthError(401, "invalid_token", "bad signature")
    now = int(time.time())
    if claims.get("exp") and now > int(claims["exp"]):
        raise AuthError(401, "invalid_token", "token expired")
    if claims.get("nbf") and now < int(claims["nbf"]):
        raise AuthError(401, "invalid_token", "token not valid yet")
    if claims.get("aud") and claims["aud"] != RESOURCE and claims.get("aud") != PUBLIC_BASE:
        raise AuthError(401, "invalid_token", "token audience is not this resource")
    if claims.get("iss") != issuer["iss"]:
        raise AuthError(401, "invalid_token", "token issuer does not match its key")
    return claims


def check_capability(claims: dict, scope: str, required_tool: str | None = None) -> None:
    scopes = str(claims.get("scope", "")).split()
    if scope not in scopes:
        raise AuthError(403, "insufficient_scope", f"this call needs scope {scope}", scope)
    if required_tool is not None:
        allowed = (claims.get("pol") or {}).get("tools") or []
        if required_tool not in allowed:
            raise AuthError(403, "insufficient_scope", f"this call needs tool {required_tool}", required_tool)


def token_fingerprint(token: str) -> str:
    """بصمة الرمز. الرمز نفسه لا يُخزَّن ولا يُسجَّل، بصمته وحدها."""
    return "th_" + hashlib.sha256(token.encode()).hexdigest()[:16]


def note_token_hash(token: str) -> str:
    th = token_fingerprint(token)
    with _lock, db() as conn:
        conn.execute("INSERT INTO token_hashes(th, first_ts, last_ts) VALUES(?,?,?) "
                     "ON CONFLICT(th) DO UPDATE SET last_ts=excluded.last_ts",
                     (th, int(time.time()), int(time.time())))
    return th


def spend_call(claims: dict) -> None:
    """A capability is good for `calls` invocations; the gateway counts them."""
    jti = claims.get("jti")
    if not jti:
        raise AuthError(401, "invalid_token", "capability has no jti")
    limit = int(claims.get("calls", 1))
    with _lock, db() as conn:
        row = conn.execute("SELECT used FROM capability_use WHERE jti=?", (jti,)).fetchone()
        used = row[0] if row else 0
        if used >= limit:
            raise AuthError(401, "invalid_token", f"capability exhausted ({used}/{limit} calls used)")
        conn.execute(
            "INSERT INTO capability_use(jti, principal, used, first_ts, last_ts) VALUES(?,?,?,?,?) "
            "ON CONFLICT(jti) DO UPDATE SET used=used+1, last_ts=excluded.last_ts",
            (jti, claims.get("sub"), used + 1, int(time.time()), int(time.time())),
        )


# --------------------------------------------------------------------------
# store
# --------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions(
              id TEXT PRIMARY KEY, principal TEXT, brain TEXT,
              created_ts INTEGER, updated_ts INTEGER, turns INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS turns(
              id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, n INTEGER,
              role TEXT, content TEXT, ts INTEGER);
            CREATE TABLE IF NOT EXISTS tasks(
              id TEXT PRIMARY KEY, session_id TEXT, principal TEXT, brain TEXT,
              input TEXT, output TEXT, status TEXT, detail TEXT,
              created_ts INTEGER, finished_ts INTEGER);
            CREATE TABLE IF NOT EXISTS capability_use(
              jti TEXT PRIMARY KEY, principal TEXT, used INTEGER, first_ts INTEGER, last_ts INTEGER);
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, principal TEXT,
              jti TEXT, action TEXT, decision TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS token_hashes(
              th TEXT PRIMARY KEY, first_ts INTEGER, last_ts INTEGER);
            """
        )


def audit(principal, jti, action, decision, detail=""):
    line = {
        "ts": int(time.time()),
        "principal": principal,
        "jti": jti,
        "action": action,
        "decision": decision,
        "detail": detail,
    }
    with _lock:
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
        with db() as conn:
            conn.execute(
                "INSERT INTO audit(ts,principal,jti,action,decision,detail) VALUES(?,?,?,?,?,?)",
                (line["ts"], principal, jti, action, decision, detail),
            )


# --------------------------------------------------------------------------
# context handles (server-minted, stateless, integrity-protected)
# --------------------------------------------------------------------------
def mint_handle(session_id: str, principal: str, turn: int) -> str:
    body = {"sid": session_id, "sub": principal, "t": turn, "exp": int(time.time()) + 7 * 86400}
    raw = b64u(json.dumps(body, separators=(",", ":")).encode())
    return f"ctx_{raw}.{sign(CONFIG['handle_key'], raw)}"


def read_handle(handle: str, principal: str) -> dict:
    if not handle or not handle.startswith("ctx_"):
        raise ValueError("context_handle is not an ACP handle")
    raw, _, sig = handle[4:].partition(".")
    if not hmac.compare_digest(sign(CONFIG["handle_key"], raw), sig):
        raise ValueError("context_handle failed its integrity check")
    body = json.loads(b64u_dec(raw))
    if body.get("sub") != principal:
        raise ValueError("context_handle belongs to another principal")
    if int(body.get("exp", 0)) < int(time.time()):
        raise ValueError("context_handle expired")
    return body


# --------------------------------------------------------------------------
# requestState for multi round-trip requests
# --------------------------------------------------------------------------
def mint_request_state(principal: str, digest: str) -> str:
    body = {"sub": principal, "d": digest, "exp": int(time.time()) + 600, "n": uuid.uuid4().hex[:8]}
    raw = b64u(json.dumps(body, separators=(",", ":")).encode())
    return f"rs_{raw}.{sign(CONFIG['handle_key'], raw)}"


def read_request_state(state: str, principal: str, digest: str) -> dict:
    if not state or not state.startswith("rs_"):
        raise ValueError("requestState missing or malformed")
    raw, _, sig = state[3:].partition(".")
    if not hmac.compare_digest(sign(CONFIG["handle_key"], raw), sig):
        raise ValueError("requestState failed its integrity check")
    body = json.loads(b64u_dec(raw))
    if body.get("sub") != principal:
        raise ValueError("requestState was minted for another principal")
    if int(body.get("exp", 0)) < int(time.time()):
        raise ValueError("requestState expired")
    if body.get("d") != digest:
        raise ValueError("requestState does not belong to this request")
    return body


# --------------------------------------------------------------------------
# gateway tools - the only effects the brain can reach
# --------------------------------------------------------------------------
def session_dir(session_id: str) -> str:
    d = os.path.join(WORK_DIR, session_id)
    os.makedirs(d, exist_ok=True)
    return d


SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-\u0600-\u06FF ]{1,64}$")


def tool_time_now(args, ctx):
    return {"now": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def tool_notes_write(args, ctx):
    name = str(args.get("name") or "note").strip()
    if not SAFE_NAME.match(name):
        return {"error": "bad_name", "detail": "name must be a short plain string"}
    text = str(args.get("text") or "")
    path = os.path.join(session_dir(ctx["session_id"]), name + ".txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return {"saved": os.path.basename(path), "bytes": len(text.encode())}


def tool_notes_read(args, ctx):
    name = str(args.get("name") or "").strip()
    if not SAFE_NAME.match(name):
        return {"error": "bad_name"}
    path = os.path.join(session_dir(ctx["session_id"]), name + ".txt")
    if not os.path.exists(path):
        return {"error": "not_found"}
    with open(path, "r", encoding="utf-8") as f:
        return {"text": f.read()[:4000]}


def tool_notes_list(args, ctx):
    d = session_dir(ctx["session_id"])
    return {"notes": sorted(x[:-4] for x in os.listdir(d) if x.endswith(".txt"))}


TOOLS = {
    "time.now": tool_time_now,
    "notes.write": tool_notes_write,
    "notes.read": tool_notes_read,
    "notes.list": tool_notes_list,
}


def exec_tool(name: str, args: dict, ctx: dict) -> dict:
    """The system, not the brain, decides whether a tool runs."""
    allowed = ctx["policy"].get("tools") or []
    if name not in allowed:
        audit(ctx["principal"], ctx["jti"], f"tool:{name}", "denied", "not in capability")
        return {"error": "capability_denied", "tool": name,
                "detail": "this capability does not grant that tool"}
    fn = TOOLS.get(name)
    if fn is None:
        audit(ctx["principal"], ctx["jti"], f"tool:{name}", "denied", "unknown tool")
        return {"error": "unknown_tool", "tool": name}
    try:
        out = fn(args or {}, ctx)
        audit(ctx["principal"], ctx["jti"], f"tool:{name}", "allowed", json.dumps(out, ensure_ascii=False)[:300])
        return out
    except Exception as exc:
        audit(ctx["principal"], ctx["jti"], f"tool:{name}", "error", str(exc))
        return {"error": "tool_failed", "detail": str(exc)}


# --------------------------------------------------------------------------
# brains: a swappable part behind one narrow contract
# --------------------------------------------------------------------------
BRAIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "brains")


def load_brains(path: str) -> dict:
    """Every file in brains/ that defines NAME and run() is a brain.

    A brain module must provide:
      NAME        str  - the id a caller passes as "brain"
      DESCRIPTION str  - one line shown by /health and tools/list
      run(task, ctx)   - returns {"status","output","steps"} or raises NeedsInput
    ctx carries: principal, session_id, history, policy, answers, deadline,
    call_tool(name, args) - the only way to reach an effect.
    """
    if path not in sys.path:
        sys.path.insert(0, path)
    found = {}
    if not os.path.isdir(path):
        return found
    for fn in sorted(os.listdir(path)):
        if not fn.endswith(".py") or fn.startswith("_") or fn == "contract.py":
            continue
        modname = "acp_brain_" + fn[:-3]
        try:
            spec = importlib.util.spec_from_file_location(modname, os.path.join(path, fn))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[modname] = mod
            spec.loader.exec_module(mod)
            name = getattr(mod, "NAME", None)
            if name and callable(getattr(mod, "run", None)):
                found[name] = mod
        except Exception:
            traceback.print_exc()
    return found


sys.path.insert(0, BRAIN_DIR)
import contract as _contract  # noqa: E402  (brains/contract.py)
NeedsInput = _contract.NeedsInput
BRAINS = load_brains(BRAIN_DIR)


def history_text(turns, limit=8):
    out = []
    for t in turns[-limit:]:
        out.append(f"{t['role']}: {t['content'][:800]}")
    return "\n".join(out) if out else "(no earlier turns)"


def run_brain(name: str, task: str, ctx: dict) -> dict:
    mod = BRAINS[name]
    result = mod.run(task, ctx) or {}
    return {"status": result.get("status", "ok"),
            "output": str(result.get("output", "")),
            "steps": result.get("steps", [])}


# --------------------------------------------------------------------------
# agent tools
# --------------------------------------------------------------------------
def tool_agent_task_submit(args, ctx, answers=None):
    task = (args.get("input") or "").strip()
    digest = hashlib.sha256(json.dumps({"input": task, "handle": args.get("context_handle")},
                                       sort_keys=True).encode()).hexdigest()
    if not task:
        state = mint_request_state(ctx["principal"], digest)
        return {"__input_required__": True,
                "message": "The agent call has no task text.",
                "field": "input",
                "schema": {"type": "object", "properties": {
                    "input": {"type": "string", "description": "what the agent should do"}},
                    "required": ["input"]},
                "requestState": state}

    brain_name = args.get("brain") or ctx["policy"].get("brain") or CONFIG.get("default_brain", "stub")
    pinned = ctx["policy"].get("brain")
    if pinned and brain_name != pinned:
        return {"error": "capability_denied",
                "detail": f"this capability pins the brain to {pinned!r}"}
    if brain_name not in BRAINS:
        return {"error": "unknown_brain", "detail": brain_name}

    handle = args.get("context_handle")
    session_id = None
    if handle:
        try:
            body = read_handle(handle, ctx["principal"])
        except ValueError as exc:
            return {"error": "bad_context_handle", "detail": str(exc)}
        if ctx.get("sid") and body["sid"] != ctx["sid"]:
            return {"error": "capability_denied", "detail": "handle belongs to another session"}
        session_id = body["sid"]
    if not session_id:
        session_id = "sess_" + uuid.uuid4().hex[:16]
        with _lock, db() as conn:
            conn.execute(
                "INSERT INTO sessions(id,principal,brain,created_ts,updated_ts,turns) VALUES(?,?,?,?,?,0)",
                (session_id, ctx["principal"], brain_name, int(time.time()), int(time.time())),
            )

    with db() as conn:
        hist = conn.execute(
            "SELECT role, content FROM turns WHERE session_id=? ORDER BY n", (session_id,)
        ).fetchall()
    history = [dict(h) for h in hist]

    task_id = "task_" + uuid.uuid4().hex[:16]
    with _lock, db() as conn:
        conn.execute(
            "INSERT INTO tasks(id,session_id,principal,brain,input,status,created_ts) "
            "VALUES(?,?,?,?,?,?,?)",
            (task_id, session_id, ctx["principal"], brain_name, task, "running", int(time.time())),
        )

    ctx = dict(ctx, session_id=session_id)
    ctx["history"] = history
    ctx["answers"] = answers or {}
    ctx["deadline"] = time.time() + int(ctx["policy"].get("max_seconds", 60))
    ctx["call_tool"] = lambda name, args=None: exec_tool(name, args or {}, ctx)
    t0 = time.time()
    try:
        result = run_brain(brain_name, task, ctx)
    except NeedsInput as ni:
        state = mint_request_state(ctx["principal"], digest)
        with _lock, db() as conn:
            conn.execute("UPDATE tasks SET status=? WHERE id=?", ("input_required", task_id))
        audit(ctx["principal"], ctx["jti"], "task:input_required", "asked", ni.question)
        return {"__input_required__": True, "message": ni.question, "field": ni.field,
                "schema": {"type": "object", "properties": {
                    ni.field: {"type": "string", "description": ni.question}},
                    "required": [ni.field]},
                "requestState": state, "task_id": task_id}
    except subprocess.TimeoutExpired:
        result = {"status": "timeout", "output": "the brain exceeded the time the capability allowed",
                  "steps": []}
    except Exception as exc:
        result = {"status": "error", "output": f"brain failed: {exc}",
                  "steps": [], "trace": traceback.format_exc()[-800:]}

    elapsed = round(time.time() - t0, 2)
    if time.time() > ctx["deadline"] and result.get("status") == "ok":
        result["status"] = "deadline_exceeded"

    output = str(result.get("output", ""))[: int(ctx["policy"].get("max_output_chars", 4000))]
    with _lock, db() as conn:
        conn.execute("UPDATE sessions SET updated_ts=?, turns=turns+2 WHERE id=?",
                     (int(time.time()), session_id))
        conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                     (session_id, len(history) + 1, "user", task, int(time.time())))
        conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                     (session_id, len(history) + 2, "assistant", output, int(time.time())))
        conn.execute("UPDATE tasks SET output=?, status=?, detail=?, finished_ts=? WHERE id=?",
                     (output, result.get("status"), json.dumps(result.get("steps", []), ensure_ascii=False),
                      int(time.time()), task_id))
    audit(ctx["principal"], ctx["jti"], "task:run", result.get("status", "ok"),
          f"brain={brain_name} session={session_id} {elapsed}s")
    return {
        "task_id": task_id,
        "session_id": session_id,
        "context_handle": mint_handle(session_id, ctx["principal"], len(history) // 2 + 1),
        "status": result.get("status", "ok"),
        "output": output,
        "steps": result.get("steps", []),
        "usage": {"brain": brain_name, "seconds": elapsed,
                  "turns_in_session": len(history) // 2 + 1,
                  "tool_calls": len(result.get("steps", []))},
    }


def tool_agent_task_get(args, ctx):
    task_id = str(args.get("task_id") or "")
    with db() as conn:
        row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        return {"error": "not_found", "task_id": task_id}
    if row["principal"] != ctx["principal"]:
        return {"error": "capability_denied", "detail": "task belongs to another principal"}
    return {"task_id": row["id"], "session_id": row["session_id"], "brain": row["brain"],
            "status": row["status"], "input": row["input"], "output": row["output"],
            "created": row["created_ts"], "finished": row["finished_ts"]}


def tool_agent_context_get(args, ctx):
    try:
        body = read_handle(str(args.get("context_handle") or ""), ctx["principal"])
    except ValueError as exc:
        return {"error": "bad_context_handle", "detail": str(exc)}
    with db() as conn:
        rows = conn.execute("SELECT n, role, content FROM turns WHERE session_id=? ORDER BY n",
                            (body["sid"],)).fetchall()
    return {"session_id": body["sid"], "turns": [dict(r) for r in rows]}


AGENT_TOOLS = {
    "agent_task_submit": tool_agent_task_submit,
    "agent_task_get": tool_agent_task_get,
    "agent_context_get": tool_agent_context_get,
}


# --------------------------------------------------------------------------
# tool descriptions (tools/list)
# --------------------------------------------------------------------------
def tool_defs():
    return [
        {
            "name": "agent_task_submit",
            "title": "Send a task to the agent",
            "description": (
                "Submit one task to the agent and get its result. Pass the context_handle "
                "returned by a previous call to continue that conversation; omit it to start "
                "a new one. The agent acts only within the capability the token carries."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input": {"type": "string", "description": "The task for the agent."},
                    "context_handle": {"type": "string",
                                       "description": "Handle from a previous result, to continue that conversation."},
                    "brain": {"type": "string", "enum": list(BRAINS.keys()),
                              "description": "Which brain runs the task; a capability may pin it."},
                    "max_steps": {"type": "integer", "description": "Upper bound on tool steps."},
                },
                "required": [],
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "session_id": {"type": "string"},
                    "context_handle": {"type": "string"},
                    "status": {"type": "string"},
                    "output": {"type": "string"},
                    "steps": {"type": "array"},
                    "usage": {"type": "object"},
                },
            },
        },
        {
            "name": "agent_task_get",
            "title": "Read a task",
            "description": "Read the state and result of a task submitted earlier.",
            "inputSchema": {"type": "object", "properties": {
                "task_id": {"type": "string"}}, "required": ["task_id"]},
        },
        {
            "name": "agent_context_get",
            "title": "Read a conversation",
            "description": "Read every turn of the conversation a context_handle points at.",
            "inputSchema": {"type": "object", "properties": {
                "context_handle": {"type": "string"}}, "required": ["context_handle"]},
        },
    ]


TOOL_SCOPE = {
    "agent_task_submit": "agent.task",
    "agent_task_get": "agent.read",
    "agent_context_get": "agent.read",
}


# --------------------------------------------------------------------------
# JSON-RPC dispatch
# --------------------------------------------------------------------------
class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        self.code = code
        self.message = message
        self.data = data
        super().__init__(message)


def rpc_result(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def rpc_error(rid, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": err}


def server_meta():
    return {"io.modelcontextprotocol/serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}}


def handle_rpc(body: dict, headers, auth_header):
    rid = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}
    meta = params.get("_meta") or {}

    # request metadata is mandatory in 2026-07-28
    if meta.get("io.modelcontextprotocol/protocolVersion") != PROTO:
        raise RpcError(-32602, "Missing or unsupported _meta",
                       {"required": "io.modelcontextprotocol/protocolVersion", "supportedVersions": [PROTO]})

    if method == "server/discover":
        return rpc_result(rid, {
            "resultType": "complete",
            "supportedVersions": [PROTO],
            "capabilities": {"tools": {}},
            "instructions": ("ACP v0.1: an agent behind MCP tools. agent_task_submit runs one task; "
                             "context_handle keeps the conversation; the capability token bounds what "
                             "the agent may do."),
            "_meta": server_meta(),
            "ttlMs": 3600000,
            "cacheScope": "public",
        })

    if method == "tools/list":
        return rpc_result(rid, {"resultType": "complete", "tools": tool_defs(),
                                "_meta": server_meta(), "ttlMs": 600000, "cacheScope": "public"})

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name not in AGENT_TOOLS:
            raise RpcError(-32602, "Unknown tool", {"name": name})
        scope = TOOL_SCOPE[name]
        claims = verify_token(auth_header) if auth_header else None
        if claims is None:
            raise AuthError(401, "invalid_token", "a capability token is required", scope)
        check_capability(claims, scope)
        spend_call(claims)

        principal = claims.get("sub", "unknown")
        pol = dict(claims.get("pol") or {})
        pol.setdefault("tools", [])
        pol.setdefault("max_steps", 3)
        pol.setdefault("max_seconds", 60)
        pol.setdefault("max_output_chars", 4000)
        ctx = {"principal": principal, "jti": claims.get("jti"), "policy": pol,
               "sid": claims.get("sid")}
        answers = {}

        # MRTR retry: the client echoes inputResponses + requestState from an
        # earlier input_required result.
        if params.get("requestState") or args.get("requestState"):
            state = params.get("requestState") or args.get("requestState")
            responses = params.get("inputResponses") or args.get("inputResponses") or {}
            digest = hashlib.sha256(json.dumps(
                {"input": (args.get("input") or "").strip(),
                 "handle": args.get("context_handle")}, sort_keys=True).encode()).hexdigest()
            read_request_state(state, principal, digest)
            answers = {}
            for _, resp in (responses or {}).items():
                content = (resp or {}).get("content") or {}
                for k, v in content.items():
                    answers[k] = v
                    if k == "input" and not (args.get("input") or "").strip():
                        args["input"] = str(v)
            audit(principal, claims.get("jti"), "mrtr:resume", "ok", json.dumps(responses)[:200])

        out = (AGENT_TOOLS[name](args, ctx, answers=answers) if name == "agent_task_submit"
               else AGENT_TOOLS[name](args, ctx))
        if isinstance(out, dict) and out.get("__input_required__"):
            return rpc_result(rid, {
                "resultType": "input_required",
                "inputRequests": {
                    out.get("field", "input"): {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "form",
                            "message": out.get("message", "The agent needs more input."),
                            "requestedSchema": out.get("schema", {"type": "object", "properties": {}}),
                        },
                    }
                },
                "requestState": out.get("requestState"),
                "_meta": server_meta(),
            })
        if isinstance(out, dict) and out.get("error"):
            return rpc_result(rid, {
                "resultType": "complete",
                "isError": True,
                "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                "structuredContent": out,
                "_meta": server_meta(),
            })
        text = out.get("output") if isinstance(out, dict) else str(out)
        return rpc_result(rid, {
            "resultType": "complete",
            "content": [{"type": "text", "text": text or ""}],
            "structuredContent": out,
            "isError": False,
            "_meta": server_meta(),
        })

    raise RpcError(-32601, f"Method not found: {method}")



# --------------------------------------------------------------------------
# OpenAI-compatible facade
# Hermes (or any client) points its "provider" at this endpoint. The key it
# holds is a capability token for the agent, not a model credential.
# --------------------------------------------------------------------------
def _render_conversation(messages):
    out = []
    for m in messages or []:
        role = m.get("role", "user")
        content = m.get("content")
        if isinstance(content, list):
            content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
        if role in ("system", "developer"):
            continue
        out.append(f"{role}: {str(content)[:2000]}")
    return "\n".join(out)


def _session_key(messages):
    first = ""
    for m in messages or []:
        if m.get("role") == "user":
            first = str(m.get("content") or "")[:400]
            break
    return "sess_" + hashlib.sha256(first.encode()).hexdigest()[:16]


def _run_agent_for_chat(body, claims):
    messages = body.get("messages") or []
    task = ""
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content")
            task = " ".join(x.get("text", "") for x in c if isinstance(x, dict)) if isinstance(c, list) else str(c or "")
            break
    if not task:
        task = _render_conversation(messages)
    principal = claims.get("sub", "unknown")
    pol = dict(claims.get("pol") or {})
    pol.setdefault("tools", [])
    pol.setdefault("max_steps", 3)
    pol.setdefault("max_seconds", 120)
    pol.setdefault("max_output_chars", 4000)
    sid = _session_key(messages)
    ctx = {"principal": principal, "jti": claims.get("jti"), "policy": pol, "sid": sid}
    with db() as conn:
        row = conn.execute("SELECT id FROM sessions WHERE id=?", (sid,)).fetchone()
        hist = [dict(r) for r in conn.execute(
            "SELECT role, content FROM turns WHERE session_id=? ORDER BY n", (sid,)).fetchall()]
        if not row:
            conn.execute("INSERT INTO sessions(id,principal,brain,created_ts,updated_ts,turns) "
                         "VALUES(?,?,?,?,?,0)", (sid, principal, pol.get("brain") or CONFIG.get("default_brain", "stub"),
                                                 int(time.time()), int(time.time())))
    brain = pol.get("brain") or CONFIG.get("default_brain", "stub")
    if brain not in BRAINS:
        brain = "stub"
    ctx["session_id"] = sid
    ctx["history"] = hist
    ctx["answers"] = {}
    ctx["deadline"] = time.time() + int(pol["max_seconds"])
    ctx["call_tool"] = lambda n, a=None: exec_tool(n, a or {}, ctx)
    t0 = time.time()
    try:
        result = run_brain(brain, task, ctx)
    except NeedsInput as ni:
        result = {"status": "ok", "steps": [],
                  "output": f"[the agent needs more input: {ni.question}]"}
    except Exception as exc:
        result = {"status": "error", "steps": [], "output": f"agent failed: {exc}"}
    out = str(result.get("output", ""))[: int(pol.get("max_output_chars", 4000))]
    with _lock, db() as conn:
        n = len(hist)
        conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                     (sid, n + 1, "user", task, int(time.time())))
        conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                     (sid, n + 2, "assistant", out, int(time.time())))
        conn.execute("UPDATE sessions SET updated_ts=?, turns=turns+2 WHERE id=?", (int(time.time()), sid))
    audit(principal, claims.get("jti"), "chat.completions", result.get("status", "ok"),
          f"brain={brain} session={sid} {round(time.time()-t0,2)}s")
    return out, brain, round(time.time() - t0, 2), len(hist) // 2 + 1


def handle_chat_completions(body, token, idem_key=None):
    claims = verify_token(token) if token else None
    if claims is None:
        raise AuthError(401, "invalid_token", "a capability token is required", "agent.task")
    check_capability(claims, "agent.task")
    spend_call(claims)
    note_token_hash(token)

    lk = _late_key(_session_key(body.get("messages") or []),
                   next((str(m.get("content")) for m in reversed(body.get("messages") or [])
                         if m.get("role") == "user"), ""))
    if lk in _late:
        _bridge_stats["late_served"] = _bridge_stats.get("late_served", 0) + 1
        audit(claims.get("sub"), claims.get("jti"), "chat.completions", "late", lk)
        late_text = _late.pop(lk)
        return ("json", {
            "id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion",
            "created": int(time.time()), "model": "acp-instinct",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": late_text},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": max(1, len(late_text) // 4),
                      "total_tokens": 1 + max(1, len(late_text) // 4)},
            "acp": {"brain": "instinct", "late": True, "session_id": _session_key(body.get("messages") or []),
                    "seconds": 0.0, "turn": 0, "waited": 0.0, "fallback": False},
        })
    if idem_key and idem_key in _idem:
        _bridge_stats["replayed"] += 1
        audit(claims.get("sub"), claims.get("jti"), "chat.completions", "replayed", idem_key)
        return _idem[idem_key]
    messages = body.get("messages") or []
    task = ""
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content")
            task = " ".join(x.get("text", "") for x in c if isinstance(x, dict)) if isinstance(c, list) else str(c or "")
            break
    if not task:
        task = _render_conversation(messages)
    sid = _session_key(messages)

    collected = None
    waited = 0.0
    reply_msg = None
    finish_reason = "stop"
    if CONFIG.get("bridge_enabled", True):
        job = bridge_enqueue(task, messages, sid, claims.get("jti"), body.get("tools"))
        t_wait = time.time()
        wait_s = float(os.environ.get("ACP_BRIDGE_WAIT", CONFIG.get("bridge_wait_seconds", 25)))
        collected_ok, collected_text = bridge_wait(job, wait_s)
        collected = collected_text if collected_ok else None
        waited = round(time.time() - t_wait, 2)
        if collected is not None:
            reply_msg = job.get("tool_reply")
            finish_reason = job.get("finish") or "stop"
            if reply_msg and reply_msg.get("content"):
                collected = str(reply_msg["content"])

    if collected is not None:
        out = str(collected)[: int((claims.get("pol") or {}).get("max_output_chars", 4000))]
        brain = "instinct"
        seconds = waited
        turn = 0
        with _lock, db() as conn:
            row = conn.execute("SELECT id FROM sessions WHERE id=?", (sid,)).fetchone()
            if not row:
                conn.execute("INSERT INTO sessions(id,principal,brain,created_ts,updated_ts,turns) "
                             "VALUES(?,?,?,?,?,0)", (sid, claims.get("sub", "unknown"), "instinct",
                                                     int(time.time()), int(time.time())))
            n = conn.execute("SELECT COUNT(*) FROM turns WHERE session_id=?", (sid,)).fetchone()[0]
            conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                         (sid, n + 1, "user", task, int(time.time())))
            conn.execute("INSERT INTO turns(session_id,n,role,content,ts) VALUES(?,?,?,?,?)",
                         (sid, n + 2, "assistant", out, int(time.time())))
            conn.execute("UPDATE sessions SET updated_ts=?, turns=turns+2 WHERE id=?",
                         (int(time.time()), sid))
        with _jobs_lock:
            _bridge_stats["answered"] += 1
        audit(claims.get("sub"), claims.get("jti"), "bridge:answer", "collected",
              f"session={sid} {waited}s")
        fallback = False
    else:
        out, brain, seconds, turn = _run_agent_for_chat(body, claims)
        waited = round(waited, 2)
        fallback = True
    cid = "chatcmpl-" + uuid.uuid4().hex[:24]
    now = int(time.time())
    model_name = "acp-" + brain
    usage = {"prompt_tokens": max(1, len(body.get("messages") or []) * 20),
             "completion_tokens": max(1, len(out) // 4),
             "total_tokens": 0}
    usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
    if body.get("stream") and not fallback:
        chunks = []
        tc = (reply_msg or {}).get("tool_calls")
        if tc:
            deltas = []
            for i, c in enumerate(tc):
                deltas.append({"index": i, "id": c.get("id"), "type": c.get("type", "function"),
                               "function": {"name": c["function"]["name"],
                                            "arguments": c["function"].get("arguments", "{}")}})
            chunks.append({"id": cid, "object": "chat.completion.chunk", "created": now, "model": model_name,
                           "choices": [{"index": 0, "delta": {"role": "assistant", "content": None,
                                                              "tool_calls": deltas}, "finish_reason": None}]})
            chunks.append({"id": cid, "object": "chat.completion.chunk", "created": now, "model": model_name,
                           "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}], "usage": usage})
        else:
            chunks.append({"id": cid, "object": "chat.completion.chunk", "created": now, "model": model_name,
                           "choices": [{"index": 0, "delta": {"role": "assistant", "content": out}, "finish_reason": None}]})
            chunks.append({"id": cid, "object": "chat.completion.chunk", "created": now, "model": model_name,
                           "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage})
        result_pair = ("stream", chunks)
        if idem_key:
            _idem[idem_key] = result_pair
        return result_pair
    pair = ("json", {
        "id": cid, "object": "chat.completion", "created": now, "model": model_name,
        "choices": [{"index": 0,
                     "message": (reply_msg or {"role": "assistant", "content": out}),
                     "finish_reason": finish_reason}],
        "usage": usage,
        "acp": {"brain": brain, "session_id": sid, "seconds": seconds, "turn": turn,
                "waited": waited, "fallback": fallback},
    })
    if idem_key:
        _idem[idem_key] = pair
    return pair


def sealed_chat_response(body, token):
    """دور مختوم: يُحجز كما هو، ويُعاد جوابه مختوماً. لا نصّ صريح في أي اتجاه."""
    claims = verify_token(token) if token else None
    if claims is None:
        raise AuthError(401, "invalid_token", "a capability token is required", "agent.task")
    check_capability(claims, "agent.task")
    spend_call(claims)
    th = note_token_hash(token)

    envelope = body.get("wasla_sealed")
    problem = _envelope_problem(envelope)
    if problem:
        audit(claims.get("sub"), claims.get("jti"), "chat.sealed", problem, f"th={th}")
        raise AuthError(400, problem,
                        'this gateway accepts sealed turns only: send {"wasla_sealed": {...}}', "agent.task")

    meta = body.get("wasla_meta") or {}
    fingerprint = _envelope_fingerprint(envelope)
    size = len(str(envelope.get("ct") or ""))
    job = bridge_enqueue_sealed(envelope, meta, claims.get("jti"), fingerprint, size)
    t0 = time.time()
    wait_s = float(os.environ.get("ACP_BRIDGE_WAIT", CONFIG.get("bridge_wait_seconds", 25)))
    answered, _ = bridge_wait(job, wait_s)
    waited = round(time.time() - t0, 2)
    reply = job.get("sealed_reply")
    if not answered or not isinstance(reply, dict):
        audit(claims.get("sub"), claims.get("jti"), "chat.sealed", "no_answer",
              f"fp={fingerprint} bytes={size} {waited}s")
        raise AuthError(504, "no_agent_answer",
                        "no sealed answer arrived in time; the gateway cannot answer a sealed turn itself",
                        "agent.task")
    reply_bytes = len(str(reply.get("ct") or ""))
    audit(claims.get("sub"), claims.get("jti"), "chat.sealed", "answered",
          f"fp={fingerprint} bytes={size} reply_bytes={reply_bytes} {waited}s")
    return 200, {
        "id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion",
        "created": int(time.time()), "model": "acp-sealed",
        "finish_reason": job.get("finish") or "stop",
        "wasla_sealed": reply,
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "acp": {"sealed": True, "waited": waited, "bytes": size, "reply_bytes": reply_bytes,
                "fingerprint": fingerprint},
    }


# --------------------------------------------------------------------------
# The door Instinct walks through
# A chat-completions request is parked here as a job. Instinct polls
# /bridge/pending, answers with /bridge/answer, and the parked request returns
# with that answer. Nothing reaches into Instinct: the bridge only holds the
# door open. If nobody answers in time, the brain answers so Hermes never hangs.
# --------------------------------------------------------------------------
_jobs = {}
_jobs_lock = threading.Lock()
_job_seq = [0]
_bridge_stats = {"asked": 0, "answered": 0, "timed_out": 0, "replayed": 0}
_idem = {}
_late = {}   # (session, task digest) -> answer, kept after the client gave up
_recent = {}  # job id -> job, kept after the client gave up so a late answer still lands


WAIT_GRACE_SECONDS = 30  # a job cannot legitimately outlive its own wait by more


def waiting_jobs():
    """الوظائف المنتظرة فعلاً، وهي نفس المجموعة التي يعيدها /bridge/pending.

    وظيفة أقدم من (مهلة الانتظار + سماحية) لا يمكن أن تكون منتظرة: معالجها مات
    أو تعطّل. تُسقط هنا كي لا تبقى شبحاً يوقظ المراقب إلى الأبد.
    """
    now = time.time()
    wait_s = float(os.environ.get("ACP_BRIDGE_WAIT", CONFIG.get("bridge_wait_seconds", 25)))
    limit = wait_s + WAIT_GRACE_SECONDS
    with _jobs_lock:
        stale = [jid for jid, job in _jobs.items() if now - job["created"] > limit]
        for jid in stale:
            job = _jobs.pop(jid, None)
            if job is not None:
                _recent[jid] = job
        return [job for job in _jobs.values()]


def _bridge_key_ok(headers, query):
    want = str(CONFIG.get("bridge_key") or "")
    if not want:
        return False
    got = headers.get("X-Bridge-Key") or query.get("key") or ""
    return hmac.compare_digest(str(got), want)


def bridge_enqueue(task, messages, session_id, jti, tools=None):
    with _jobs_lock:
        _job_seq[0] += 1
        jid = "job_" + uuid.uuid4().hex[:12]
        job = {"id": jid, "n": _job_seq[0], "task": task, "session_id": session_id,
               "jti": jti, "created": time.time(), "event": threading.Event(),
               "answer": None, "answered_by": None, "messages": len(messages or []),
               "conversation": messages or [], "tools": tools or [],
               "tool_reply": None, "finish": None}
        _jobs[jid] = job
        _bridge_stats["asked"] += 1
    audit(None, jti, "bridge:enqueue", "waiting", f"job={jid}")
    return job


def _envelope_problem(envelope, expect_kid="agent"):
    """يفحص الشكل فقط. الجسر لا يستطيع فتح الظرف، وهذا مقصود.

    ظرف الدور يجب أن يكون لعنوان مفتاح العقل. ظرف الجواب مختوم إلى مفتاح العميل
    المؤقت، فلا يُشترط فيه kid العقل.
    """
    if not isinstance(envelope, dict):
        return "envelope_required"
    if int(envelope.get("v") or 0) != 1:
        return "unsupported_envelope_version"
    if envelope.get("alg") != SEAL_ALG:
        return "unsupported_envelope_algorithm"
    if expect_kid == "agent" and SEAL_KID and str(envelope.get("kid") or "") != SEAL_KID:
        return "wrong_recipient_key"
    for field in ("epk", "nonce", "ct"):
        if not isinstance(envelope.get(field), str) or not envelope.get(field):
            return "incomplete_envelope"
    return ""


def _envelope_fingerprint(envelope) -> str:
    return "env_" + hashlib.sha256(
        json.dumps(envelope, sort_keys=True).encode()).hexdigest()[:16]


def bridge_enqueue_sealed(envelope, meta, jti, fingerprint, size):
    with _jobs_lock:
        _job_seq[0] += 1
        jid = "job_" + uuid.uuid4().hex[:12]
        job = {"id": jid, "n": _job_seq[0], "sealed": True, "envelope": envelope,
               "meta": meta or {}, "jti": jti, "created": time.time(),
               "event": threading.Event(), "answer": None, "sealed_reply": None,
               "answered_by": None, "finish": None,
               "fingerprint": fingerprint, "bytes": size}
        _jobs[jid] = job
        _bridge_stats["asked"] += 1
    audit(None, jti, "bridge:enqueue", "sealed", f"job={jid} fp={fingerprint} bytes={size}")
    return job


def bridge_wait(job, seconds):
    job["event"].wait(timeout=seconds)
    with _jobs_lock:
        answered = (job.get("answer") is not None or job.get("tool_reply") is not None
                    or job.get("sealed_reply") is not None)
        answer = job.get("answer") if job.get("answer") is not None else ""
        if not answered:
            _bridge_stats["timed_out"] += 1
        _recent[job["id"]] = job
        del _jobs[job["id"]]
    return (answered, answer)


def _late_key(session_id, task):
    return session_id + ":" + hashlib.sha256(task.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
AGENT_CARD = {
    "name": "ACP gateway",
    "description": ("An agent any system can call instead of a model API key. Submit a task, "
                    "get a result, keep the conversation with a server-minted handle. The caller "
                    "carries a capability token; the gateway, not the brain, enforces it. The "
                    "brain is a swappable part; the reference brain shipped today is a "
                    "deterministic stub, not a language model."),
    "version": SERVER_VERSION,
    "protocolVersion": "acp/0.1",
    "preferredTransport": "MCP streamable-http 2026-07-28",
    "url": RESOURCE,
    "capabilities": {"streaming": False, "pushNotifications": False,
                     "stateTransitionHistory": True, "multiRoundTrip": True},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain", "application/json"],
    "skills": [
        {"id": "task", "name": "Run a task",
         "description": "One task in, one result out; continues a conversation with context_handle.",
         "tags": ["agent", "acp", "mcp"]},
        {"id": "context", "name": "Read a conversation",
         "description": "Every turn of a conversation, by handle.", "tags": ["agent", "acp"]},
    ],
    "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer",
                                   "bearerFormat": "JWT capability token"}},
    "security": [{"bearer": ["agent.task"]}],
    "endpoints": {"mcp": RESOURCE,
                  "protectedResourceMetadata": PUBLIC_BASE + "/.well-known/oauth-protected-resource",
                  "agentCard": PUBLIC_BASE + "/.well-known/agent-card.json"},
    "brains": [{"name": n, "description": getattr(m, "DESCRIPTION", "")} for n, m in BRAINS.items()],
}


# --------------------------------------------------------------------------
# demo surface: a page he can drive himself
# --------------------------------------------------------------------------
DEMO_LIMIT_PER_HOUR = int(os.environ.get("ACP_DEMO_PER_HOUR", "40"))
DEMO_LIMIT_PER_DAY = int(os.environ.get("ACP_DEMO_PER_DAY", "400"))
_demo_hits = {"hour": {}, "day": {"n": 0, "start": int(time.time() // 86400)}}


def demo_allow(ip: str) -> tuple[bool, str]:
    now = int(time.time())
    with _lock:
        day = _demo_hits["day"]
        if day["start"] != now // 86400:
            day["start"] = now // 86400
            day["n"] = 0
            _demo_hits["hour"].clear()
        if day["n"] >= DEMO_LIMIT_PER_DAY:
            return False, "daily demo budget is spent"
        bucket = [t for t in _demo_hits["hour"].get(ip, []) if now - t < 3600]
        if len(bucket) >= DEMO_LIMIT_PER_HOUR:
            return False, "hourly demo limit reached for this address"
        bucket.append(now)
        _demo_hits["hour"][ip] = bucket
        day["n"] += 1
    return True, ""


class Handler(BaseHTTPRequestHandler):
    server_version = "acp-gateway/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        line = fmt % a
        if "/pulse" in line:
            return  # the pulse is polled every few seconds: it must cost no log line
        sys.stderr.write("%s - %s\n" % (self.address_string(), line))

    def _tls_ok(self):
        """TLS فقط. الاستثناء الوحيد: loopback، لفحص صحة الحاوية."""
        if not PUBLIC_BASE.startswith("https://"):
            return True
        if self.client_address[0] in ("127.0.0.1", "::1"):
            return True
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _send(self, status, obj, extra_headers=None, ctype="application/json"):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "authorization, content-type, mcp-protocol-version, mcp-method, mcp-name")
        self.send_header("Access-Control-Expose-Headers", "www-authenticate")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_head(self, status, length=0):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_HEAD(self):
        # A watcher that probes with HEAD must not get a 501 from the base
        # handler: /pulse answers it exactly like GET, headers only, no body.
        path = urlparse(self.path).path
        if path == "/pulse":
            if self.server.server_address[1] != MAIN_PORT:
                return self._send_head(404, 0)
            waiting = len(waiting_jobs())
            return self._send_head(200, len(json.dumps({"pending": waiting})))
        return self._send_head(404, 0)

    def do_OPTIONS(self):
        self._send(204, {})

    def demo_ask(self):
        if SEAL_ENABLED:
            return self._send(403, {"error": "sealed_mode",
                                    "detail": "the demo page sends plaintext, so it is off while sealing is on"})
        """The page never holds a token: the gateway mints a narrow capability
        for each request and enforces it like any other call."""
        ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        ok, why = demo_allow(ip)
        if not ok:
            return self._send(429, {"error": "rate_limited", "detail": why})
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length).decode() or "{}")
        except Exception:
            return self._send(400, {"error": "bad_json"})
        task = str(body.get("input") or "").strip()[:2000]
        handle = body.get("handle") or None
        if not task:
            return self._send(400, {"error": "empty_task"})
        brain = CONFIG.get("demo_brain") or CONFIG.get("default_brain", "stub")
        pol = {"tools": ["time.now", "notes.write", "notes.read", "notes.list"], "max_steps": 3, "max_seconds": 120,
               "max_output_chars": 3000, "brain": brain}
        ctx = {"principal": "user:amin", "jti": "demo_" + uuid.uuid4().hex[:12],
               "policy": pol, "sid": None}
        try:
            out = tool_agent_task_submit({"input": task, "context_handle": handle}, ctx)
        except Exception as exc:
            traceback.print_exc()
            return self._send(500, {"error": "demo_failed", "detail": str(exc)})
        if out.get("__input_required__"):
            return self._send(400, {"error": "needs_input", "detail": out.get("message")})
        return self._send(200, {
            "output": out.get("output"),
            "session_id": out.get("session_id"),
            "handle": out.get("context_handle"),
            "task_id": out.get("task_id"),
            "brain": brain,
            "steps": out.get("steps"),
            "usage": out.get("usage"),
        })

    def _bridge_cancel(self, jid):
        with _jobs_lock:
            job = _jobs.get(jid)
            if job is None:
                return self._send(404, {"error": "no_such_job"})
            job["answer"] = "[cancelled]"
            job["finish"] = "cancelled"
        job["event"].set()
        audit(None, job["jti"], "bridge:cancel", "ok", f"job={jid}")
        return self._send(200, {"ok": True, "job_id": jid, "cancelled": True})

    def do_GET(self):
        path = urlparse(self.path).path
        if not self._tls_ok():
            return self._send(400, {"error": "tls_required",
                                    "detail": "this gateway answers TLS only; plaintext is refused"})
        if path == "/dist/acp-bridge.tar.gz":
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            fp = "/data/acp/dist/acp-bridge.tar.gz"
            if not os.path.exists(fp):
                return self._send(404, {"error": "no_build"})
            with open(fp, "rb") as f:
                raw = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Disposition", 'attachment; filename="acp-bridge.tar.gz"')
            self.end_headers()
            self.wfile.write(raw)
            return
        if path == "/pulse":
            # Public and unkeyed, and deliberately blind: a watcher that cannot
            # hold the bridge key learns only that something is waiting. A count
            # and nothing else - no task text, no session, no job id. No audit
            # line and no database write, because it is polled every few seconds.
            if self.server.server_address[1] != MAIN_PORT:
                return self._send(404, {"error": "not_found"})
            return self._send(200, {"pending": len(waiting_jobs())})
        if path in ("/health", "/healthz"):
            return self._send(200, {"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION,
                                    "protocol": PROTO,
                                    "brains": [{"name": n, "description": getattr(m, "DESCRIPTION", "")}
                                               for n, m in BRAINS.items()],
                                    "default_brain": CONFIG.get("default_brain", "stub")})
        if path == "/keys":
            # المفتاح العام وحده. لا شيء هنا يفتح ظرفاً.
            if not SEAL_ENABLED:
                return self._send(200, {"sealed": False, "keys": []})
            return self._send(200, {"sealed": True, "v": 1, "alg": SEAL_ALG,
                                    "keys": [{"kid": SEAL_KID, "public_key": SEAL_PUBLIC}]})
        if path == "/.well-known/agent-card.json":
            return self._send(200, AGENT_CARD)
        if path == "/.well-known/oauth-protected-resource":
            return self._send(200, {
                "resource": RESOURCE,
                "authorization_servers": [PUBLIC_BASE],
                "scopes_supported": ["agent.task", "agent.read"],
                "bearer_methods_supported": ["header"],
                "resource_name": "ACP gateway",
                "resource_documentation": PUBLIC_BASE + "/.well-known/agent-card.json",
            })
        if path == "/bridge/pending":
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            now = time.time()
            snapshot = waiting_jobs()
            with _jobs_lock:
                items = []
                for j in sorted(snapshot, key=lambda x: x["created"]):
                    if j.get("sealed"):
                        items.append({"id": j["id"], "age_s": round(now - j["created"], 1),
                                      "sealed": True, "bytes": j.get("bytes"),
                                      "fingerprint": j.get("fingerprint"),
                                      "kid": (j.get("envelope") or {}).get("kid"),
                                      "meta": j.get("meta") or {},
                                      "envelope": j.get("envelope")})
                    else:
                        items.append({"id": j["id"], "age_s": round(now - j["created"], 1),
                                      "task": j["task"], "session_id": j["session_id"],
                                      "messages": j["messages"],
                                      "conversation": j.get("conversation") or [],
                                      "tools": [((t or {}).get("function") or {}).get("name")
                                                for t in (j.get("tools") or [])]})
            return self._send(200, {"pending": items, "count": len(items)})
        if path == "/bridge/cancel":
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            return self._bridge_cancel(str(q.get("job_id") or ""))
        if path == "/bridge/state":
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            pending_now = len(waiting_jobs())
            with _jobs_lock:
                st = dict(_bridge_stats)
                st["pending_now"] = pending_now
            st.update({"brains": list(BRAINS.keys()), "wait_seconds": CONFIG.get("bridge_wait_seconds", 90)})
            return self._send(200, st)
        if path == "/v1/models":
            return self._send(200, {"object": "list", "data": [
                {"id": "acp-" + n, "object": "model", "created": 0, "owned_by": "acp"}
                for n in BRAINS]})
        if path in ("/app", "/app/"):
            page = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo.html")
            with open(page, "rb") as f:
                raw = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path == "/":
            return self._send(200, {
                "name": SERVER_NAME, "version": SERVER_VERSION,
                "what": "WASLA/1.1 - an agent behind an MCP tool surface, sealed or plain",
                "mcp_endpoint": RESOURCE,
                "agent_card": PUBLIC_BASE + "/.well-known/agent-card.json",
                "protected_resource_metadata": PUBLIC_BASE + "/.well-known/oauth-protected-resource",
                "health": PUBLIC_BASE + "/health",
                "pulse": PUBLIC_BASE + "/pulse",
            })
        return self._send(404, {"error": "not_found", "path": path})

    def do_POST(self):
        path = urlparse(self.path).path
        if not self._tls_ok():
            return self._send(400, {"error": "tls_required",
                                    "detail": "this gateway answers TLS only; plaintext is refused"})
        if path == "/bridge/cancel":
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception:
                return self._send(400, {"error": "bad json"})
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            return self._bridge_cancel(str(payload.get("job_id") or ""))
        if path == "/bridge/answer":
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception:
                return self._send(400, {"error": "bad json"})
            q = dict(pair.split("=", 1) for pair in (urlparse(self.path).query or "").split("&") if "=" in pair)
            if not _bridge_key_ok(self.headers, q):
                return self._send(403, {"error": "forbidden"})
            jid = str(payload.get("job_id") or "")
            sealed_reply = payload.get("sealed")
            if isinstance(sealed_reply, dict):
                problem = _envelope_problem(sealed_reply, expect_kid="reply")
                if problem:
                    return self._send(400, {"error": problem})
                with _jobs_lock:
                    job = _jobs.get(jid) or _recent.get(jid)
                    if job is None:
                        return self._send(404, {"error": "no_such_job"})
                    job["sealed_reply"] = sealed_reply
                    job["answer"] = "[sealed]"
                    job["finish"] = str(payload.get("finish_reason") or "stop")
                    job["answered_by"] = payload.get("by") or "agent"
                job["event"].set()
                audit(None, job["jti"], "bridge:deliver", "sealed",
                      f"job={jid} bytes={len(str(sealed_reply.get('ct') or ''))}")
                return self._send(200, {"ok": True, "job_id": jid, "delivered": True, "sealed": True})
            text = str(payload.get("text") or "")
            msg = payload.get("message") or None
            finish = payload.get("finish_reason") or ("tool_calls" if (msg or {}).get("tool_calls") else "stop")
            with _jobs_lock:
                job = _jobs.get(jid) or _recent.get(jid)
                if job is None:
                    return self._send(404, {"error": "no_such_job", "job_id": jid})
                job["answer"] = text
                job["tool_reply"] = msg
                if (msg or {}).get("content"):
                    _late[_late_key(job.get("session_id", ""), job.get("task", ""))] = str(msg["content"])
                elif text:
                    _late[_late_key(job.get("session_id", ""), job.get("task", ""))] = text
                job["finish"] = finish
                job["answered_by"] = payload.get("by") or "instinct"
            job["event"].set()
            audit(None, job["jti"], "bridge:deliver", "ok",
                  f"job={jid} finish={finish} chars={len(text)}")
            return self._send(200, {"ok": True, "job_id": jid, "delivered": True})
        if path == "/demo/ask":
            return self.demo_ask()
        if path == "/v1/chat/completions":
            length = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception:
                return self._send(400, {"error": {"message": "bad json"}})
            auth = self.headers.get("Authorization") or ""
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
            try:
                if SEAL_ENABLED:
                    status, payload = sealed_chat_response(body, token)
                    return self._send(status, payload)
                kind, payload = handle_chat_completions(body, token, self.headers.get("Idempotency-Key"))
            except AuthError as exc:
                www = f'Bearer realm="acp", resource_metadata="{PUBLIC_BASE}/.well-known/oauth-protected-resource"'
                return self._send(exc.status, {"error": {"message": exc.description, "type": exc.code}},
                                  {"WWW-Authenticate": www})
            except Exception as exc:
                traceback.print_exc()
                return self._send(500, {"error": {"message": f"internal: {exc}"}})
            if kind == "json":
                return self._send(200, payload)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                for ch in payload:
                    self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode())
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                audit(None, None, "chat.completions", "client_gone", "stream closed before the answer")
            return
        if path != "/mcp":
            return self._send(404, {"error": "not_found", "path": path})
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode() or "{}")
        except Exception:
            return self._send(400, rpc_error(None, -32700, "Parse error"))

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return self._send(400, rpc_error(body.get("id") if isinstance(body, dict) else None,
                                             -32600, "Invalid Request"))

        method = body.get("method")
        params = body.get("params") or {}
        meta = params.get("_meta") or {}

        # transport-level header validation
        hdr_version = self.headers.get("MCP-Protocol-Version")
        if hdr_version and meta.get("io.modelcontextprotocol/protocolVersion") and \
                hdr_version != meta.get("io.modelcontextprotocol/protocolVersion"):
            return self._send(400, rpc_error(body.get("id"), -32020, "Header mismatch",
                                             {"header": "MCP-Protocol-Version", "headerValue": hdr_version,
                                              "bodyValue": meta.get("io.modelcontextprotocol/protocolVersion")}))
        if hdr_version and hdr_version != PROTO:
            return self._send(400, rpc_error(body.get("id"), -32022, "Unsupported protocol version",
                                             {"supportedVersions": [PROTO], "requested": hdr_version}))
        hdr_method = self.headers.get("Mcp-Method")
        if hdr_method and hdr_method != method:
            return self._send(400, rpc_error(body.get("id"), -32020, "Header mismatch",
                                             {"header": "Mcp-Method", "headerValue": hdr_method, "bodyValue": method}))
        if method == "tools/call":
            hdr_name = self.headers.get("Mcp-Name")
            if hdr_name and hdr_name != params.get("name"):
                return self._send(400, rpc_error(body.get("id"), -32020, "Header mismatch",
                                                 {"header": "Mcp-Name", "headerValue": hdr_name,
                                                  "bodyValue": params.get("name")}))

        auth = self.headers.get("Authorization") or ""
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else None

        try:
            result = handle_rpc(body, self.headers, token)
            return self._send(200, result)
        except RpcError as exc:
            if exc.code == -32601:
                return self._send(404, rpc_error(body.get("id"), exc.code, exc.message, exc.data))
            return self._send(400, rpc_error(body.get("id"), exc.code, exc.message, exc.data))
        except AuthError as exc:
            www = f'Bearer realm="acp", resource_metadata="{PUBLIC_BASE}/.well-known/oauth-protected-resource"'
            if exc.status == 403:
                www += f', error="insufficient_scope", scope="{exc.scope or "agent.task"}"'
                audit(None, None, "auth", "insufficient_scope", exc.description)
            else:
                www += ', error="invalid_token"'
                audit(None, None, "auth", "invalid_token", exc.description)
            return self._send(exc.status, rpc_error(body.get("id"), -32001, exc.description,
                                                   {"error": exc.code}), {"WWW-Authenticate": www})
        except Exception as exc:
            traceback.print_exc()
            return self._send(500, rpc_error(body.get("id"), -32603, f"Internal error: {exc}"))


def main():
    init_db()
    port = MAIN_PORT
    host = os.environ.get("ACP_HOST", "0.0.0.0")
    bridge_port = int(os.environ.get("ACP_BRIDGE_PORT", "0") or 0)
    if bridge_port:
        b = ThreadingHTTPServer((host, bridge_port), Handler)
        b.daemon_threads = True
        threading.Thread(target=b.serve_forever, daemon=True).start()
        sys.stderr.write(f"bridge API on {host}:{bridge_port}\n")
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    sys.stderr.write(f"acp-gateway {SERVER_VERSION} on {host}:{port}, resource={RESOURCE}\n")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
