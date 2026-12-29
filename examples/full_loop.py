#!/usr/bin/env python3
"""دورة كاملة على وصلة، بلا أي اعتمادية خارجية.

هذا الملف يقوم بدورين في الوقت نفسه، كما يحدث في الواقع:

  • العميل  — يطلب دوراً بصيغة OpenAI، وينفّذ الأدوات التي تُطلب منه بنفسه.
  • العقل   — يقرأ الطابور ويجيب.

أربع مراحل، وكلها تُقاس وتُطبع:

  ١. دور عادي: العميل يسأل، والعقل يجيب.
  ٢. دور بأداة: العقل يطلب أداة، والعميل ينفّذها بنفسه ويعود بالنتيجة.
  ٣. إعادة إرسال: لا يجمع أحد فيجيب البديل، ثم نفس الطلب يُعاد من المخزّن فوراً.
  ٤. جواب متأخر: العقل يجيب بعد أن ييأس العميل، ويُسلَّم عند إعادة السؤال.

قبل التشغيل:  ./examples/run_local.sh   في طرفية أخرى.

    python3 examples/full_loop.py
    WASLA_BASE=https://acp.example.com WASLA_BRIDGE=https://acp-api.example.com \
        ACP_ROOT=/data python3 examples/full_loop.py
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("ACP_ROOT") or os.path.dirname(HERE)
BASE = os.environ.get("WASLA_BASE", "http://127.0.0.1:4100").rstrip("/")
BRIDGE = os.environ.get("WASLA_BRIDGE", "http://127.0.0.1:4101").rstrip("/")


# --------------------------------------------------------------------- helpers
def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def http(method, url, body=None, headers=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {}), round(time.time() - t0, 3)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed, round(time.time() - t0, 3)


def load_config():
    with open(os.path.join(ROOT, "config", "config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    with open(os.path.join(ROOT, "config", "issuers.json"), encoding="utf-8") as f:
        issuers = json.load(f)
    return cfg, issuers


def mint(issuer, aud, scope="agent.task agent.read", calls=50, brain=None, jti=None):
    """يصدر رمز قدرة موقّعاً. المفتاح لا يغادر جهازك."""
    header = {"alg": "HS256", "typ": "JWT", "kid": issuer.get("kid") or "sys_demo"}
    now = int(time.time())
    claims = {
        "iss": issuer["iss"],
        "sub": "user:demo",
        "aud": aud,
        "iat": now,
        "exp": now + 3600,
        "jti": jti or ("cap_" + hashlib.sha256(os.urandom(16)).hexdigest()[:16]),
        "scope": scope,
        "calls": calls,
        "pol": {"tools": [], "max_steps": 4, "max_seconds": 120,
                "max_output_chars": 8000, "brain": brain or "stub"},
    }
    hh = b64u(json.dumps(header, separators=(",", ":")).encode())
    pp = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(issuer["secret"].encode(), f"{hh}.{pp}".encode(), hashlib.sha256).digest()
    return f"{hh}.{pp}.{b64u(sig)}"


# ------------------------------------------------------------------ the brain
class Collector(threading.Thread):
    """يقف حيث يقف العقل: يقرأ الطابور ويجيب، ويعرف كيف يطلب أداة من العميل."""

    def __init__(self, bridge_key, plan):
        super().__init__(daemon=True)
        self.key = bridge_key
        self.plan = plan
        self.seen = set()
        self.stop = threading.Event()
        self.handled = []

    def run(self):
        while not self.stop.is_set():
            try:
                code, data, _ = http("GET", BRIDGE + "/bridge/pending",
                                     headers={"X-Bridge-Key": self.key}, timeout=10)
            except Exception:
                time.sleep(0.3)
                continue
            if code == 200:
                for job in data.get("pending") or []:
                    if job["id"] in self.seen:
                        continue
                    self.seen.add(job["id"])
                    self.answer(job)
            time.sleep(0.2)

    def answer(self, job):
        message, finish = self.plan(job)
        code, _, _ = http("POST", BRIDGE + "/bridge/answer",
                          {"job_id": job["id"], "message": message, "finish_reason": finish},
                          headers={"X-Bridge-Key": self.key}, timeout=10)
        self.handled.append((job["id"], finish, code))
        print(f"  [العقل] الطلب {job['id']} عمره {job['age_s']}s ← {finish} ({code})")


def last_user_text(job):
    for m in reversed(job.get("conversation") or []):
        if m.get("role") == "user":
            return str(m.get("content") or "")
    return ""


def has_tool_result(job):
    return any(m.get("role") == "tool" for m in job.get("conversation") or [])


def plan_plain(job):
    return {"role": "assistant", "content": f"جواب العقل على: {last_user_text(job)}"}, "stop"


def plan_tool(job):
    """أول مرة يطلب أداة، وبعد أن ينفّذها العميل يقرأ نتيجتها ويجيب."""
    if has_tool_result(job):
        result = ""
        for m in reversed(job.get("conversation") or []):
            if m.get("role") == "tool":
                result = str(m.get("content") or "")
                break
        return {"role": "assistant",
                "content": f"نفّذتَ أداةك، ونتيجتها {result}. هذا جوابي النهائي."}, "stop"
    return ({"role": "assistant", "content": None,
             "tool_calls": [{"id": "call_demo_1", "type": "function",
                             "function": {"name": "add", "arguments": "{\"a\":17,\"b\":25}"}}]},
            "tool_calls")


def plan_delayed(job, delay):
    """يجيب بعد أن ييأس العميل، لترى كيف يُسلَّم الجواب المتأخر."""
    time.sleep(delay)
    return {"role": "assistant", "content": "وصلت متأخراً، لكن الجواب لم يضِع."}, "stop"


# ---------------------------------------------------------------- the client
TOOLS = [{"type": "function", "function": {
    "name": "add", "description": "اجمع عددين. ينفّذها العميل لا العقل.",
    "parameters": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                   "required": ["a", "b"]}}}]


def run_tool(name, args):
    """العميل ينفّذ أداته بنفسه. هنا أداة حساب صغيرة، ويمكن أن تكون أي شيء."""
    if name == "add":
        return json.dumps({"result": args.get("a", 0) + args.get("b", 0)})
    return json.dumps({"error": f"unknown tool {name}"})


def client_turn(token, messages, tools=None, idem=None):
    body = {"model": "acp-stub", "stream": False, "messages": messages}
    if tools:
        body["tools"] = tools
    headers = {"Authorization": "Bearer " + token}
    if idem:
        headers["Idempotency-Key"] = idem
    code, data, elapsed = http("POST", BASE + "/v1/chat/completions", body, headers)
    if code != 200:
        print(f"  [العميل] رُفض الطلب: {code} {data}")
        sys.exit(1)
    acp = data.get("acp") or {}
    print(f"  [العميل] رد في {elapsed}s · brain={acp.get('brain')} · waited={acp.get('waited')}s"
          f" · fallback={acp.get('fallback')} · late={acp.get('late')}")
    return data


def main():
    cfg, issuers = load_config()
    bridge_key = cfg["bridge_key"]
    kid = next(iter(issuers))
    issuer = dict(issuers[kid], kid=kid)
    aud = BASE + "/mcp"
    token = mint(issuer, aud, brain="stub")
    print(f"البوابة: {BASE}   ·   الجمع: {BRIDGE}")
    print(f"أصدرتُ قدرة: {token[:28]}…  (جمهورها {aud})")

    box = {}

    def start(plan):
        box["c"] = Collector(bridge_key, plan)
        box["c"].start()
        return box["c"]

    def stop():
        if "c" in box:
            box["c"].stop.set()
            box["c"].join(timeout=2)

    print("\n١) دور عادي: العميل يسأل، والعقل يجيب")
    start(plan_plain)
    data = client_turn(token, [{"role": "user", "content": "مرحباً وصلة"}])
    print("  الجواب:", data["choices"][0]["message"]["content"])

    print("\n٢) دور بأداة: العقل يطلب أداة، والعميل ينفّذها بنفسه")
    box["c"].plan = plan_tool
    messages = [{"role": "user", "content": "كم يساوي ١٧ زائد ٢٥؟ استخدم أداتك."}]
    for _ in range(3):
        data = client_turn(token, messages, tools=TOOLS)
        choice = data["choices"][0]
        msg = choice["message"]
        if choice.get("finish_reason") != "tool_calls":
            print("  الجواب النهائي:", msg.get("content"))
            break
        for call in msg.get("tool_calls") or []:
            args = json.loads(call["function"].get("arguments") or "{}")
            out = run_tool(call["function"]["name"], args)
            print(f"  [العميل] نفّذتُ {call['function']['name']}({args}) ← {out}")
            messages = messages + [msg, {"role": "tool", "tool_call_id": call["id"], "content": out}]

    print("\n٣) إعادة الإرسال: لا يجمع أحد فيجيب البديل، ثم نفس الطلب يُعاد من المخزّن فوراً")
    stop()
    body_msgs = [{"role": "user", "content": "اكتب سطراً واحداً عن وصلة."}]
    _, before, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    first = client_turn(token, body_msgs, idem="demo-replay-1")
    print("  الأول (بديل):", str(first["choices"][0]["message"]["content"])[:70])
    _, mid, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    again = client_turn(token, body_msgs, idem="demo-replay-1")
    _, after, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    print(f"  الثاني: نفس المعرّف؟ {first.get('id') == again.get('id')} · "
          f"مهام جديدة عند العقل: {after.get('asked', 0) - mid.get('asked', 0)} · "
          f"إعادات مخزّنة: {after.get('replayed', 0) - mid.get('replayed', 0)}")

    print("\n٤) جواب متأخر: العقل يجيب بعد أن ييأس العميل")
    wait_s = float(after.get("wait_seconds") or 25)
    delay = wait_s + 3
    print(f"  مهلة الجمع {wait_s}s · العقل سيتأخر {delay}s")
    col = start(lambda job: plan_delayed(job, delay))
    question = "هل أنت يقظ؟"
    n0 = len(col.handled)
    data = client_turn(token, [{"role": "user", "content": question}])
    print("  جواب البديل:", str(data["choices"][0]["message"]["content"])[:70])
    deadline = time.time() + delay + 10
    while len(col.handled) == n0 and time.time() < deadline:
        time.sleep(0.3)
    again = client_turn(token, [{"role": "user", "content": question}])
    print("  عند إعادة السؤال نفسه:", again["choices"][0]["message"]["content"],
          "· late =", (again.get("acp") or {}).get("late"))
    stop()

    print("\n٥) النبض يطابق الطابور، ويعود إلى صفر بعد المهلة")
    wait_s = float(after.get("wait_seconds") or 25)
    stop()

    def one_turn():
        client_turn(token, [{"role": "user", "content": "دور بلا جامع، لفحص النبض"}])

    thread = threading.Thread(target=one_turn)
    thread.start()
    parked = None
    for _ in range(40):
        time.sleep(0.2)
        _, pulse, _ = http("GET", BASE + "/pulse")
        if pulse.get("pending"):
            parked = pulse.get("pending")
            break
    _, mid_state, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    _, mid_pending, _ = http("GET", BRIDGE + "/bridge/pending", headers={"X-Bridge-Key": bridge_key})
    print(f"  أثناء الانتظار: /pulse={parked} · pending_now={mid_state.get('pending_now')} · count={mid_pending.get('count')}")
    thread.join(timeout=wait_s + 20)
    _, pulse_after, _ = http("GET", BASE + "/pulse")
    _, state_after, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    _, pend_after, _ = http("GET", BRIDGE + "/bridge/pending", headers={"X-Bridge-Key": bridge_key})
    agree = (parked == 1 and mid_state.get("pending_now") == 1 and mid_pending.get("count") == 1)
    cleared = (pulse_after.get("pending") == 0 and state_after.get("pending_now") == 0
               and pend_after.get("count") == 0)
    print(f"  بعد المهلة: /pulse={pulse_after.get('pending')} · pending_now={state_after.get('pending_now')}"
          f" · count={pend_after.get('count')}")
    print("  مطابقة أثناء الانتظار: " + ("نعم" if agree else "لا")
          + " · عاد إلى صفر بعد المهلة: " + ("نعم" if cleared else "لا"))
    if not (agree and cleared):
        print("  فشل فحص النبض")
        sys.exit(1)

    print("\nانتهت الدورة. حالة الجمع:")
    _, state, _ = http("GET", BRIDGE + "/bridge/state", headers={"X-Bridge-Key": bridge_key})
    print(" ", json.dumps(state, ensure_ascii=False))


if __name__ == "__main__":
    main()
