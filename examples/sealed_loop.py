#!/usr/bin/env python3
"""إثبات قناة وصلة المختومة، من الطرف إلى الطرف، على هذا الجهاز.

يشغّل بنفسه: البوابة (4100/4101) في وضع الختم، والوسيط المحلي (4102).
ثم ينفّذ دورة كاملة ويفحص خمسة أشياء:

  ١. دور عادي: العميل يتكلّم الوسيط، والوسيط يختم، والعقل يفتح ويجيب مختوماً، والعميل يقرأ.
  ٢. البوابة ترفض النصّ الصريح: لا سقوط، ولا استثناء.
  ٣. الطابور لا يحمل نصّاً: ما في /bridge/pending ظرف معتم فقط.
  ٤. السجلات والتدقيق لا تحمل نصّاً: يُفتّش الملفان عن كلمة الدور وعن الجواب.
  ٥. ظرف خاطئ يفشل مغلقاً: مفتاح آخر لا يفتح، والبوابة لا تخترع جواباً.

يحتاج مكتبة `cryptography` (لطرفي الوسيط والعقل فقط، لا للبوابة).

    python3 examples/sealed_loop.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
import wasla_seal as seal  # noqa: E402

SECRET_MARK = "كلمة-سرية-في-الدور-8f3a"
ANSWER_MARK = "جواب-مختوم-91bd"
WRONG_KEY_MARK = "ظرف-لمفتاح-آخر-77aa"

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("  ✅ " if ok else "  ❌ ") + name + ((" — " + detail) if detail else ""))
    return ok


def http(method, url, body=None, headers=None, timeout=90):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode()
            return response.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}
    except urllib.error.URLError:
        return 0, {}


def mint(issuer, aud):
    import base64
    import hashlib
    import hmac

    def b64u(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = {"alg": "HS256", "typ": "JWT", "kid": "sys_demo"}
    now = int(time.time())
    claims = {"iss": issuer["iss"], "sub": "user:sealed-demo", "aud": aud, "iat": now,
              "exp": now + 3600, "jti": "cap_sealed_demo", "scope": "agent.task agent.read",
              "calls": 50, "pol": {"tools": [], "max_steps": 3, "max_seconds": 60,
                                   "max_output_chars": 8000, "brain": "stub"}}
    hh = b64u(json.dumps(header, separators=(",", ":")).encode())
    pp = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(issuer["secret"].encode(), f"{hh}.{pp}".encode(), hashlib.sha256).digest()
    return f"{hh}.{pp}.{b64u(sig)}"


def main():
    root = tempfile.mkdtemp(prefix="wasla-sealed-")
    cfg_dir = os.path.join(root, "config")
    os.makedirs(cfg_dir, exist_ok=True)
    key_path = os.path.join(root, "agent.key")
    seal.save_private(key_path, seal.new_private())
    public_doc = seal.public_document(key_path)
    bridge_key = "test-bridge-key"
    issuer = {"iss": "sys:demo-app", "secret": "s3cret-demo"}

    json.dump({"handle_key": "handle", "bridge_key": bridge_key, "default_brain": "stub",
               "bridge_enabled": True, "bridge_wait_seconds": 10,
               "seal": {"enabled": True, "kid": public_doc["kid"],
                        "public_key": public_doc["public_key"]}},
              open(os.path.join(cfg_dir, "config.json"), "w"))
    json.dump({"sys_demo": dict(issuer, name="demo")}, open(os.path.join(cfg_dir, "issuers.json"), "w"))

    env = dict(os.environ, ACP_ROOT=root, ACP_PORT="4100", ACP_BRIDGE_PORT="4101",
               ACP_BRIDGE_WAIT="10", ACP_PUBLIC_BASE="http://127.0.0.1:4100")
    log_path = os.path.join(root, "gateway.log")
    gateway = subprocess.Popen([sys.executable, os.path.join(ROOT_DIR, "acp_server.py")],
                               env=env, stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    shim_log = os.path.join(root, "shim.log")
    shim = subprocess.Popen([sys.executable, os.path.join(ROOT_DIR, "tools", "wasla_shim.py"),
                             "--upstream", "http://127.0.0.1:4100", "--listen", "127.0.0.1:4102"],
                            stdout=open(shim_log, "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            if http("GET", "http://127.0.0.1:4100/health", timeout=2)[0] == 200:
                break
            time.sleep(0.25)
        else:
            print("البوابة لم تقلع. آخر سطور سجلها:")
            print(open(log_path, encoding="utf-8").read()[-1500:])
            return 1
        for _ in range(40):
            if http("GET", "http://127.0.0.1:4102/health", timeout=2)[0] == 200:
                break
            time.sleep(0.25)
        else:
            print("الوسيط لم يقلع"); return 1

        token = mint(issuer, "http://127.0.0.1:4100/mcp")
        private_raw = seal.load_private(key_path)

        print("\n١) دورة مختومة كاملة")
        answer_holder = {}

        def client():
            answer_holder["r"] = http(
                "POST", "http://127.0.0.1:4102/v1/chat/completions",
                {"model": "acp-stub", "stream": False,
                 "messages": [{"role": "user", "content": f"احسب شيئاً. {SECRET_MARK}"}]},
                headers={"Authorization": "Bearer " + token}, timeout=60)

        t_start = time.time()
        thread = threading.Thread(target=client)
        thread.start()

        job = None
        deadline = time.time() + 15
        while time.time() < deadline:
            status, data = http("GET", "http://127.0.0.1:4101/bridge/pending",
                                headers={"X-Bridge-Key": bridge_key}, timeout=10)
            if status == 200 and data.get("pending"):
                job = data["pending"][0]
                break
            time.sleep(0.2)
        if not check("الطابور أظهر دوراً", job is not None):
            return 1
        check("الظرف معتم: لا نصّ في الطابور", SECRET_MARK not in json.dumps(job, ensure_ascii=False),
              f"مفاتيح الظرف: {sorted(job.keys())}")
        check("الظرف لمفتاح العقل", job.get("kid") == public_doc["kid"], str(job.get("kid")))

        message = seal.open_json(private_raw, job["envelope"])
        check("العقل فتح الدور", SECRET_MARK in json.dumps(message, ensure_ascii=False),
              f"{len(json.dumps(message))} حرفاً")

        reply = seal.seal_json(seal.b64d(job["envelope"]["epk"]),
                               {"role": "assistant", "content": ANSWER_MARK}, kid="reply")
        status, data = http("POST", "http://127.0.0.1:4101/bridge/answer",
                            {"job_id": job["id"], "sealed": reply, "by": "agent"},
                            headers={"X-Bridge-Key": bridge_key})
        check("البوابة قبلت الجواب المختوم", status == 200, f"status={status} body={json.dumps(data, ensure_ascii=False)[:200]}")

        thread.join(timeout=60)
        sealed_seconds = round(time.time() - t_start, 2)
        status, body = answer_holder.get("r", (0, {}))
        if status != 200:
            print("    shim log:", open(shim_log, encoding="utf-8").read()[-600:])
        content = ((body.get("choices") or [{}])[0].get("message") or {}).get("content")
        check("العميل قرأ الجواب نصّاً", status == 200 and content == ANSWER_MARK, f"status={status}")
        print(f"    زمن الدورة المختومة: {sealed_seconds}s · ظرف الدور {job.get('bytes')} بايت · "
              f"ظرف الجواب {len(reply['ct'])} بايت · بصمة {job.get('fingerprint')}")

        print("\n٢) النصّ الصريح مرفوض")
        status, data = http("POST", "http://127.0.0.1:4100/v1/chat/completions",
                            {"model": "acp-stub", "messages": [{"role": "user", "content": "مرحبا"}]},
                            headers={"Authorization": "Bearer " + token})
        error = (data.get("error") or {})
        check("البوابة ردّت 400", status == 400, str(error.get("type")))
        check("السبب envelope_required", error.get("type") == "envelope_required")

        print("\n٣) لا نصّ في السجل ولا في التدقيق")
        audit_path = os.path.join(root, "data", "audit.jsonl")
        audit_text = open(audit_path, encoding="utf-8").read() if os.path.exists(audit_path) else ""
        log_text = open(log_path, encoding="utf-8").read()
        check("التدقيق خالٍ من نصّ الدور", SECRET_MARK not in audit_text)
        check("التدقيق خالٍ من نصّ الجواب", ANSWER_MARK not in audit_text)
        check("سجل البوابة خالٍ من النصّين",
              SECRET_MARK not in log_text and ANSWER_MARK not in log_text)
        check("التدقيق يحمل بصمة وبايتات",
              "fp=env_" in audit_text and "bytes=" in audit_text)

        print("\n٤) ظرف لمفتاح آخر يفشل مغلقاً")
        other_private = seal.new_private()
        wrong = seal.seal(seal.public_of(other_private), json.dumps(
            {"role": "user", "content": WRONG_KEY_MARK}).encode(), kid=public_doc["kid"])
        opened = True
        try:
            seal.open_envelope(private_raw, wrong)
        except seal.SealError:
            opened = False
        check("العقل لم يستطع فتح ظرف غريب", not opened)

        print("\n٥) لا جواب: البوابة لا تخترع واحداً")
        holder = {}

        def client2():
            holder["r"] = http("POST", "http://127.0.0.1:4102/v1/chat/completions",
                               {"model": "acp-stub", "stream": False,
                                "messages": [{"role": "user", "content": "دور بلا جواب"}]},
                               headers={"Authorization": "Bearer " + token}, timeout=60)

        thread2 = threading.Thread(target=client2)
        thread2.start()
        thread2.join(timeout=60)
        status, body = holder.get("r", (0, {}))
        check("الوسيط أعاد 504", status == 504,
              f"status={status} body={json.dumps(body, ensure_ascii=False)[:220]}")
        _, pulse = http("GET", "http://127.0.0.1:4100/pulse")
        _, state = http("GET", "http://127.0.0.1:4101/bridge/state",
                        headers={"X-Bridge-Key": bridge_key})
        check("النبض يعود صفراً بعد المهلة", pulse.get("pending") == 0 and state.get("pending_now") == 0,
              f"/pulse={pulse.get('pending')} pending_now={state.get('pending_now')}")

        print("\nالنتيجة")
        failed = [name for name, ok, _ in results if not ok]
        print(f"  {len(results) - len(failed)} من {len(results)} ناجحة")
        return 0 if not failed else 1
    finally:
        for proc in (shim, gateway):
            proc.terminate()
        time.sleep(0.3)
        for proc in (shim, gateway):
            try:
                proc.kill()
            except Exception:
                pass
        if os.environ.get("WASLA_KEEP") != "1":
            shutil.rmtree(root, ignore_errors=True)
        else:
            print("  (المجلد محفوظ في " + root + ")")


if __name__ == "__main__":
    raise SystemExit(main())
