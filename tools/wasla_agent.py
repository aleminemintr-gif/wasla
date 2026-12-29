#!/usr/bin/env python3
"""طرف العقل في WASLA/1.1: يقرأ الأظرفة ويفتحها هنا، ويختم الجواب.

الجسر لا يملك هذا المفتاح، ولا يستطيع فتح أي ظرف. الفتح يحدث في هذه العملية وحدها.

    # ما ينتظر الآن، مفكوكاً
    python3 tools/wasla_agent.py pending --bridge https://acp-api.example.com \
        --key ~/.wasla/agent.key --bridge-key-file ~/.wasla/bridge.key

    # الجواب، مختوماً إلى مفتاح العميل المؤقت
    python3 tools/wasla_agent.py answer --bridge https://acp-api.example.com \
        --key ~/.wasla/agent.key --bridge-key-file ~/.wasla/bridge.key \
        --job job_abc123 --text "جوابي"

    # أو رسالة كاملة فيها tool_calls، من ملف
    python3 tools/wasla_agent.py answer ... --job job_abc123 --message-file msg.json

    # مراقبة مستمرة: يطبع كل دور جديد مفكوكاً، سطراً لكل دور
    python3 tools/wasla_agent.py watch --bridge ... --key ... --bridge-key-file ... --every 3
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wasla_seal as seal  # noqa: E402

REPLY_KID = "reply"


def http(method, url, body=None, headers=None, timeout=60):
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


def read_bridge_key(args):
    if args.bridge_key_file:
        with open(args.bridge_key_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get("WASLA_BRIDGE_KEY", "")


def open_job(private_raw, job):
    """يفتح ظرف الدور. أي خلل يرفع SealError، ولا يُعاد نصّ بديل."""
    envelope = job.get("envelope")
    if not envelope:
        raise seal.SealError("job carries no envelope (the gateway is not in sealed mode)")
    message = seal.open_json(private_raw, envelope)
    return envelope, message


def cmd_pending(args):
    private_raw = seal.load_private(args.key)
    status, data = http("GET", args.bridge.rstrip("/") + "/bridge/pending",
                        headers={"X-Bridge-Key": read_bridge_key(args)})
    if status != 200:
        print(json.dumps({"error": "bridge refused", "status": status, "body": data}, ensure_ascii=False))
        return 1
    out = []
    for job in data.get("pending") or []:
        entry = {"id": job["id"], "age_s": job.get("age_s"), "meta": job.get("meta"),
                 "bytes": job.get("bytes"), "fingerprint": job.get("fingerprint")}
        try:
            _, message = open_job(private_raw, job)
            entry["message"] = message
        except seal.SealError as exc:
            entry["error"] = str(exc)
        out.append(entry)
    print(json.dumps({"count": len(out), "pending": out}, ensure_ascii=False, indent=2))
    return 0


def cmd_answer(args):
    private_raw = seal.load_private(args.key)
    bridge_key = read_bridge_key(args)
    status, data = http("GET", args.bridge.rstrip("/") + "/bridge/pending",
                        headers={"X-Bridge-Key": bridge_key})
    if status != 200:
        print(json.dumps({"error": "bridge refused", "status": status, "body": data}, ensure_ascii=False))
        return 1
    job = next((j for j in (data.get("pending") or []) if j["id"] == args.job), None)
    if job is None:
        print(json.dumps({"error": "no such pending job", "job": args.job}, ensure_ascii=False))
        return 1
    envelope, _ = open_job(private_raw, job)

    if args.message_file:
        with open(args.message_file, "r", encoding="utf-8") as f:
            message = json.load(f)
    else:
        message = {"role": "assistant", "content": args.text}
    if not message.get("content") and not message.get("tool_calls"):
        print(json.dumps({"error": "empty answer"}, ensure_ascii=False))
        return 1

    reply = seal.seal_json(seal.b64d(envelope["epk"]), message, kid=REPLY_KID)
    status, data = http("POST", args.bridge.rstrip("/") + "/bridge/answer",
                        {"job_id": args.job, "sealed": reply, "by": "agent"},
                        headers={"X-Bridge-Key": bridge_key})
    print(json.dumps({"status": status, "bridge": data,
                      "bytes": len(reply["ct"]), "fingerprint": seal.fingerprint(reply)},
                     ensure_ascii=False))
    return 0 if status == 200 else 1


def cmd_watch(args):
    private_raw = seal.load_private(args.key)
    bridge_key = read_bridge_key(args)
    seen = set()
    print(json.dumps({"watching": args.bridge, "every_s": args.every}, ensure_ascii=False), flush=True)
    try:
        while True:
            status, data = http("GET", args.bridge.rstrip("/") + "/bridge/pending",
                                headers={"X-Bridge-Key": bridge_key}, timeout=15)
            if status == 200:
                for job in data.get("pending") or []:
                    if job["id"] in seen:
                        continue
                    seen.add(job["id"])
                    line = {"id": job["id"], "age_s": job.get("age_s"), "meta": job.get("meta")}
                    try:
                        _, message = open_job(private_raw, job)
                        line["message"] = message
                    except seal.SealError as exc:
                        line["error"] = str(exc)
                    print(json.dumps(line, ensure_ascii=False), flush=True)
            elif status in (401, 403):
                print(json.dumps({"error": "bridge refused", "status": status}, ensure_ascii=False), flush=True)
                return 1
            time.sleep(args.every)
    except KeyboardInterrupt:
        return 0


def main():
    parser = argparse.ArgumentParser(description="طرف العقل في وصلة 1.1")
    parser.add_argument("command", choices=["pending", "answer", "watch"])
    parser.add_argument("--bridge", required=True, help="عنوان منفذ الجمع، مثال https://acp-api.example.com")
    parser.add_argument("--key", required=True, help="ملف المفتاح الخاص للعقل")
    parser.add_argument("--bridge-key-file", help="ملف فيه مفتاح الجسر (أو متغيّر WASLA_BRIDGE_KEY)")
    parser.add_argument("--job", help="معرّف الدور، لأمر answer")
    parser.add_argument("--text", help="نصّ الجواب، لأمر answer")
    parser.add_argument("--message-file", help="ملف رسالة مساعد كاملة (فيها tool_calls مثلاً)")
    parser.add_argument("--every", type=float, default=3.0, help="ثواني بين سؤالي watch")
    args = parser.parse_args()
    handlers = {"pending": cmd_pending, "answer": cmd_answer, "watch": cmd_watch}
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
