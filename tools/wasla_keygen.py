#!/usr/bin/env python3
"""يولّد زوج مفاتيح العقل: الخاص يبقى على جهازك، والعام وحده يُنشر على الجسر.

    python3 tools/wasla_keygen.py --out ~/.wasla/agent.key

يطبع كتلة الإعداد التي توضع في config.json للجسر، ولا يطبع المفتاح الخاص أبداً.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wasla_seal as seal  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="مفاتيح عقل وصلة")
    parser.add_argument("--out", required=True, help="مسار المفتاح الخاص (يُكتب بصلاحية 0600)")
    parser.add_argument("--force", action="store_true", help="يستبدل ملفاً موجوداً")
    args = parser.parse_args()

    if os.path.exists(args.out) and not args.force:
        print(json.dumps({"error": "key exists", "path": args.out,
                          "hint": "pass --force to replace it; anything sealed to the old key becomes unreadable"},
                         ensure_ascii=False))
        return 1

    private_raw = seal.new_private()
    seal.save_private(args.out, private_raw)
    public = seal.public_of(private_raw)
    kid = seal.key_id(public)
    print(json.dumps({
        "kid": kid,
        "public_key": seal.b64e(public),
        "private_key_file": os.path.abspath(args.out),
        "config_block": {"seal": {"enabled": True, "kid": kid, "public_key": seal.b64e(public)}},
        "note": "المفتاح الخاص في هذا الملف وحده. لا تنسخه إلى الجسر ولا إلى المستودع.",
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
