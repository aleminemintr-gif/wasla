#!/bin/sh
# يشغّل نسخة محلية كاملة من وصلة في أمر واحد.
# الاستخدام: ./examples/run_local.sh    ثم في طرفية ثانية: python3 examples/full_loop.py
set -e
cd "$(dirname "$0")/.."

mkdir -p config data
if [ ! -f config/config.json ]; then
  python3 - <<'PY'
import json, secrets, os
os.makedirs('config', exist_ok=True)
json.dump({"handle_key": secrets.token_hex(32), "bridge_key": secrets.token_hex(32),
           "default_brain": "stub", "bridge_enabled": True, "bridge_wait_seconds": 8},
          open('config/config.json','w'), indent=2)
json.dump({"sys_demo": {"iss": "sys:demo-app", "name": "local",
                        "secret": secrets.token_hex(32)}},
          open('config/issuers.json','w'), indent=2)
os.chmod('config/config.json', 0o600); os.chmod('config/issuers.json', 0o600)
print("أنشأت config/ بمفاتيح جديدة")
PY
fi

echo "مفتاح الجمع: $(python3 -c "import json;print(json.load(open('config/config.json'))['bridge_key'])")"
echo "مهلة الجمع محلياً ٨ ثوانٍ كي ترى السقوط على الدماغ البديل بسرعة (في الإنتاج ٢٥)"
echo "البوابة على http://127.0.0.1:4100  ·  الجمع على http://127.0.0.1:4101"
echo "أوقف بـ Ctrl-C"

ACP_ROOT="$PWD" ACP_PORT=4100 ACP_BRIDGE_PORT=4101 ACP_BRIDGE_WAIT=8 \
ACP_PUBLIC_BASE=http://127.0.0.1:4100 \
exec python3 acp_server.py
