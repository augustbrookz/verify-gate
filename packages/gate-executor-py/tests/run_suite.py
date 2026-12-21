"""Runs every case of bench/gate-tokens/cases.json through the Python SDK; prints {id: "accepted" | refusal}."""
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from xyntherium_gate_executor import MemoryNonceStore, verify_token  # noqa: E402

suite = json.load(open(sys.argv[1]))
out = {}
for c in suite["cases"]:
    cx = c["context"]
    now = datetime.datetime.fromisoformat(cx["now"].replace("Z", "+00:00"))
    store = MemoryNonceStore()
    res = "accepted"
    for _ in range(c["spends"]):
        r = verify_token(c["token"], c["doing"], audience=cx["audience"], keys=suite["keys"], caller_key=cx.get("caller_key"), on_behalf_of=cx.get("delegating_user"), current_state=cx.get("current_state"), nonce_store=store, now=now)
        res = "accepted" if r["ok"] else r["refusal"]
    out[c["id"]] = res
print(json.dumps(out))
