"""The frozen token suite (bench/gate-tokens/cases.json, 550 cases, test keys only) through this package: each
control is accepted and each attack refused, as the suite expects. Exits 1 on any other result.

    python3 -I packages/gate-executor-py/tests/test_suite.py bench/gate-tokens/cases.json
"""
import datetime
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from xyntherium_gate_executor import MemoryNonceStore, verify_token  # noqa: E402

path = sys.argv[1]
raw = open(path, "rb").read()
manifest = json.load(open(os.path.join(os.path.dirname(path), "manifest.json")))
if hashlib.sha256(raw).hexdigest() != manifest["cases_sha256"]:
    sys.exit("cases.json does not match the SHA-256 in its manifest")
suite = json.loads(raw)
wrong = []
for c in suite["cases"]:
    cx = c["context"]
    now = datetime.datetime.fromisoformat(cx["now"].replace("Z", "+00:00"))
    store = MemoryNonceStore()
    res = "accepted"
    for _ in range(c["spends"]):
        r = verify_token(c["token"], c["doing"], audience=cx["audience"], keys=suite["keys"], caller_key=cx.get("caller_key"), on_behalf_of=cx.get("delegating_user"), current_state=cx.get("current_state"), nonce_store=store, now=now)
        res = "accepted" if r["ok"] else r["refusal"]
    if ("accept" if res == "accepted" else "refuse") != c["expect"]:
        wrong.append("%s: expected %s, got %s" % (c["id"], c["expect"], res))
if len(suite["cases"]) != manifest["cases"]:
    sys.exit("expected %d cases, read %d" % (manifest["cases"], len(suite["cases"])))
if wrong:
    print("\n".join(wrong))
    sys.exit("%d of %d cases wrong" % (len(wrong), len(suite["cases"])))
print("ok: %d of %d cases as expected" % (len(suite["cases"]), len(suite["cases"])))
