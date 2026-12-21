"""Runs cases written by tests/gate/executor-sdk.test.ts and prints {name: "ok" | refusal}."""
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from xyntherium_gate_executor import verify_token  # noqa: E402

d = json.load(open(sys.argv[1]))
now = datetime.datetime.fromisoformat(d["now"].replace("Z", "+00:00"))
out = {}
for c in d["cases"]:
    r = verify_token(c["token"], c["doing"], audience=c["audience"], keys=d["keys"], current_state=c["state"], now=now)
    out[c["name"]] = "ok" if r["ok"] else r["refusal"]
print(json.dumps(out))
