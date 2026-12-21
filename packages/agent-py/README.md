# xyntherium-agent

Ask the Xyntherium gate before an agent acts. `Xnt.execute()` sends the action to the gate and says whether to
proceed; wrappers put any function, a LangGraph node, an OpenAI Agents SDK tool or an MCP tool handler behind the gate.

```python
import os
from xyntherium_agent import Xnt

xnt = Xnt(api_key=os.environ["XYNTHERIUM_API_KEY"])
r = xnt.execute({"principal": "agent:refunds", "action": "refund.issue", "target": "order:A-1001",
                 "parameters": {"amount_cents": 2500}, "scope": ["refund:write"]},
                policy={"rules": [{"id": "cap", "type": "max_value", "field": "amount_cents", "max": 100000}]},
                idempotency_key="refund:A-1001")
if r["proceed"]:
    issue_refund("A-1001", 2500, token=r["token"])  # the executor checks the token with xyntherium-gate-executor
else:
    print(r["decision"], r["reasons"])
```

The token is not enforcement: the component that performs the action must check it.

**When the gate can't decide**, `execute()` asks again with the same nonce and idempotency key, after random waits
that grow and respect the gate's `Retry-After`. If there is still no decision, nothing runs: the answer is
`UNAVAILABLE` and the action is held. Money movements and irreversible actions stay held for a person; classes you
name in `replayable` (reversible and low-risk) are queued and each gets a real decision before it runs. What is held
lives in this process, and a restart drops it.

Python 3.8 or later, standard library only. Docs: https://xyntherium.com/docs/gate. MIT.
