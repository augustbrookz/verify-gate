# xyntherium-gate-executor

Check a Xyntherium gate token where the side effect happens. A token is bound to the exact action that was approved,
signed twice (Ed25519 and ML-DSA-65; both must verify), short-lived and single-use. The executor refuses any action
that is not exactly the one approved, and says why.

```python
from xyntherium_gate_executor import MemoryNonceStore, verify_token

spent = MemoryNonceStore()  # one process; use a shared store across processes
r = verify_token(token, {"principal": principal, "action": action, "target": target,
                         "parameters": parameters, "scope": scope},
                 audience="executor:refunds", nonce_store=spent)
if not r["ok"]:
    raise RuntimeError("refused: %s (%s)" % (r["refusal"], r["detail"]))
```

Call it in the component that performs the action, not in the agent that asked for it. It checks the signatures, the
times, the audience, every part of the action, the limits, the state versions you pass, and single use through your
nonce store. The gate's own signing keys are built in.

Python 3.8 or later, standard library only. The same checks as the TypeScript package `@xyntherium/gate-executor`,
held equal by a shared test suite. Docs: https://xyntherium.com/docs/gate. MIT.
