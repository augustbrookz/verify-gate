# @xyntherium/gate-executor

Check a Xyntherium gate token where the side effect happens. A token is bound to the exact action that was
approved, signed twice (Ed25519 and ML-DSA-65), short-lived and single-use; the executor refuses any action that is
not exactly the one approved, and says why.

```ts
import { memoryNonceStore, verifyToken } from '@xyntherium/gate-executor';

const spent = memoryNonceStore(); // use a shared store across processes
const check = await verifyToken(token, { principal, action, target, parameters, scope }, { audience: 'executor:refunds', nonceStore: spent });
if (!check.ok) throw new Error(`refused: ${check.refusal} (${check.detail})`);
```

Node 24 or later. A command-line checker is published at https://xyntherium.com/gate/verify-token-v2.mjs. MIT.
