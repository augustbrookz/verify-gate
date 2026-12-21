# xyn-check

Check the Xyntherium gate yourself. `xyn-check` sends a fixed list of attacks to the gate's **test mode** and prints
PASS or FAIL for each, then a total.

```sh
npx xyn-check@0.1.0 --key xyn_test_…
```

Pin the version, as above, and review each new release before you upgrade.

- **Test keys, never live ones.** It refuses a key that does not start with `xyn_test_`, and it stops if any answer is
  not labeled test mode. Test decisions are made on synthetic evidence by the same decision code as live ones, and
  stored nowhere: nothing it sends can move money or change a record.
- **What each line means:** https://www.xyntherium.com/docs/check-it-yourself, which also lists the rules a test key
  cannot show from outside, and why.
- **Receipts are checked offline** with `verify-receipt.mjs`, the receipt verifier published at
  https://www.xyntherium.com/receipts/verify-receipt.mjs, shipped here unchanged.
- Node 18.17 or later. No dependencies. No telemetry: it talks to the endpoint you give it (`--endpoint`, default
  `https://www.xyntherium.com/v1/gate/sandbox`) and nothing else. `--json` prints one JSON object.

Exit code 0: every attack passed. 1: at least one failed. 2: bad usage, or a key that is not a test key. MIT.
