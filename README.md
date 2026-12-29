# Verify Gate

**Fail the pull request when your AI's answers stop being supported by your approved sources.**

This repository holds the open parts of [Xyntherium Verify](https://xyntherium.com/developers), which checks an AI-drafted answer against the documents it was supposed to follow. It catches a dropped condition ("within 30 days *for unopened items*"), a changed number, a flipped "may not", or a statement the documents never make. Every verdict quotes the passage it rests on.

- **Verify Gate**, a GitHub Action (`action.yml` at the root of this repository), runs your golden questions on every pull request. It applies a written release policy (pass, warn, hold or block) and writes a SARIF file and a hash-chained, optionally signed ledger of the run.
- **The engine** (`@xyntherium/verify-core`) is deterministic code: span matching, qualifier rules, numeric and date checks. It uses no model, makes no network calls and has no dependencies, and it runs in your CI.

> Verdicts describe whether the supplied passages support each claim, not whether a claim is true in the world. Evidence support for supplied sources only; not a compliance certification or legal assessment.

> **Notice, December 29, 2026.** If you copied `examples/payout-guard`, replace it. The earlier version could say "not sent" of a payment that may have been made, and "sent" of one that the rail refused. What was wrong and what to do: [examples/payout-guard](examples/payout-guard/README.md).

## One example

![A support answer drafted by claude-haiku-5-5 (left) and the same answer through verify_answer (right), which names the final-sale exception the answer left out](assets/launch-side-by-side.png)

A support assistant (claude-haiku-5-5, asked for one short sentence) answered a refund question from a store's return policy and left out the final-sale exception. Run the same check yourself. It needs no account and no key, because the published example inputs run free on the hosted server:

```bash
npx -y @modelcontextprotocol/inspector --cli https://www.xyntherium.com/mcp --transport http \
  --method tools/call --tool-name verify_answer \
  --tool-arg 'question=can I get a refund on the jacket I got 2 weeks ago? it doesn'\''t fit' \
  --tool-arg 'answer=Yes, if it'\''s unworn with tags attached, it'\''s returnable within 30 days of delivery; non-members pay a $7 fee.' \
  --tool-arg 'sources=[{"id":"returns","title":"Northwind Outfitters: Returns and refunds","text":"Returns and refunds\n\nUnworn items can be returned for a full refund within 30 days of delivery. Items must have their original tags attached.\n\nShipping costs are not refunded. Return shipping is free for Northwind members; other customers pay a $7 return label fee, deducted from the refund.\n\nFinal-sale items, including anything bought in the clearance section, cannot be returned or exchanged.\n\nRefunds are issued to the original payment method within 5 business days of receiving the return. Gift purchases are refunded as store credit."}]'
```

The exact wording of the result can differ between runs, because the hosted server uses a model to split an answer into claims. The full write-up is at https://xyntherium.com/developers/launch.

## Quickstart

```bash
npx @xyntherium/verify-cli init        # drafts verify-gate.yml from your docs, plus .github/workflows/verify-gate.yml
npx @xyntherium/verify-cli run         # first result, locally: code only, no API key
```

Or add the Action by hand:

```yaml
# .github/workflows/verify-gate.yml
on: pull_request
permissions: { contents: read, pull-requests: write, security-events: write, checks: write }
jobs:
  verify-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: augustbrookz/verify-gate@v0
        with:
          config: verify-gate.yml
```

New installations start in **report-only** mode: the Gate comments on the pull request, uploads SARIF and writes the ledger, but it never fails the job until you set `policy.enforcement: enforce`. See [`packages/verify-action/README.md`](packages/verify-action/README.md) for the golden set, the decisions and the document-change mode.

**Local mode** (the default) is free and unmetered; nothing leaves your runner. **Hosted mode** (`mode: hosted` with an API key) adds model-assisted claim splitting and qualifier analysis on Xyntherium's servers. It is metered against the same plan as the API ([pricing](https://xyntherium.com/pricing)).

## What is in this repository

| Package | Published as | What it does |
|---|---|---|
| [`verify-core`](packages/verify-core) | `@xyntherium/verify-core` | The deterministic engine: claims, spans, qualifiers, numbers, dates, the rules (versioned, with a public changelog) and the evidence-ledger hash chain |
| [`verify-policy`](packages/verify-policy) | `@xyntherium/verify-policy` | The Gate's release policy (pass / warn / hold / block), the SARIF writer, and **the Gate ledger format and its verifier** (JCS hash chain, Ed25519 signatures) |
| [`verify-parity`](packages/verify-parity) | `@xyntherium/verify-parity` | Document-change parity: which edits to a source are cosmetic and which change a condition |
| [`verify-action`](packages/verify-action) | (this repository's `action.yml`) | The GitHub Action |
| [`verify-cli`](packages/verify-cli) | `@xyntherium/verify-cli` | `init`, `pin`, `run`, `ledger verify`, `keygen` |
| [`verify-sdk`](packages/verify-sdk) | `@xyntherium/verify-sdk` | A thin TypeScript client for the hosted API |
| [`verify-mcp`](packages/verify-mcp) | `@xyntherium/verify-mcp` | An MCP server (stdio) exposing `verify_answer`, a client of the hosted API |
| [`verify-bench`](packages/verify-bench) | `@xyntherium/verify-bench` | The open benchmark: items, labels by construction, the scorer, every published run, and `verify-bench-reproduce` |
| [`xyntherium`](packages/xyntherium) | `xyntherium` | The `npx xyntherium …` alias for the CLI |
| [`gate-executor`](packages/gate-executor) | `@xyntherium/gate-executor` | Check a gate token where the side effect happens: both signatures, the times, the audience, every part of the action, the limits and single use |
| [`gate-executor-py`](packages/gate-executor-py) | `xyntherium-gate-executor` (PyPI) | The same checks in Python, standard library only. A shared suite of 550 tokens keeps the two equal |
| [`agent`](packages/agent) | `@xyntherium/agent` | Ask the gate before an agent acts: `execute()` and wrappers for the Vercel AI SDK, the OpenAI Agents SDK, LangGraph and MCP |
| [`agent-py`](packages/agent-py) | `xyntherium-agent` (PyPI) | The same in Python, standard library only |
| [`xyn-check`](packages/xyn-check) | `xyn-check` | Check the gate yourself: a fixed list of attacks against its test mode, PASS or FAIL for each. Test keys only |
| [`plugins/xyntherium-verify`](plugins/xyntherium-verify) | Claude plugin | A skill that tells Claude when to call `verify_answer` (and when not to), with the hosted MCP server: `/plugin marketplace add augustbrookz/verify-gate` |

## What is public and what is not

**Public, here, under the MIT license:**
- everything that decides a verdict in code;
- the Gate policy;
- the ledger format and its verifier;
- the CLI, the Action, the SDKs and the MCP client;
- the gate token executors (TypeScript and Python) and the agent SDKs;
- the benchmark scorer and its items.

Anything the Gate does in local mode, you can read, run and audit.

**Not public:**
- **Model escalation:** which model is asked, when a claim escalates, and the cost and deadline logic in the hosted service.
- **The prompts** the hosted service sends to those models.
- **Held-out labels of any benchmark set that has not yet been scored.** The v1.1 held-out split is public: it has been scored once per rules version (six times) and is no longer an untouched test. The fresh held-out set that ships with benchmark v1.2 keeps its labels private until it has been scored.
- **Telemetry**, and everything else about the hosted service's operation: accounts, keys, billing and logs.

The hosted API runs the same `verify-core` you see here, at the rules version it reports in every response (`versions.rules`). The models only propose: every quote a model offers is located in the source by this code, and a quote that is not there is discarded.

## Check a ledger record yourself

Every Gate run writes `.xyntherium/verify-gate-ledger.json`. To check it offline:

```bash
npx @xyntherium/verify-cli ledger verify .xyntherium/verify-gate-ledger.json --public-key gate.pub      # a key you hold
npx @xyntherium/verify-cli ledger verify .xyntherium/verify-gate-ledger.json --keys https://xyntherium.com/v1/gate/keys   # hosted runs
```

This recomputes:
- every case hash and the RFC 8785 (JCS) hash chain, from the first case to the head;
- the run hash;
- the Ed25519 signature over the run.

A valid signature establishes integrity and origin for the signed record. It does not establish that the instruction, evidence, claims, policy, action or outcome is true, lawful, complete, authorized or appropriate. Format: [`schemas/verify-gate-ledger-1.1.0.schema.json`](schemas/verify-gate-ledger-1.1.0.schema.json).

## Reproduce the published benchmark numbers

```bash
npx -y -p @xyntherium/verify-core@2.0.0 -p @xyntherium/verify-bench@1.1.2 verify-bench-reproduce
```

This reruns rules 13.2.0 on all 2,040 items (no model, no key, a few seconds) and checks every prediction against the published run files: each rules version's run is in [`packages/verify-bench/results`](packages/verify-bench/results), labeled by version. The held-out split has been scored once per rules version since 1.0.0, so the figures it prints for 13.2.0 are a regression check, not a held-out result. Method: https://xyntherium.com/verify/benchmark/method.

Those 2,040 items have been scored once per rules version, so they are no longer untouched. On a blind test of 300 new answers (fresh set 1, 2026-10-19), Verify’s code-only rules 2.1.0 let through 8 of 220 flawed answers; AI judges let through 52 to 75 of the same 220. After fixing those 8, rules 13.2.0 allow 0 of 220 on the same set (fresh set 1, run again 2026-12-21): a regression check, not a new test. RAGAS and other checkers ran on the same answers too. Every result, including where Verify loses: https://xyntherium.com/verify/benchmark/compare.

## Releases

None of these packages is published yet. When they are, each is published from this repository by a workflow that runs
only when started by hand, for a signed tag on `main`, after a check that every commit reached `main` through a pull
request and is signed. A person approves every release:

- **npm** ([`publish-npm.yml`](.github/workflows/publish-npm.yml)): the workflow stages the version, with provenance,
  through npm trusted publishing (no token). It goes live only when a maintainer approves it on npmjs.com with two-factor
  authentication.
- **PyPI** ([`publish-pypi.yml`](.github/workflows/publish-pypi.yml)): the workflow builds and tests the package, then
  uploads it through trusted publishing, with attestations, after the environment's reviewer approves.

To check a release, confirm it was built here, from a commit on `main`:

```bash
npm view @xyntherium/gate-executor@0.1.0 dist.attestations   # a provenance attestation, naming this repository
npm audit signatures                                          # in a project that installed it
```

On PyPI, each file's page shows its attestation under "Provenance", with this repository and workflow.

## Develop

```bash
npm ci
npm run build     # every package, in dependency order
npm test          # also runs the Python packages' tests (python3)
```

Node 24 or later; Python 3.8 or later for the Python packages. The Action's bundle (`packages/verify-action/dist`) is committed and must be rebuilt (`npm run build`) whenever `verify-core`, `verify-policy` or `verify-parity` changes.

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately, not in a public issue.

## License

MIT. See [LICENSE](LICENSE).
