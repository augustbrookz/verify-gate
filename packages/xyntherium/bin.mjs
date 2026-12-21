#!/usr/bin/env node
// `npx xyntherium init` connects the AI tools on this machine to Xyntherium and gets a first signed receipt
// (connect.mjs). Everything else, `init --policy-gate` included, runs the Verify Gate CLI
// (@xyntherium/verify-cli) unchanged.
import { createRequire } from 'node:module';

const a = process.argv.slice(2);
if (a[0] === 'init' && !a.includes('--policy-gate')) {
  await import('./connect.mjs').then((m) => m.main?.());
} else {
  const require = createRequire(import.meta.url);
  await import(require.resolve('@xyntherium/verify-cli/dist/cli.js'));
}
