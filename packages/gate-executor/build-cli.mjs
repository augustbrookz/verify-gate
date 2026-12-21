// Bundles src/cli.ts (with src/index.ts) into public/gate/verify-token-v2.mjs: one file, no dependencies.
import { build } from 'esbuild';

await build({
  entryPoints: [new URL('./src/cli.ts', import.meta.url).pathname],
  outfile: new URL('../../public/gate/verify-token-v2.mjs', import.meta.url).pathname,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node24',
  legalComments: 'none',
  banner: { js: '#!/usr/bin/env node\n// Built from packages/gate-executor (src/cli.ts and src/index.ts) by build-cli.mjs. Do not edit by hand.' },
});
