# Keeping this repo in sync with Carrier

This repo is a **mirror**: the bridge (`bridge/`) plus exactly the modules under
`src/` that the bridge imports from the main (private) Carrier repo — the
crypto, the wire protocol, the agent formatting and their helpers. The wire
format is additive and frozen (unknown frame kinds are dropped), so an
out-of-date copy still interoperates with the app — but it does so with
whatever the bridge could do on the day it was copied. This copy sat five weeks
behind once; the person who set it up then diagnosed a roster cap that the main
repo had lifted a fortnight earlier. Sync it when you change the bridge.

**Don't copy files by hand.** The set of shared modules is computed from the
imports (it grew from three files to seven without anyone noticing), and the
dependency versions follow the main repo. From a Carrier checkout:

```bash
node scripts/sync-claude-remote.mjs ~/carrier-claude-remote      # copy + pin versions
node scripts/sync-claude-remote.mjs --check ~/carrier-claude-remote   # just report drift
```

then here:

```bash
npm install
npm run typecheck
git diff                      # read it
git commit -am "Sync from carrier"
git push
```

The script copies `bridge/*.ts`, the plist, and the transitive closure of
relative imports into `src/` (today: `agentfmt`, `crypto`, `lockdown`, `pow`,
`protocol`, `sodium`, `sodium-pure`), and pins this `package.json`'s
dependencies to the main repo's versions for exactly the packages those files
import. It deliberately leaves this repo's own voice alone — `README.md`, this
file, `config.example.json`, `tsconfig.json`, the package name/scripts — and
never runs git. Anything it lists with `?` is a file this mirror still carries
that the main repo no longer has: delete it here.

`bridge/main.ts` now says "Claude Remote" in both repos, so there is no longer a
wording divergence to preserve.
