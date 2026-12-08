# Contributing

Extensions here are building blocks, not opinions. Keep them thin: one model
type per concern, arguments for everything environment-specific, no thresholds
or policy baked in. A user's workflow decides what "bad" means.

## Layout

One directory per extension at the repo root, self-contained
(`paths.base: manifest` in its manifest):

```
<name>/manifest.yaml        publish manifest; repository: points at this directory
<name>/<name>.ts            source (a vault: <name>.ts exporting `vault`)
<name>/<name>_test.ts       tests beside the source (a *_test.ts file is correct,
                            the loader skips it as a model, which is what you want)
<name>/readme.vars.yaml     the ONLY hand-written README input
<name>/README.md            GENERATED, do not edit
<name>/LICENSE              MIT
```

## READMEs are generated

Do not write or edit any `<name>/README.md`, nor the extensions table in the
root README. Edit `readme.vars.yaml` (purpose line, a placeholder example
config, caveats) and run `scripts/gen-readme.ts`. Everything else in the README
(type names, methods, argument and resource schemas, version) comes from the
code via `swamp model type describe`. CI fails if a committed README differs
from the generated one. This is the rule because hand-written READMEs drifted
from the code on every fix and a README is published surface.

## Before you open a PR

```
deno fmt --check
swamp extension fmt <name>/manifest.yaml --check
deno test <name>/
swamp extension quality <name>/manifest.yaml
scripts/gen-readme.ts --check
scripts/scan-identifiers.sh <name>/
```

No real hostnames, IPs, domains, vault item paths, account IDs, or local paths.
not in code, comments, tests, or README examples. Use `<your-host>`,
`example.com`, `YOUR_API_KEY`, `203.0.113.0/24`, `2001:db8::/32`.

Pin every `npm:` import to an exact version. No new dependencies without
discussion. The registry bundles them, and each one is a supply-chain surface.

## Extensions that ship an app

An extension may list an app folder under `apps:`. Swamp ships its `app.yaml`,
`package.json`, `bun.lock` and built `dist/`, not its sources. Extra rules:

- Commit the built `dist/`: it is the payload the review hash covers. Run
  `swamp app build` before you commit. `publish.sh` rebuilds and refuses a
  `dist/` that differs. `node_modules/` and `.swamp-platform/` are ignored.
- Pin bun in the app's `mise.toml`. Put every library the app bundles in
  `dependencies`, and keep `bun.lock` at one version per package.
- Add a top-level `<name>_test.ts` (Deno) that checks the manifest and
  `app.yaml`. The app's own `bun test` suite runs in `publish.sh` gate 2;
  `deno fmt` and `deno test` leave the app folder out.
- The identifier scan reads every public text file of the extension, tests and
  fixtures included (`scripts/app-inventory.sh`). A private denylist with at
  least one pattern is required. Binary files are allowed only in `dist/`, only
  as fonts or images, and each must equal a file in the package tarball of a
  runtime dependency, checked against the sha512 integrity in `bun.lock`
  (`scripts/app-binaries.ts`).
- The README gets an app section (platform, capabilities, workflows, methods)
  from `app.yaml`.

## Publishing

Maintainers only. `scripts/publish.sh <name>` runs every gate in order, writes
the review verdict, shows the exact publication payload, and stops for approval.
Nothing is pushed to the registry without a PASS verdict for the current content
hash.
