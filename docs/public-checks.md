# Public checks

Run `scripts/public-checks.sh all` from the repository root. Omit `all` for the
same result. To run one check, replace `all` with its name from the table.
With `all`, the checks run at the same time. Each one runs to its end, and the
last lines name each failure as `FAILED <name>`.
Use Deno 2.9.10, Bash, Git and Python 3. Tests can write files and run
commands. Run them only in a trusted checkout.

For a new release, run `scripts/publish.sh NAME --review-only`. Gate 2 calls
`scripts/public-checks.sh all --pending NAME`. Only a missing verdict for
the current hash of NAME can wait. An existing record must match and pass.
Commit the review files before you run the publisher again. The checker
compares files with HEAD and rejects uncommitted review output. A fresh
review in a normal publish run therefore stops before the second dry run.
CI and the final interactive publish check always require the full set.

The extension factory keeps the review files outside Git until a release is
done, and puts them into its own checkout. `--pending NAME --kept` accepts such
new files, below `reviews/NAME/` only. A changed or deleted committed file still
refuses. Only the verdict of the current content and one report can be there. A kept PASS
meets the same rules as a committed one: exactly one verdict line, the right
content hash and a rule line. `publish.sh` uses `--kept` only with `--prepare` and `--approved`,.
It refuses a kept FAIL itself. After an approval it runs `identifiers`, `fmt`,
`tests`, `coverage` and `readmes` again, not the tests of the release scripts:
`--prepare` ran the full set on the same bytes.

## Coverage

| Previous step | Where it runs now | Strength |
| --- | --- | --- |
| CI checkout | CI checkout with fetch-depth 0 | Stronger. Commit pinned, full history retained. |
| CI setup-deno | CI setup-deno | Stronger. Action commit and Deno version pinned. |
| CI gitleaks | CI only, full history on the hosted runner | Stronger. Action commit pinned. |
| CI scanner self-test | `scanner` | Same script. |
| CI identifier scan | `identifiers` | Same extension folders, templates, README, CONTRIBUTING and SECURITY. App inventories include public tests, fixtures and payload text. Empty inventories also fail. |
| CI app folders | `apps`, also inside identifiers, fmt and tests | Same manifest lookup. Each app extension gets its own ignore list and Deno command. |
| CI deno fmt | `fmt` | Same extension directories and scripts. |
| CI deno tests | `tests` | Stronger. Same directories with sibling tests, including scripts, same permissions and app exclusions, frozen dependencies. |
| CI disposable Caddy and systemd | CI only, empty GitHub VM | Same download, checksum and real service tests. Never run on the publishing host. |
| CI fixed evidence schema | `schema` | Stronger. Frozen dependencies for both Zod 4.4.3 and the unsafe-proto run. |
| CI release evidence boundaries | `evidence` | Stronger. Frozen helper cache preparation, same Python suite. |
| CI publish behaviour | `publish` | Stronger. Adds failure cases before review and before the second dry run. The fixture replaces the shared entry point to prevent recursion. |
| CI every extension has tests | `coverage` | Same sibling test requirement. |
| CI generated READMEs | `readmes` | Stronger. Frozen generator checks all extensions and the root table. |
| CI verdicts match hashes | `verdicts` | Same committed evidence checker, no pending exception in CI. |
| Publish stop switch, options, manifest, apps and initial hash | publish.sh before gate 1 | Same, except the untested override below. |
| Publish 1, Swamp format | publish.sh 1 | Same. |
| Publish 2, format and tests | `fmt`, `tests`, `coverage` in publish.sh 2 | Stronger. All extensions must have tests. The former `--allow-untested` option cannot bypass CI. |
| Publish 2, Bun checks, app rebuild, dist and input hashes | publish.sh 2 | Same. |
| Publish 3, Swamp quality | publish.sh 3 | Same. |
| Publish 4, README | `readmes` and publish.sh 4 | Stronger. Check all first and recheck the target after the build. |
| Publish 5, identifiers | `identifiers` and publish.sh 5 | Stronger. Adds CI folder scans including testdata. Keeps explicit published files, app inventory, private denylist rules and binary provenance. |
| Publish 5, local gitleaks | publish.sh 5 | Same copied source and app payload before review. |
| Publish registry state, first dry run and warnings | publish.sh before 6 | Same registry and report checks. |
| Publish 6, review or cached PASS, rules, reports and hash | publish.sh 6 | Stronger. Public checks run first. The full committed verdict check follows gate 6 on the push path. |
| Publish 7, second dry run | publish.sh 7 | Same registry checks after the full verdict check. |
| Publish 8, approval, hash, registry recheck and push | publish.sh 8 | Same interactive approval and final checks. |

The scanner keeps its existing directory exclusions for `*_test.ts` and
`tests/fixtures`. App inventories pass explicit files. The generic scan
excludes review prompts, which contain the patterns under test.

## Dependency pins for the next release

The root lock covers Deno tooling and tests. The shared script passes
`--lock=deno.lock --frozen` to its Deno module commands. Formatting needs
no module resolution. To rebuild from a populated local cache, run
`deno check --cached-only --lock=deno.lock */*.ts npm:zod@4.4.3`.
No root deno.json is needed. The lock is outside all 19 manifest file lists.
Swamp bundles extension dependencies separately and externalizes Zod.

At each extension's next release, replace `npm:zod@4` with `npm:zod@4.6.7`
and `jsr:@std/assert@1` with `jsr:@std/assert@1.0.19` where listed.
These versions match the lock. Verify Swamp compatibility, regenerate docs,
recompute the hash and review the new bytes. A dash means no such import.

| Extension | Published files for Zod 4.6.7 | Published files for assert 1.0.19 |
| --- | --- | --- |
| anthropic-usage | `anthropic_usage.ts` `dashboard_anthropic.ts` | — |
| caddy | `caddy.ts` | — |
| dashboard-report-view | `dashboard_report_view.ts` | — |
| documentation-evidence | `documentation_evidence.ts` | — |
| firewalla | `firewalla.ts` | — |
| fleet-command | — | — |
| fleet-status-monitoring | `evidence.ts` `fleet_assess.ts` `fleet_contract.ts` `fleet_host.ts` `fleet_status_monitoring.ts` `fleet_system_stats.ts` `schema.ts` `view_options.ts` | — |
| host-health | `history_report.ts` `host_health.ts` | — |
| hyperv | `_lib/host_state.ts` `_lib/parse.ts` `_lib/ps.ts` `_lib/records.ts` `_lib/text.ts` `_lib/transport.ts` `host.ts` `image.ts` `updates.ts` `vm.ts` `vm/change.ts` `vm/checkpoint.ts` `vm/create.ts` `vm/delete.ts` `vm/guest.ts` `windows_updates_report.ts` | — |
| imagegen | `imagegen.ts` | — |
| inventory-coverage | `../documentation-evidence/documentation_evidence.ts` `inventory_coverage.ts` | — |
| lima | `lima.ts` | — |
| lmstudio | `lmstudio_daemon.ts` `lmstudio_endpoint.ts` `lmstudio_probe.ts` | — |
| mise | `mise.ts` `toolchain_report.ts` | — |
| quest-board | `quest_board.ts` | — |
| reachy-mini | `expressions.ts` `health.ts` `poses.ts` `reachy_mini.ts` `speech.ts` | — |
| subscription-metadata | `dashboard_subscription.ts` `subscription_metadata.ts` | — |
| truenas | `truenas.ts` | — |
| video-pipeline | `video_pipeline.ts` | — |

The following tests use the same floating imports outside the published
file lists. Pin them with their extension or with the repository tooling.

| Directory | Test files for Zod 4.6.7 | Test files for assert 1.0.19 |
| --- | --- | --- |
| anthropic-usage | — | `anthropic_usage_test.ts` `dashboard_anthropic_test.ts` |
| caddy | — | `caddy_test.ts` |
| dashboard-contract | — | `dashboard_bundle_test.ts` |
| firewalla | — | `firewalla_test.ts` |
| host-health | `history_report_test.ts` | — |
| hyperv | `hyperv_provision_acceptance_test.ts` `hyperv_test.ts` | `host_test.ts` `hyperv_delete_states_test.ts` `hyperv_delete_test.ts` `hyperv_gpu_test.ts` `hyperv_host_work_test.ts` `hyperv_install_states_test.ts` `hyperv_iso_test.ts` `hyperv_linux_test.ts` `hyperv_literals_test.ts` `hyperv_provision_acceptance_test.ts` `hyperv_provision_windows_test.ts` `hyperv_ps_rules_test.ts` `hyperv_publish_gate_test.ts` `hyperv_refusals_test.ts` `hyperv_reply_combinations_test.ts` `hyperv_resize_test.ts` `hyperv_runps_test.ts` `hyperv_test.ts` `hyperv_types_test.ts` `hyperv_updates_test.ts` `hyperv_upload_test.ts` `image_test.ts` `updates_test.ts` `vm_test.ts` `windows_updates_report_test.ts` |
| lmstudio | — | `lmstudio_test.ts` |
| mise | `toolchain_report_test.ts` | `mise_test.ts` |
| reachy-mini | `reachy_mini_write_test.ts` | — |
| scripts | `gen_readme_pages_test.ts` | `gen_readme_pages_test.ts` |
| subscription-metadata | — | `dashboard_subscription_test.ts` `subscription_metadata_test.ts` |
| truenas | — | `truenas_test.ts` |
