# slog-bog

Public [swamp](https://github.com/swamp-club/swamp) extensions, published to the
registry as `@jpisgeek/*`. Thin, unopinionated building blocks for workflows
that run over a homelab or small fleet. The opinions (thresholds, node lists,
dashboards) belong in your own models, not here.

<!-- extensions:start -->

| Extension                           | Version        | Source                                                 | What it is                                                                                                                                                                                                                                                                          |
| ----------------------------------- | -------------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@jpisgeek/anthropic-usage`         | `2026.11.26.1` | [`anthropic-usage/`](anthropic-usage/)                 | Local Anthropic Platform and Claude Enterprise organization usage and cost collection.                                                                                                                                                                                              |
| `@jpisgeek/caddy`                   | `2026.12.08.1` | [`caddy/`](caddy/)                                     | Manage individual routes in an existing systemd Caddy wildcard site through Swamp SSH, with drift checks, validation, private backups and rollback.                                                                                                                                 |
| `@jpisgeek/dashboard-report-view`   | `2026.11.08.1` | [`dashboard-report-view/`](dashboard-report-view/)     | Interactive HTML snapshots with readable state tables, local filters and a named refresh button.                                                                                                                                                                                    |
| `@jpisgeek/documentation-evidence`  | `2026.10.15.1` | [`documentation-evidence/`](documentation-evidence/)   | Validate fixed-schema operational metadata from versioned Swamp resources and render an infrastructure guide with bounded counts, status flags and original observation times, without arbitrary projection or live probes.                                                         |
| `@jpisgeek/firewalla`               | `2026.12.07.2` | [`firewalla/`](firewalla/)                             | Device and machine inventory from the Firewalla MSP API.                                                                                                                                                                                                                            |
| `@jpisgeek/fleet-command`           | `2026.12.08.1` | [`fleet-command/`](fleet-command/)                     | Fleet Command: one read-only page that tells you what needs you across your Swamp.                                                                                                                                                                                                  |
| `@jpisgeek/fleet-status-monitoring` | `2026.12.12.1` | [`fleet-status-monitoring/`](fleet-status-monitoring/) | Fleet Status Monitoring: normalize versioned system probes, distinguish fresh health from access and coverage gaps, and render a filterable report with an authenticated host adapter.                                                                                              |
| `@jpisgeek/host-health`             | `2026.12.08.1` | [`host-health/`](host-health/)                         | Host Health: small, bounded health observations of the host that runs it.                                                                                                                                                                                                           |
| `@jpisgeek/hyperv`                  | `2026.12.04.1` | [`hyperv/`](hyperv/)                                   | Read a Hyper-V host over SSH and act on its VMs.                                                                                                                                                                                                                                    |
| `@jpisgeek/imagegen`                | `2026.11.18.1` | [`imagegen/`](imagegen/)                               | Local offline FLUX.1-schnell image generation with mflux on Apple Silicon.                                                                                                                                                                                                          |
| `@jpisgeek/inventory-coverage`      | `2026.10.15.1` | [`inventory-coverage/`](inventory-coverage/)           | Assess fixed-schema operational metadata with bounded counts, typed status flags and explicit fresh, stale, unknown, unavailable and error states, without probing backends or projecting arbitrary fields.                                                                         |
| `@jpisgeek/lima`                    | `2026.11.19.2` | [`lima/`](lima/)                                       | One dedicated Linux VM on a Mac, owned and driven through Lima.                                                                                                                                                                                                                     |
| `@jpisgeek/lmstudio`                | `2026.12.07.2` | [`lmstudio/`](lmstudio/)                               | Probe and validate an OpenAI-compatible inference endpoint before you trust it.                                                                                                                                                                                                     |
| `@jpisgeek/mise`                    | `2026.10.14.1` | [`mise/`](mise/)                                       | Read-only sweep of mise toolchain state across a fleet.                                                                                                                                                                                                                             |
| `@jpisgeek/netdata`                 | `2026.09.05.1` | [`netdata/`](netdata/)                                 | Netdata standalone agent state across a set of nodes.                                                                                                                                                                                                                               |
| `@jpisgeek/openai-usage`            | `2026.09.05.1` | [`openai-usage/`](openai-usage/)                       | Local OpenAI organization usage and billed-cost collection through official APIs.                                                                                                                                                                                                   |
| `@jpisgeek/proton-pass`             | `2026.09.05.1` | [`proton-pass/`](proton-pass/)                         | Proton Pass vault provider: resolves ${{ vault.get('<vault>', 'KEY') }} live through the official pass-cli at run time.                                                                                                                                                             |
| `@jpisgeek/quest-board`             | `2026.12.08.1` | [`quest-board/`](quest-board/)                         | Quest Board: where one Swamp Club user stands on the four public leaderboards (all time, this week, today, streaks).                                                                                                                                                                |
| `@jpisgeek/reachy-mini`             | `2026.12.12.2` | [`reachy-mini/`](reachy-mini/)                         | Read the status of a Reachy Mini robot (Pollen Robotics / Hugging Face) through its daemon's local HTTP API, and drive it through gated write methods that are off by default: wake up, go to sleep, play an allowlisted recorded move, stop running moves, and set the motor mode. |
| `@jpisgeek/subscription-metadata`   | `2026.10.14.1` | [`subscription-metadata/`](subscription-metadata/)     | Explicit operator-supplied subscription plan metadata normalized into dashboard bundle v1 without scraping, quota inference, or fictional usage cost.                                                                                                                               |
| `@jpisgeek/truenas`                 | `2026.11.24.1` | [`truenas/`](truenas/)                                 | Read-only TrueNAS SCALE inventory and health over the JSON-RPC 2.0 WebSocket API.                                                                                                                                                                                                   |
| `@jpisgeek/video-pipeline`          | `2026.10.14.1` | [`video-pipeline/`](video-pipeline/)                   | Typed Swamp adapter for an operator-owned video production bridge, with content-checked stage receipts, explicit dependency checks, and cancellation.                                                                                                                               |

<!-- extensions:end -->

Each extension lives in its own directory with its manifest, source, tests,
LICENSE, and a README generated from the source. That README is the reference
for arguments, methods, and data written.

## Using one

```
swamp extension pull @jpisgeek/<name>
swamp model create @jpisgeek/<type> <your-model-name>
```

## Trust

Publication requires format and tests, a registry quality score, a
generated-README drift check, a mechanical scan for private identifiers, and an
independent secrets and security review. A PASS verdict must be committed under
`reviews/` for the exact release content hash before an extension ships. Details
in [SECURITY.md](SECURITY.md); how to contribute in
[CONTRIBUTING.md](CONTRIBUTING.md).
