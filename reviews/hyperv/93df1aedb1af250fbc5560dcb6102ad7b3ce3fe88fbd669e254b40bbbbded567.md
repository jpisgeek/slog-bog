# Secrets & Security Review
extension: hyperv            version: 2026.12.04.1
content-hash: 93df1aedb1af250fbc5560dcb6102ad7b3ce3fe88fbd669e254b40bbbbded567
reviewer: GPT-5   date: 2026-12-04
verdict: PASS

## Findings
| # | severity | file:line | what | evidence | fix |
|---|----------|-----------|------|----------|-----|
| 1 | operator-decision | hyperv/README.md:Security—Accepted by the operator | The opt-in `guestExec.storeOutput` feature can persist secrets or personal data returned by an arbitrary guest script. Password scrubbing covers only the supplied password and several encodings, not unrelated credentials or transformations. | `Stored output can hold secrets or personal data the script read; only the supplied password is scrubbed from it.` | Accept the documented seven-day exposure, or remove stored output, restrict what scripts may return, or require callers to sanitize output before storage. |
| 2 | operator-decision | hyperv/README.md:Security—What the identifiers themselves reveal | Resource IDs and tags deliberately expose the configured login user, host address, VM and switch names, checkpoint names, paths, states, and counts to anyone who can list resources. | `Resource IDs and tags expose the login user, host address and VM, switch, checkpoint and path names` | Accept resource-ID and tag visibility as inventory disclosure, or replace readable components with opaque identifiers and remove infrastructure values from tags. |
| 3 | operator-decision | hyperv/README.md:Security—Guest passwords | Windows unattended setup deliberately writes a recoverable one-time administrator password to the guest disk. A cleanup failure before rotation can leave a disk containing a working credential. | `If that cleanup also fails ... that disk still holds a working administrator password.` | Accept the documented residual-disk incident procedure, or abandon unattended password-based setup in favor of a provisioning mechanism that never places a usable credential on disk. |
| 4 | operator-decision | hyperv/README.md:Security—Authentication is public-key only | SSH authentication is restricted to public keys, but the extension does not pin a particular identity; ambient SSH configuration or an agent may offer a different authorized key. | `ssh chooses the key` | Run with a dedicated agent or SSH configuration containing only the intended identity, or add an explicit, securely supplied identity-selection feature. |
| 5 | operator-decision | hyperv/README.md:Security—Shared disks are refused | Disk deletion has a documented time-of-check/time-of-use race: another VM can attach a disk after the last ownership check but before deletion. | `A residual window remains: another VM can attach a disk between the last check and the delete.` | Accept this race and operationally prevent concurrent attachment changes, or remove disk deletion until an atomic host-side ownership-and-delete mechanism is available. |
| 6 | operator-decision | hyperv/README.md:Security—Caller-supplied names appear in errors and logs | Caller-supplied infrastructure names are deliberately emitted in logs and errors, increasing their exposure beyond resource records. | `A message like no VM named <your-vm-name> names infrastructure deliberately.` | Accept diagnostic disclosure, or replace names in messages with opaque request identifiers and retrieve target details only through access-controlled records. |

severity: block (must fix before publish) · fix (should fix; not a publish
blocker on its own) · note (informational) · operator-decision (trade-off the
operator must rule on)
a documented, deliberate design choice whose only fix is to give up the
feature is operator-decision, not block. See "Assigning severity" above.
verdict is FAIL if any finding is block, or if input was incomplete.

## Checked and clean
1. Secrets and identifying information: checked all published code, comments, literals, examples, README prose, manifest metadata, and LICENSE; no credential, real infrastructure identifier, private domain, local path, secret-store item name, or hidden control character was found. The accepted publisher identity, package scope, public repository URL, and product names were not treated as findings; see findings for deliberate runtime inventory exposure.
2. Credential handling: secret-bearing arguments are marked sensitive; passwords travel through SSH stdin, are removed before cmdlet JSON parsing, and are not written to resources, filenames, URLs, logs, or errors. No disk persistence of the caller’s administrator password was found; see findings for the documented one-time setup password and optional output retention.
3. Transport and network: SSH is restricted to public-key authentication with strict host-key checking, forwarding and proxy execution disabled, validated destination syntax, bounded output, timeouts, and caller cancellation handling. No cleartext transport or TLS-verification bypass exists; see findings for ambient key choice.
4. Untrusted input: remote responses use bounded, strict schemas; missing fields fail rather than become healthy defaults. Names, paths, PowerShell values, identity framing, destructive confirmations, and result counts are validated. No HTML, SQL, shell concatenation, unsafe URL scheme, or silent sub-fetch health fallback was found; see findings for the documented disk-attachment race.
5. Supply chain: the only external import is the sanctioned runtime-provided `npm:zod@4`; no undeclared dependency, remote dynamic import, load-time execution, `eval`, or `new Function` was found.
6. Documentation matches code: manifest name/version/files, 13 methods, arguments, defaults, resource kinds, retention, identifier format, mutation behavior, failure behavior, and example configuration match the implementation.
7. Data written: see findings for deliberately exposed infrastructure inventory and optional guest output. The README explicitly describes these fields, their retention, and their sensitivity.

## Data written by this extension
- `image`: image path, ISO path and metadata, edition, index, build number, size, and duration. Paths and edition metadata identify local infrastructure; no credential is written.
- `exec`: VM name, exit status, truncation flag, and—only when opted in—bounded guest output retained for seven days. Output may contain secrets or personal data.
- `diskDelete`: deleted disk path, VHD type, and parent path. Paths expose storage layout and VM naming.
- `vmHost`: host name, processor and memory capacity, VM storage path, VM count, and switch count. This is infrastructure inventory.
- `vm`: VM name, state, status, generation, CPU and memory allocation, uptime, disk and parent paths, IPv4 address, heartbeat, and elapsed time. Names, paths, and IP addresses are sensitive infrastructure inventory.
- `checkpoint`: VM name, checkpoint name and type, creation time, and parent checkpoint name. These expose workload naming and operational history.
- `vmSwitch`: virtual-switch name and type. Switch names are infrastructure inventory.