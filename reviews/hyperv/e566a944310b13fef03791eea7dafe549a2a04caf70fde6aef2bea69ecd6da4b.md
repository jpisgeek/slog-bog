# Secrets & Security Review
extension: hyperv            version: 2026.12.04.1
content-hash: e566a944310b13fef03791eea7dafe549a2a04caf70fde6aef2bea69ecd6da4b
reviewer: Codex (GPT-5)   date: 2026-12-04
verdict: PASS

## Findings
| # | severity | file:line | what | evidence | fix |
|---|----------|-----------|------|----------|-----|
| 1 | operator-decision | hyperv/hyperv.ts:resourceId, targetKey; hyperv/README.md:Security | Resource IDs deliberately disclose the configured host address, SSH login user, port, and readable infrastructure names. Caller-supplied VM and checkpoint names also enter retained errors and logs. Marking `host` and `user` sensitive does not protect these derived identifiers. | `Resource IDs and tags expose the login user, host address and VM, switch, checkpoint and path names` | Accept that anyone able to read resources or logs can inventory these identities, or replace readable identifiers and messages with opaque digests and separately controlled display metadata. |
| 2 | operator-decision | hyperv/hyperv.ts:renderUnattend, ProvisionScript; hyperv/README.md:Guest passwords | Provisioning deliberately persists a working one-time administrator password in recoverable form on the guest disk until rotation. If pre-rotation cleanup fails, a valid credential remains on the disk. | `that disk still holds a working administrator password` | Accept and operationally enforce immediate destruction of every failed disk, or give up unattended setup and use a provisioning mechanism that never places a usable password on persistent media. |
| 3 | operator-decision | hyperv/hyperv.ts:shapeExecRecord, guestExec; hyperv/README.md:What is written | Opt-in `guestExec` output can persist arbitrary secrets and personal data for seven days. Scrubbing covers only exact/common encodings of the supplied password, not other credentials or transformed output. | `Stored output can hold secrets or personal data the script read; only the supplied password is scrubbed from it.` | Keep `storeOutput` disabled and restrict who may enable it, or remove output persistence/add a comprehensive, application-specific redaction boundary. |
| 4 | operator-decision | hyperv/hyperv.ts:sshArgs; hyperv/README.md:Authentication | SSH authentication is public-key-only, but the extension deliberately leaves identity selection to ambient SSH configuration and agents. It cannot guarantee that only the intended key is offered. | `ssh chooses the key` | Run with a dedicated agent/config containing only the intended identity, or add an explicit identity input and disable all other identities. |
| 5 | operator-decision | hyperv/hyperv.ts:renderDeleteScript; hyperv/README.md:Shared disks | Disk deletion has an acknowledged non-atomic ownership check. Another VM can attach a disk after the final check and before deletion, allowing storage newly shared in that window to be destroyed. | `another VM can attach a disk between the last check and the delete` | Accept the residual race, or remove disk deletion from the extension/use host-side locking or another atomic ownership-and-delete facility. |

severity: block (must fix before publish) · fix (should fix; not a publish
blocker on its own) · note (informational) · operator-decision (trade-off the
operator must rule on)
a documented, deliberate design choice whose only fix is to give up the
feature is operator-decision, not block. See "Assigning severity" above.
verdict is FAIL if any finding is block, or if input was incomplete.

## Checked and clean
1. Secrets and identifying information: all published files were reviewed; no real credential, private infrastructure identifier, local operator path, private domain, address, or concealed control character was found. See findings for deliberate runtime disclosures.
2. Credential handling: sensitive argument metadata, stdin transport, error paths, logs, resources, password rotation, output scrubbing, and disk persistence were reviewed; no undocumented blocking defect found. See findings.
3. Transport and network: SSH is encrypted, public-key-only, strict-host-key-checked, bounded by timeouts, and caller cancellation is distinguished from timeout/failure; no cleartext or TLS-disable path exists. See finding 4.
4. Untrusted input: strict response schemas, bounded values, PowerShell quoting, path/name validation, collision-resistant IDs, failure handling, destructive confirmations, and read-back verification were reviewed. See finding 5.
5. Supply chain: the only import is the sanctioned `npm:zod@4`; no undeclared dependency, dynamic remote import, fetched code execution, `eval`, or `new Function` was found.
6. Documentation matches code: manifest identity/version, 13 methods, arguments, defaults, resource fields, retention, identifier formats, failure behavior, and example configuration were compared; no blocking drift found.
7. Data written: all seven resource kinds and guest-disk writes were reviewed; the README discloses infrastructure inventory, paths, IP addresses, optional command output, identifier exposure, and password-on-disk behavior. See findings.

## Data written by this extension
- `image`: Windows image path, source ISO path and metadata, edition/build information, size, and duration. Paths identify host storage layout.
- `exec`: VM name, exit status, truncation flag, and optionally bounded PowerShell output. Optional output may contain secrets or personal data.
- `diskDelete`: deleted disk path, VHD type, and parent path. Paths identify storage layout and VM naming.
- `vmHost`: reported host name, processor and memory capacity, VM storage path, VM count, and switch count. This is infrastructure inventory.
- `vm`: VM name, state/status, generation, CPU and memory, uptime, disk and parent paths, IPv4 address, heartbeat, and elapsed time. Names, paths, and IP addresses are identifying infrastructure data.
- `checkpoint`: VM and checkpoint names, checkpoint type, creation time, and parent checkpoint name. Names expose infrastructure and operational history.
- `vmSwitch`: virtual-switch name and type. Switch names are identifying infrastructure data.
- Guest disk: unattended setup temporarily stores a recoverable one-time administrator password; authorized SSH public keys, SSH configuration, provisioning markers, and setup scripts are also written.