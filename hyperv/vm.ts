/**
 * Hyper-V virtual machines: create (bare, Windows, Linux), start, stop,
 * processor and memory, checkpoints, delete, readiness and guest commands.
 */
import { z } from "npm:zod@4";
import {
  assertUniqueIdentities,
  dotNetDate,
  oneEnvelope,
  parseRow,
  safeState,
} from "./_lib/parse.ts";
import {
  CasePath,
  DiskChain,
  FileIdentity,
  FolderCase,
  PathPresence,
  RESOLVE_ONE_VM_FROM_DATA,
  resolveOneVm,
  runMutation,
  VmDrivePaths,
} from "./_lib/ps.ts";
import {
  CheckpointSchema,
  FAILED_HEARTBEATS,
  hostAnswersChecks,
  logged,
  READY_HEARTBEATS,
  SettingsRecord,
  VM_RESOURCE,
  VmCreatedRecord,
  VmNameArgs,
  VmReadyRecord,
  VmResultScript,
  vmState,
  writeProvisionVm,
} from "./_lib/records.ts";
import {
  AdminPassword,
  AuthorizedKeys,
  foldWindowsPath,
  hasControlChar,
  psQuote,
  PsText,
  RemoteText,
  resourceId,
  SafeName,
  sameName,
  targetKey,
  USERLIKE,
  VhdxPath,
  WindowsPath,
} from "./_lib/text.ts";
import type { Ctx, StdinRequest } from "./_lib/transport.ts";
import {
  encodeCommand,
  GlobalArgsSchema,
  MAX_OUTPUT_BYTES,
  runPowerShell,
} from "./_lib/transport.ts";
import { withHostWork } from "./_lib/host_state.ts";

/**
 * `stop`, whose danger is entirely in the `force` flag. A graceful stop needs
 * the guest's Shutdown integration service to answer; `force` does not, and
 * risks the guest filesystem exactly as pulling the plug would. It defaults
 * off and warns when set.
 */
export const StopArgsSchema = z.object({
  vmName: SafeName,
  // The default branch used to pass -Force anyway, which is not the graceful
  // stop the README promised: Microsoft documents Stop-VM -Force as forcing
  // the shutdown after five minutes, or immediately if the guest is locked,
  // with the unsaved-data loss that implies. A default that quietly does the
  // dangerous thing is worse than no default.
  force: z.boolean().default(false).describe(
    "Cut power instead of asking the guest to shut down. A graceful stop " +
      "needs the Shutdown integration service responding; force does not, " +
      "and risks the guest filesystem exactly as pulling the plug would.",
  ),
});

/**
 * `checkpoint`. The name must not already exist on the VM -- Hyper-V would
 * otherwise decide for itself what to do about the collision, and the caller
 * would not know which restore point they ended up with.
 */
export const CheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint name to create. Must not already exist on this VM: the " +
      "method refuses a duplicate rather than letting Hyper-V decide what to " +
      "do about the collision, because the caller would not then know which " +
      "restore point they ended up with.",
  ),
});

/**
 * `removeCheckpoint`, which is the mirror of `checkpoint` and therefore needs
 * the opposite precondition. It shared `CheckpointArgsSchema` until a review
 * pointed out that the published description then told callers of THIS method
 * that the name must not already exist -- the exact inverse of the truth. Two
 * verbs, two schemas.
 */
export const RemoveCheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint to remove. Must already exist on this VM; it is the " +
      "checkpoint that will be deleted.",
  ),
});

/**
 * `restoreCheckpoint`, which is the most dangerous read-shaped verb here.
 * Rolling back discards every change made since the checkpoint was taken, the
 * loss is silent -- Hyper-V neither warns nor offers an undo -- so
 * `confirmDiscardSince` must repeat the checkpoint name. A rollback that
 * quietly throws away an hour of work is worse than one that refuses.
 */
export const RestoreArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe("Checkpoint to roll back to."),
  confirmDiscardSince: SafeName.describe(
    "Must equal the checkpoint name. Restoring discards every change made " +
      "since it was taken, and that loss is silent -- Hyper-V does not warn " +
      "and there is no undo. Naming it again is the acknowledgement.",
  ),
});

/**
 * `delete`, guarded by making the caller say the name twice. `confirmName`
 * must equal `vmName` exactly, because a `vmName` arriving from a workflow
 * input is not something to take on trust and this verb removes the machine
 * and its checkpoints. `deleteDisks` is off by default so the VHDX files
 * survive: Hyper-V's own Remove-VM leaves them, and destroying them silently
 * would be a harsher default than the platform's.
 */
export const DeleteArgsSchema = z.object({
  vmName: SafeName,
  confirmName: SafeName.describe(
    "Must exactly equal vmName. Deleting removes the machine and its " +
      "checkpoints; a vmName arriving from a workflow input is not something " +
      "to take on trust.",
  ),
  confirmForcePowerOff: z.boolean().default(false).describe(
    "Required when the VM is RUNNING. Deleting a running machine cuts its " +
      "power -- there is no graceful shutdown in this path and the guest " +
      "filesystem takes the same risk as pulling the plug. Deletion of a " +
      "running VM is refused unless this is set, so the power-off is a " +
      "decision rather than a side effect of the delete.",
  ),
  deleteDisks: z.boolean().default(false).describe(
    "Also delete the VHDX files. Off by default: Hyper-V's own Remove-VM " +
      "leaves disks behind, and silently destroying them would be a harsher " +
      "default than the platform's own.",
  ),
  allowBaseDisk: z.boolean().default(false).describe(
    "With deleteDisks, also delete a base disk the VM's chain leads to. Off " +
      "by default: a parent is treated as this VM's own only when the child " +
      "is a checkpoint disk (.avhdx) in the same folder. Any other parent, " +
      "such as a golden image behind a differencing disk, makes the delete " +
      "refuse (base-disk-in-chain) before anything is touched. Unattached " +
      "children of that base are not visible to this check.",
  ),
});

/** Windows guest computer name. */
export const ComputerName = z.string().min(1).max(15).regex(
  /^(?!\d+$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/,
);

const TimeZone = z.string().min(1).max(128).regex(/^[A-Za-z0-9 ()._+-]+$/);
const UnattendInput = z.object({
  computerName: ComputerName,
  adminPassword: AdminPassword,
  timeZone: TimeZone.optional(),
});
const SetupCompleteInput = z.object({
  enableSsh: z.boolean().default(true),
  authorizedKeys: AuthorizedKeys,
});

/** Arguments for creating a Generation 2 VM. */
export const CreateVmArgsSchema = VmNameArgs.extend({
  baseImage: VhdxPath,
  switchName: SafeName,
  cpuCount: z.number().int().min(1).max(64).default(2),
  memoryGb: z.number().int().min(1).max(256).default(4),
  diskMode: z.enum(["differencing", "copy"]).default("differencing"),
  guest: z.discriminatedUnion("os", [
    UnattendInput.merge(SetupCompleteInput).extend({
      os: z.literal("windows"),
    }),
  ]).optional(),
});

/** Hyper-V's Secure Boot templates for a Windows and for a Linux guest. */
export const SECURE_BOOT_TEMPLATES = [
  "MicrosoftWindows",
  "MicrosoftUEFICertificateAuthority",
] as const;

/**
 * Arguments for the createVm method: a bare VM and nothing else.
 *
 * Guest setup moved to provisionWindows. Writing the caller's administrator
 * password into an answer file on the guest disk left it recoverable from
 * that disk indefinitely -- deleting the file does not remove its bytes -- so
 * no method writes the caller's password into a guest file any more.
 */
export const CreateBareVmArgsSchema = CreateVmArgsSchema.omit({ guest: true })
  .extend({
    // Refused rather than silently dropped: a caller still passing guest
    // setup here would otherwise get an unconfigured VM and no error.
    guest: z.never({ error: "guest setup moved to provisionWindows" })
      .optional(),
    secureBootTemplate: z.enum(SECURE_BOOT_TEMPLATES)
      .default("MicrosoftWindows").describe(
        "Whose boot loaders Secure Boot accepts. MicrosoftWindows (default) " +
          "is for Windows; MicrosoftUEFICertificateAuthority is for Linux " +
          "distributions with a Microsoft-signed boot loader. Secure Boot " +
          "stays on with both.",
      ),
  });

/** The Windows guest that provisionWindows sets up. */
export const WindowsGuest = z.discriminatedUnion("os", [
  UnattendInput.merge(SetupCompleteInput).extend({
    os: z.literal("windows"),
  }),
])
  // Sensitive as a whole: it carries adminPassword, so the entire guest object
  // is redacted wherever Swamp records arguments, not just the nested field.
  .meta({
    sensitive: true,
    description:
      'Windows guest setup: os ("windows"), computerName (1-15 characters), ' +
      "adminPassword (sensitive, 14-127 characters; set by rotation, never " +
      "written to a guest file or passed to a cmdlet in plain text), authorizedKeys (up to 16 unique SSH public keys), " +
      'timeZone (optional, default "UTC") and enableSsh (default true). See ' +
      '"Windows guest" below.',
  });

/** Arguments for provisioning a Windows guest in one run. */
export const ProvisionWindowsArgsSchema = CreateBareVmArgsSchema.extend({
  guest: WindowsGuest,
  // Refused rather than ignored: a Windows guest has one right template.
  secureBootTemplate: z.never({
    error: "provisionWindows always uses the MicrosoftWindows template",
  }).optional(),
  timeoutSec: z.number().int().min(300).max(1800).default(1200).describe(
    "Seconds for first boot, setup, rotation and the setup-complete " +
      "check. Creating the VM and cleaning up after a failure get 300 more, " +
      "and the SSH call itself up to 10 more, so a run (and the behavior's " +
      "lock) takes up to about timeoutSec + 310 seconds; this is a time " +
      "limit on the call, not a promise about the guest.",
  ),
});

/** A Linux host name: one lower-case DNS label. */
export const LinuxHostname = z.string().min(1).max(63).regex(
  /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/,
  "expected one lower-case DNS label",
);

/** A Linux login name that cloud-init creates. Never root. */
export const LinuxUser = z.string().min(1).max(32).regex(
  /^[a-z_][a-z0-9_-]*$/,
  "expected a lower-case login name",
).refine((name) => name !== "root", "the guest user cannot be root");

/** A distribution package name, as apt and dnf spell them. */
export const LinuxPackage = z.string().min(1).max(64).regex(
  /^[a-z0-9][a-z0-9+._-]*$/,
  "expected a plain package name",
);

/**
 * The Linux guest that provisionLinux writes into the cloud-init seed. No
 * password and no free-form cloud-config: every field is checked against a
 * fixed pattern and the YAML is rendered from these fields only, so the seed
 * holds no secret and no caller text that YAML could read as structure.
 */
export const LinuxGuest = z.object({
  hostname: LinuxHostname,
  user: LinuxUser,
  authorizedKeys: AuthorizedKeys.refine(
    (keys) => keys.length >= 1,
    "at least one SSH public key is needed: the guest has no password",
  ),
  sudo: z.boolean().default(true).describe(
    "Give the user passwordless sudo. The account has no password, so sudo " +
      "without this asks for one that does not exist.",
  ),
  packages: z.array(LinuxPackage).max(16).default([]).describe(
    "Packages cloud-init installs at first boot, for example the Hyper-V " +
      "daemons that report the guest's address. Needs network in the guest.",
  ),
}).strict();

/**
 * Arguments for provisionLinux: a stopped Generation 2 VM from a Linux disk
 * image, with a cloud-init NoCloud seed disk.
 */
export const ProvisionLinuxArgsSchema = CreateVmArgsSchema.omit({
  guest: true,
}).extend({
  guest: LinuxGuest,
  diskMode: z.enum(["differencing", "copy"]).default("copy").describe(
    "copy (default) gives the VM its own system.vhdx, so delete with " +
      "deleteDisks removes it and the seed. differencing makes a child of " +
      "baseImage: delete then refuses deleteDisks (base-disk-in-chain), so " +
      "delete with disks kept, then remove system.vhdx with deleteDisk and " +
      "seed.vhdx with deleteDisk and allowBaseDisk.",
  ),
  secureBoot: z.enum(["on", "off"]).describe(
    'Required, no default. "on" keeps Secure Boot with the ' +
      "MicrosoftUEFICertificateAuthority template, for an image with a " +
      'Microsoft-signed boot loader (shim). "off" turns Secure Boot off for ' +
      "this VM only, for an unsigned boot loader or kernel. Windows guests " +
      "use provisionWindows, which never turns it off.",
  ),
  nestedVirtualization: z.boolean().default(false).describe(
    "Expose the processor's virtualization extensions to the guest, so it " +
      "can run its own VMs. Memory is static on every VM this model makes. " +
      "With this on, the VM's automatic stop action is ShutDown, because " +
      "Hyper-V cannot save the state of a VM with nested virtualization.",
  ),
});

/** The two seed files, rendered from checked fields only. */
export type LinuxSeed = { metaData: string; userData: string };

/** YAML double-quoted scalar for text that holds no quote or backslash. */
function yamlQuoted(text: string): string {
  if (/["\\]/.test(text) || hasControlChar(text)) {
    throw new Error("seed text cannot be quoted");
  }
  return `"${text}"`;
}

/**
 * Render the NoCloud seed. instanceId must be new for each VM: cloud-init
 * runs its first-boot setup once per instance ID.
 */
export function renderLinuxSeed(input: unknown, instanceId: string): LinuxSeed {
  const guest = LinuxGuest.parse(input);
  ProvisionNonce.parse(instanceId);
  const metaData = [
    `instance-id: ${yamlQuoted(`iid-${instanceId}`)}`,
    `local-hostname: ${yamlQuoted(guest.hostname)}`,
    "",
  ].join("\n");
  const lines = [
    "#cloud-config",
    `hostname: ${yamlQuoted(guest.hostname)}`,
    "preserve_hostname: false",
    "manage_etc_hosts: true",
    "ssh_pwauth: false",
    "disable_root: true",
    "users:",
    `  - name: ${yamlQuoted(guest.user)}`,
    '    shell: "/bin/bash"',
    "    lock_passwd: true",
  ];
  if (guest.sudo) lines.push('    sudo: "ALL=(ALL) NOPASSWD:ALL"');
  lines.push("    ssh_authorized_keys:");
  for (const key of guest.authorizedKeys) {
    lines.push(`      - ${yamlQuoted(key)}`);
  }
  if (guest.packages.length > 0) {
    lines.push("packages:");
    for (const pkg of guest.packages) lines.push(`  - ${yamlQuoted(pkg)}`);
  }
  lines.push("");
  return { metaData, userData: lines.join("\n") };
}

/** Arguments for a readiness probe. */
export const WaitReadyArgsSchema = VmNameArgs.extend({
  timeoutSec: z.number().int().min(30).max(1800).default(600),
  tcpPort: z.number().int().min(1).max(65535).optional(),
  addressFrom: z.enum(["kvp", "kvp-or-neighbor"]).default("kvp").describe(
    'Where the IPv4 address comes from. "kvp" (default): the guest\'s ' +
      'Hyper-V data exchange daemon only. "kvp-or-neighbor": if the guest ' +
      "reports none, the host's IPv4 neighbour (ARP) table, matched by the " +
      "VM's MAC address. The host knows a neighbour only after traffic with " +
      "it, and two different addresses for one MAC are refused.",
  ),
});

/** Arguments for a PowerShell Direct invocation. */
export const GuestExecArgsSchema = VmNameArgs.extend({
  user: z.string().min(1).max(64).regex(USERLIKE).meta({
    sensitive: true,
    description: "Guest account to run as. Marked sensitive, so Swamp " +
      "redacts it, like the host login.",
  }),
  password: AdminPassword,
  // Sensitive: a script can carry credentials, tokens or keys. Swamp redacts
  // it; Windows PowerShell logging on the host and guest can still record it.
  script: z.string().min(1).max(65536).meta({
    sensitive: true,
    description: "PowerShell to run in the guest. Marked sensitive, so Swamp " +
      "redacts it, but host and guest PowerShell logs can still record it: " +
      "keep secrets out of scripts.",
  }),
  timeoutSec: z.number().int().min(1).max(600).default(120),
  storeOutput: z.boolean().default(false).describe(
    "Store the script's bounded output in the exec record. Off by default: " +
      "guest output can carry secrets or personal data, and only the " +
      "supplied password is scrubbed from it.",
  ),
});

/** Encode a password field in the format Windows Setup expects. */
export function encodeUnattendPassword(
  password: string,
  kind: "AdministratorPassword" | "Password",
): string {
  if (kind !== "AdministratorPassword" && kind !== "Password") {
    throw new Error("unsupported unattended password field");
  }
  return encodeCommand(password + kind);
}

/** Render an unattended Windows setup answer file. */
export function renderUnattend(input: unknown): string {
  const { computerName, adminPassword, timeZone = "UTC" } = UnattendInput.parse(
    input,
  );
  const component =
    'name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"';
  return `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component ${component}>
      <ComputerName>${computerName}</ComputerName>
      <TimeZone>${timeZone}</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component ${component}>
      <UserAccounts>
        <AdministratorPassword>
          <Value>${
    encodeUnattendPassword(adminPassword, "AdministratorPassword")
  }</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
    </component>
  </settings>
</unattend>`;
}

/** A per-run provisioning nonce: 32 lowercase hex characters. */
export const ProvisionNonce = z.string().regex(/^[0-9a-f]{32}$/);

/** Guest KVP value name that SetupComplete writes first, for the host to read. */
export const KVP_NONCE_NAME = "SwampProvisionNonce";

/** File SetupComplete writes after cleanup, holding the run's nonce. */
export const DONE_MARKER = "swamp-provision-done.txt";

/**
 * Render the first-boot guest configuration and cleanup.
 *
 * With a run nonce (provisionWindows), the script first publishes the nonce as
 * a guest KVP value. The host reads it without logging in, so no logon is
 * attempted before Windows Setup has applied the one-time password -- failed
 * logons are what lock an account out. After cleanup it writes the done
 * marker, also holding the nonce, so the host can tell this run's setup
 * finished.
 */
export function renderSetupComplete(
  input: unknown,
  run?: { nonce: string },
): string {
  const { enableSsh, authorizedKeys } = SetupCompleteInput.parse(input);
  const nonce = run === undefined ? undefined : ProvisionNonce.parse(run.nonce);
  const signal = nonce === undefined
    ? ""
    : `$kvp = 'HKLM:\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest'
if (-not (Test-Path -LiteralPath $kvp)) { New-Item -Path $kvp | Out-Null }
Set-ItemProperty -LiteralPath $kvp -Name '${KVP_NONCE_NAME}' -Value '${nonce}'
`;
  const done = nonce === undefined
    ? ""
    : `[IO.File]::WriteAllText((Join-Path $env:WINDIR 'Setup\\Scripts\\${DONE_MARKER}'), '${nonce}', (New-Object System.Text.UTF8Encoding($false)))
`;
  const ssh = enableSsh
    ? `$branch = 'preinstalled'
if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
  Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
  $branch = 'installed'
}
$dir = Join-Path $env:ProgramData 'ssh'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
$keys = Join-Path $dir 'administrators_authorized_keys'
[IO.File]::WriteAllLines($keys, [string[]]@(${
      authorizedKeys.map(psQuote).join(", ")
    }), $utf8)
# The WHOLE access list and owner, not added grants: an image may already
# have a file with other grants. Owner Administrators, inheritance off, full
# control for SYSTEM and Administrators only; then read it back.
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
function Set-AdminOnlyAcl([string]$path) {
  $acl = New-Object System.Security.AccessControl.FileSecurity
  $acl.SetOwner($admins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($system, $admins)) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')))
  }
  Set-Acl -LiteralPath $path -AclObject $acl
  $check = Get-Acl -LiteralPath $path
  $rules = @($check.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
  $sids = [string[]]@($rules | ForEach-Object { [string]$_.IdentityReference.Value })
  [Array]::Sort($sids, [StringComparer]::Ordinal)
  $allAllow = @($rules | Where-Object { -not $_.AccessControlType.Equals([System.Security.AccessControl.AccessControlType]::Allow) }).Count -eq 0
  if (-not $check.AreAccessRulesProtected -or -not $check.GetOwner([System.Security.Principal.SecurityIdentifier]).Equals($admins) -or
      -not $allAllow -or -not [string]::Equals(($sids -join ','), 'S-1-5-18,S-1-5-32-544', [StringComparison]::Ordinal)) {
    throw 'access list not as set'
  }
}
Set-AdminOnlyAcl $keys
# A known sshd_config, written whole from this fixed text: provisioning owns
# a new guest, and only a known file lets the check below stand for every
# connection. Nothing is read from the image or from sshd_config_default, so
# no directive (Include, Match, either written with '=') can slip in. The
# image's SSH customizations are dropped; add them after setup.
$config = Join-Path $dir 'sshd_config'
$known = @(
  'PasswordAuthentication no',
  'KbdInteractiveAuthentication no',
  'PubkeyAuthentication yes',
  'AuthorizedKeysFile .ssh/authorized_keys',
  'Subsystem sftp sftp-server.exe',
  'Match Group administrators',
  '       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'
)
# The whole file is replaced (removed, then written), and so is its access list.
if (Test-Path -LiteralPath $config) { Remove-Item -LiteralPath $config -Force }
[IO.File]::WriteAllText($config, ($known -join "\`r\`n") + "\`r\`n", $utf8)
Set-AdminOnlyAcl $config
# No other sshd_config source may apply: the service must start sshd.exe
# itself, with no argument (no -f file, no -o option).
$sshd = Join-Path $env:WINDIR 'System32\\OpenSSH\\sshd.exe'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'"
if ($null -eq $service) { throw 'sshd service missing' }
if (-not [string]::Equals(([string]$service.PathName).Trim().Trim('"'), $sshd, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'sshd service has arguments or another binary'
}
if (-not (Get-NetFirewallRule -Name 'Swamp-OpenSSH-Server' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'Swamp-OpenSSH-Server' -DisplayName 'OpenSSH Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 | Out-Null
}
# Check the file, restart (a running sshd keeps its old settings until then),
# then read the settings sshd actually uses for an administrator and require
# password and keyboard-interactive sign-in off. Any failure stops this
# script before the done marker, so setup does not report success.
& $sshd -t
if ($LASTEXITCODE -ne 0) { throw 'sshd configuration test failed' }
Set-Service -Name sshd -StartupType Automatic
Restart-Service -Name sshd -Force
# The connection spec applies Match blocks for an administrator; the address
# is the loopback address, built here rather than written out.
$spec = 'user=Administrator,host=localhost,addr=' + [Net.IPAddress]::Loopback.ToString()
$effective = @(& $sshd -T -C $spec)
if ($LASTEXITCODE -ne 0) { throw 'sshd effective settings unreadable' }
foreach ($want in @('passwordauthentication no', 'kbdinteractiveauthentication no')) {
  $found = $false
  foreach ($line in $effective) {
    if ([string]::Equals(([string]$line).Trim(), $want, [StringComparison]::Ordinal)) { $found = $true }
  }
  if (-not $found) { throw 'sshd still allows password sign-in' }
}
[IO.File]::WriteAllText((Join-Path $env:WINDIR 'Setup\\Scripts\\OpenSSH-provisioning.txt'), $branch, $utf8)
`
    : "";
  return `$ErrorActionPreference = 'Stop'
${signal}${ssh}Remove-Item -LiteralPath (Join-Path $env:WINDIR 'Panther\\unattend.xml') -Force
${done}Remove-Item -LiteralPath $PSCommandPath -Force
`;
}

export function matchCheckpoints<T extends { Name: string }>(
  rows: T[],
  name: string,
): T[] {
  return rows.filter((c) => sameName(c.Name, name));
}

/** The state probe. `state` must be present; only its VALUE may be null. */
/**
 * The disk-deletion envelope, and it is REQUIRED rather than defaulted.
 *
 * The proof used to be read as `top?.results ?? []`, which meant a truncated
 * or malformed response produced an empty result list, counted zero failures,
 * and logged that every disk had been removed. A deletion whose evidence went
 * missing is not a deletion that succeeded. `diskCount` is carried alongside
 * so the count can be reconciled: a host that reported four disks and
 * returned three results has not accounted for the fourth.
 */
/** What delete did with the VM's own folder (see the delete script). */
export const FOLDER_OUTCOMES = [
  "removed",
  "absent",
  "kept-files",
  "kept-not-own",
  "remove-failed",
] as const;

export const DiskDeleteEnvelope = z.object({
  diskCount: z.number().int().nonnegative(),
  folder: z.enum(FOLDER_OUTCOMES),
  results: z.array(
    z.object({
      index: z.number().int().nonnegative(),
      removed: z.boolean(),
    }).strict(),
  ),
}).strict();

export const PsCheckpointRow = z.object({
  VMName: SafeName,
  Name: SafeName,
  CheckpointType: RemoteText(64),
  // Only the two forms PowerShell actually produces. Accepting any string and
  // letting dotNetDate return null for the rest meant a malformed timestamp
  // was written as "no creation time" -- a broken response wearing the shape
  // of missing data.
  // Shape AND value. `2026-13-45T99:99:99Z` matches the pattern and is not a
  // date; letting it through meant dotNetDate returned null and the record
  // said "no creation time" for a response that was actually malformed.
  CreationTime: z.string().refine((v) => {
    const iso = dotNetDate(v);
    if (iso === null) return false;
    // `/Date(8640000000000000)/` is a real instant -- the maximum JS can
    // represent -- and decodes to the year 275760. Real is not the same as
    // plausible for a checkpoint on a running hypervisor.
    const y = Number(iso.slice(0, 4));
    return y >= 2000 && y <= 2200;
  }, {
    message:
      "CreationTime must be a .NET /Date(ms)/ or ISO-8601 value that names a " +
      "real instant",
  }),
  // Required, nullable. A root checkpoint genuinely has no parent; a
  // response that omits the field has not told us either way.
  ParentSnapshotName: SafeName.nullable(),
}).strict();

/**
 * The checkpoint response. `checkpoints` is required for the same reason
 * `vms` is: removal and restore return this list as their proof, so a
 * response missing the field must not read as "none, therefore verified".
 */
export const CheckpointEnvelope = z.object({
  checkpoints: z.array(PsCheckpointRow).max(1024),
}).strict();

/**
 * Refuse a restore whose acknowledgement does not name the checkpoint.
 *
 * Extracted so the refusal is reachable without a live host. The check itself
 * is the safety property -- restoring discards every change made since the
 * checkpoint and Hyper-V keeps no undo point -- so it is exactly the logic
 * that must not be provable only by running it against a real machine.
 * Compared with `!==`, not case-folded or trimmed: a caller that cannot
 * reproduce the name exactly has not demonstrated it knows what it is
 * discarding.
 */
export function assertRestoreConfirmed(
  name: string,
  confirmDiscardSince: string,
): void {
  if (confirmDiscardSince !== name) {
    throw new Error(
      `refusing to restore: confirmDiscardSince ${
        JSON.stringify(confirmDiscardSince)
      } does not match the checkpoint ${JSON.stringify(name)}. ` +
        `Restoring discards everything since that checkpoint, silently.`,
    );
  }
}

/**
 * Refuse a delete whose confirmation does not equal the VM name. Same
 * reasoning as assertRestoreConfirmed: a vmName arriving from a workflow
 * input is not something to take on trust, and the refusal has to be testable
 * without destroying a machine to observe it.
 */
export function assertDeleteConfirmed(
  vmName: string,
  confirmName: string,
): void {
  if (confirmName !== vmName) {
    throw new Error(
      `refusing to delete: confirmName ${JSON.stringify(confirmName)} ` +
        `does not equal vmName ${JSON.stringify(vmName)}`,
    );
  }
}

/**
 * Read a VM's checkpoints, and let a failed read fail.
 *
 * This query previously carried `-ErrorAction SilentlyContinue`, which made
 * "the query broke" and "this VM has no checkpoints" the same answer: an
 * empty array. That is not a cosmetic difference. `restoreCheckpoint` and
 * `removeCheckpoint` both return this list as their proof of what happened,
 * so a suppressed failure let a mutation report success while having verified
 * nothing at all. `$ErrorActionPreference='Stop'` now governs it -- a VM with
 * genuinely no checkpoints still returns empty, because that is not an error
 * in PowerShell, so the two cases are finally distinguishable.
 */
async function listCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  signal: AbortSignal,
): Promise<z.infer<typeof PsCheckpointRow>[]> {
  const ps = `${resolveOneVm(vmName)}
$c = @(Get-VMSnapshot -VM $vm |
  Select-Object VMName,Name,CreationTime,ParentSnapshotName,
    @{n='CheckpointType';e={$_.SnapshotType.ToString()}})
[pscustomobject]@{ checkpoints=$c } | ConvertTo-Json -Depth 4 -Compress`
    .trim();
  const top = parseRow(
    CheckpointEnvelope,
    oneEnvelope(await runPowerShell(g, ps, signal), "checkpoints"),
    "checkpoint envelope",
  );
  return top.checkpoints;
}

async function collectCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  ctx: Ctx,
): Promise<unknown[]> {
  const rows = await listCheckpoints(g, vmName, ctx.signal);
  try {
    assertUniqueIdentities("checkpoint", rows.map((c) => [c.VMName, c.Name]));
  } catch (e) {
    // This runs after a checkpoint method has acted: say that it did.
    throw new Error(
      "the checkpoint change itself completed, but no checkpoint records " +
        `were written: ${e instanceof Error ? e.message : "duplicate names"}`,
    );
  }
  const handles = [];
  for (const c of rows) {
    handles.push(
      await ctx.writeResource(
        "checkpoint",
        await resourceId(targetKey(g), "checkpoint", c.VMName, c.Name),
        {
          vmName: c.VMName,
          name: c.Name,
          checkpointType: c.CheckpointType,
          createdAt: dotNetDate(c.CreationTime),
          parentName: c.ParentSnapshotName ?? null,
        },
        { tags: { vm: c.VMName } },
      ),
    );
  }
  return handles;
}

export async function start(args: z.infer<typeof VmNameArgs>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Running") {
    ctx.logger.info(`${args.vmName} already running`);
    return [];
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
Start-VM -VM $vm`,
    ctx.signal,
    "start",
  );
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Running") {
    throw new Error(
      `start did not take: ${args.vmName} is ${safeState(after)}`,
    );
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

export async function stop(args: z.infer<typeof StopArgsSchema>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Off") {
    ctx.logger.info(`${args.vmName} already off`);
    return [];
  }
  if (args.force) {
    ctx.logger.warning(
      `${args.vmName}: forcing power off -- the guest filesystem is at the ` +
        `same risk as pulling the plug`,
    );
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
Stop-VM -VM $vm${args.force ? " -TurnOff -Force" : ""}`,
    ctx.signal,
    "stop",
  );
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Off") {
    throw new Error(`stop did not take: still ${safeState(after)}`);
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

export async function checkpoint(
  args: z.infer<typeof CheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }
  // Refuse a duplicate BEFORE mutating. The uniqueness rule used to live only
  // in the argument's description, which meant Hyper-V decided what to do
  // about a collision and the caller never learned which restore point they
  // ended up holding.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(before, args.name).length > 0) {
    throw new Error(
      `${args.vmName} already has a checkpoint named ${args.name}; ` +
        `remove it first or choose another name`,
    );
  }

  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Refuse a duplicate in the same call that creates, not one round trip earlier.
# Ask for the LIST and filter here, rather than asking for a name that by
# definition should not exist yet.
#
# Get-VMSnapshot -Name follows the same convention as Get-VM -Name, which this
# file already had to work around twice: it FAILS when nothing matches rather
# than returning empty. Combined with -ErrorAction Stop that made the normal
# case -- a genuinely new checkpoint name -- a terminating error, so every
# legitimate checkpoint would have failed and only an actual collision would
# have proceeded. Exactly backwards, and it would have failed on first real
# use rather than in review.
#
# Listing without -Name returns empty for a VM with no checkpoints without
# throwing, so a genuine failure still propagates while mere absence does not.
# That keeps the earlier requirement -- a suppressed error must never read as
# "no duplicate" -- without manufacturing the failure it was guarding against.
$all = @(Get-VMSnapshot -VM $vm)
$existing = @($all | Where-Object { Test-SameName $_.Name ${
        psQuote(args.name)
      } })
if ($existing.Count -ne 0) {
  throw "a checkpoint with that name already exists on this VM"
}
Checkpoint-VM -VM $vm -SnapshotName ${psQuote(args.name)}`,
    ),
    ctx.signal,
    "checkpoint",
    true,
  );

  // Read back, and look for THIS checkpoint. The old check was
  // `handles.length > 0`, which any pre-existing checkpoint satisfied -- so a
  // creation that silently did nothing reported success on the strength of
  // someone else's restore point.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length !== 1) {
    throw new Error(`checkpoint ${args.name} did not appear after creation`);
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} created`);
  return await collectCheckpoints(g, args.vmName, ctx);
}

export async function restoreCheckpoint(
  args: z.infer<typeof RestoreArgsSchema>,
  ctx: Ctx,
) {
  assertRestoreConfirmed(args.name, args.confirmDiscardSince);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }

  // Restore is the least reversible verb here, so it gets the same
  // one-target requirement the other checkpoint methods have. Under
  // PowerShell's case-insensitive matching, "Nightly" and "nightly" are both
  // candidates; rolling back to whichever the host happened to pick would
  // discard a different span of work than the caller acknowledged.
  const candidates = matchCheckpoints(
    await listCheckpoints(g, args.vmName, ctx.signal),
    args.name,
  );
  if (candidates.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (candidates.length > 1) {
    throw new Error(
      `${args.vmName} has ${candidates.length} checkpoints matching ` +
        `${args.name} case-insensitively; refusing to guess which span of ` +
        `work to discard`,
    );
  }
  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Uniqueness is settled HERE, in the call that mutates. Deciding it in an
# earlier round trip left a window in which a second case-variant checkpoint
# could appear, and Restore-VMSnapshot would then roll back to whichever it
# matched -- discarding a different span of work than was acknowledged.
$all = @(Get-VMSnapshot -VM $vm)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Restore-VMSnapshot -VMSnapshot $snaps[0] -Confirm:$false`,
    ),
    ctx.signal,
    "restoreCheckpoint",
    true,
  );
  ctx.logger.info(`${args.vmName}: restored to ${args.name}`);
  ctx.logger.warning(
    `${args.vmName}: everything since ${args.name} is gone. Hyper-V does not ` +
      `keep an undo point for this.`,
  );
  return await collectCheckpoints(g, args.vmName, ctx);
}

export async function removeCheckpoint(
  args: z.infer<typeof RemoveCheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);

  // Removing something that was never there is not success, it is a caller
  // working from a stale picture -- and staying quiet about it invites the
  // next call to assume the rest of that picture holds.
  // Match the way the host will. Refusing an ambiguous target matters more
  // here than anywhere else: Remove-VMSnapshot would act on whichever one it
  // picked, and the caller confirmed a name, not a choice.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  const targets = matchCheckpoints(before, args.name);
  if (targets.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (targets.length > 1) {
    throw new Error(
      `${args.vmName} has ${targets.length} checkpoints matching ${args.name} ` +
        `case-insensitively; PowerShell would pick one and this will not ` +
        `choose for you`,
    );
  }

  await runMutation(
    g,
    withHostWork(
      `${resolveOneVm(args.vmName)}
# Same reason as restore: the check and the deletion have to be one operation.
$all = @(Get-VMSnapshot -VM $vm)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Remove-VMSnapshot -VMSnapshot $snaps[0]`,
    ),
    ctx.signal,
    "removeCheckpoint",
    true,
  );

  // And confirm it actually went. Now that the query fails loudly instead of
  // returning empty, an absence here means absence rather than a broken read.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length > 0) {
    throw new Error(
      `checkpoint ${args.name} is still present on ${args.vmName} after removal`,
    );
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} removed`);
  return await collectCheckpoints(g, args.vmName, ctx);
}

/** guestExec's reply, exactly as the guest-side script emits it. */
export const ExecReply = z.object({
  output: z.string().max(MAX_OUTPUT_BYTES),
  exitStatus: z.number().int().min(-2147483648).max(4294967295),
  truncated: z.boolean(),
}).strict();

export const ExecSchema = z.object({
  vmName: SafeName,
  output: z.string().max(MAX_OUTPUT_BYTES).optional(),
  // A Windows exit code is a 32-bit value, reported signed or unsigned.
  exitStatus: z.number().int().min(-2147483648).max(4294967295),
  truncated: z.boolean(),
}).strict();

// Not strict: Swamp merges the model's global arguments into the method
// arguments before it validates them (see provisionLinux).
const ConfirmVmArgs = VmNameArgs.extend({
  confirmName: SafeName.describe("Repeat vmName exactly, including case."),
});

export const SetProcessorArgs = ConfirmVmArgs.extend({
  cpuCount: z.number().int().min(1).max(64).optional(),
  nestedVirtualization: z.boolean().optional(),
}).refine(
  (v) => v.cpuCount !== undefined || v.nestedVirtualization !== undefined,
  {
    message: "Supply cpuCount or nestedVirtualization or both.",
  },
);

export const SetMemoryArgs = ConfirmVmArgs.extend({
  memoryGb: z.number().int().min(1).max(256).describe(
    "Static startup memory in GiB.",
  ),
});

export const SetNetworkAdapterArgs = ConfirmVmArgs.extend({
  macAddress: z.string().regex(/^[0-9A-Fa-f]{12}$/).refine((v) =>
    v !== "000000000000"
  ).describe(
    "The adapter, by its MAC address as discover shows it: 12 hex digits, " +
      "no separators, not all zero.",
  ),
  macAddressSpoofing: z.boolean().describe(
    "true lets the guest send frames with other source MAC addresses " +
      "(removes a network protection); false turns it off again.",
  ),
}).refine((v) => v.vmName === v.confirmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

const NetworkAdapterRecord = z.object({
  vmName: SafeName,
  macAddress: z.string().regex(/^[0-9A-F]{12}$/),
  switchName: SafeName.nullable(),
  macAddressSpoofing: z.boolean(),
}).strict();

const SetNetworkAdapterScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }
function Get-OneAdapter {
  $matchesByMac = @(Get-VMNetworkAdapter -VM $vm | Where-Object {
    Test-SameText ([string]$_.MacAddress).ToUpperInvariant() $Data.macAddress
  })
  if ($matchesByMac.Count -ne 1) { throw 'expected exactly one adapter with that MAC' }
  $matchesByMac[0]
}
$nic = Get-OneAdapter
$wanted = if ($Data.macAddressSpoofing) { 'On' } else { 'Off' }
Set-VMNetworkAdapter -VMNetworkAdapter $nic -MacAddressSpoofing $wanted
# Read back through a fresh VM object, not a cached adapter.
$vm = Get-VM -Id $vm.Id
$nic = Get-OneAdapter
$current = $nic.MacAddressSpoofing.ToString()
if (-not (Test-SameText $current $wanted)) { throw 'MAC spoofing read-back differs' }
@{
  vmName=$vm.Name; macAddress=$nic.MacAddress.ToUpperInvariant()
  switchName=if ($nic.SwitchName) { $nic.SwitchName } else { $null }
  macAddressSpoofing=(Test-SameText $current 'On')
} | ConvertTo-Json -Compress
`;

export async function setNetworkAdapter(
  input: z.input<typeof SetNetworkAdapterArgs>,
  ctx: Ctx,
) {
  const args = SetNetworkAdapterArgs.parse(input);
  args.macAddress = args.macAddress.toUpperCase();
  const { g, reply } = await changeSettings(
    "setNetworkAdapter",
    args,
    SetNetworkAdapterScript,
    ctx,
  );
  const record = parseRow(
    NetworkAdapterRecord,
    reply,
    "setNetworkAdapter reply",
  );
  if (
    record.vmName !== args.vmName || record.macAddress !== args.macAddress ||
    record.macAddressSpoofing !== args.macAddressSpoofing
  ) {
    throw new Error("network adapter read-back differs");
  }
  return [
    await ctx.writeResource(
      "networkAdapter",
      await resourceId(
        targetKey(g),
        "vm-adapter",
        args.vmName,
        args.macAddress,
      ),
      record,
    ),
  ];
}

const OffVmScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
`;

const ResizeDiskArgs = ConfirmVmArgs.extend({
  diskPath: VhdxPath.describe(
    "Use the path shown by the VM drive. See diskPaths from discover.",
  ),
  sizeGb: z.number().int().min(1).max(4096).describe("New total size in GiB."),
  confirmGrow: z.literal(true).describe("Must be true to confirm growth."),
  timeoutSec: z.number().int().min(60).max(3600).default(1800).describe(
    "SSH timeout in seconds for disk growth.",
  ),
}).refine((v) => v.confirmName === v.vmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

const DiskResizeRecord = z.object({
  vmName: SafeName,
  diskPath: VhdxPath,
  oldSizeBytes: z.number().int().positive(),
  newSizeBytes: z.number().int().positive(),
  vhdType: z.enum(["Fixed", "Dynamic"]),
}).strict();

const DiskCheck = OffVmScript + PathPresence + FileIdentity + FolderCase +
  CasePath +
  VmDrivePaths + DiskChain + String.raw`
if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'VM must have no checkpoints' }
$path = $Data.diskPath
Assert-CaseInsensitivePath $path
$id = Get-FileIdentity $path
$drives = @(Get-VMHardDiskDrive -VM $vm | Where-Object { Test-SameName $_.Path $path })
if ($drives.Count -ne 1 -or -not (Test-SameText (Get-FileIdentity $drives[0].Path) $id)) {
  throw 'disk must match one current drive'
}
# Include checkpoint drives and parents, even under another file name.
$selected = $false
foreach ($other in @(Get-VM -ErrorAction Stop)) {
  foreach ($drive in @(Get-VmDrivePaths $other)) {
    if (-not $drive) { continue }
    if (-not $selected -and (Test-SameText $other.Id $vm.Id) -and (Test-SameName $drive $path)) {
      $selected = $true
      continue
    }
    foreach ($link in (Get-DiskChain $drive)) {
      if (Test-SameText $link.id $id) {
        if (Test-SameText $other.Id $vm.Id) { throw 'disk must match one current drive' }
        throw 'disk shared with another VM'
      }
    }
  }
}
if (-not $selected) { throw 'disk must match one current drive' }
$before = @(Get-VHD -Path $path)
if ($before.Count -ne 1 -or $before[0].Size -le 0) { throw 'disk size unreadable' }
$type = $before[0].VhdType.ToString()
if ($before[0].ParentPath -or -not (Test-TextIn $type @('Fixed', 'Dynamic'))) {
  throw 'disk must be fixed or dynamic without a parent'
}
$old = $before[0].Size
`;

const DiskRead = DiskCheck + String.raw`
@{ vmName = $vm.Name; diskPath = $path; fileId = $id; sizeBytes = $old; vhdType = $type } | ConvertTo-Json -Compress
`;

const DiskObservation = DiskResizeRecord.pick({
  vmName: true,
  diskPath: true,
  vhdType: true,
}).extend({
  fileId: z.string().regex(/^[A-F0-9]{48}$/),
  sizeBytes: z.number().int().positive(),
}).strict();

const ResizeDiskScript = withHostWork(
  DiskCheck + String.raw`
if (-not (Test-SameText $id $Data.fileId)) { throw 'disk must match one current drive' }
$bytes = [long]$Data.sizeGb * 1GB
if ($bytes -lt $old) { throw 'disk size must increase' }
if ($bytes -gt $old) {
  $volume = @(Get-Volume -FilePath $path)
  if ($volume.Count -ne 1) { throw 'expected exactly one volume for the disk' }
  if (Test-SameText $type 'Fixed') {
    if ($volume[0].SizeRemaining -lt ($bytes - $old)) { throw 'disk growth exceeds free space' }
  } elseif ($volume[0].Size -lt $bytes) { throw 'disk size exceeds volume size' }
  Resize-VHD -Path $path -SizeBytes $bytes
}
$after = @(Get-VHD -Path $path)
if ($after.Count -ne 1 -or -not $bytes.Equals([long]$after[0].Size)) { throw 'disk size read-back differs' }
@{
  vmName = $vm.Name; diskPath = $path; oldSizeBytes = $old
  newSizeBytes = $after[0].Size; vhdType = $type
} | ConvertTo-Json -Compress
`,
);

async function resizeDisk(input: z.infer<typeof ResizeDiskArgs>, ctx: Ctx) {
  const args = ResizeDiskArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const target = args.sizeGb * 2 ** 30;
  async function observe() {
    const raw = await runPowerShell(g, "", ctx.signal, {
      script: DiskRead,
      data: args,
    });
    const disk = parseRow(
      DiskObservation,
      oneEnvelope(raw, "resizeDisk"),
      "disk observation",
    );
    if (
      !sameName(disk.vmName, args.vmName) || disk.diskPath !== args.diskPath
    ) {
      throw new Error("disk resize read-back differs");
    }
    return disk;
  }

  // Keep a baseline across a lost SSH session. Only the changing call holds a slot.
  const before = await observe();
  let record: z.infer<typeof DiskResizeRecord>;
  try {
    const raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      {
        script: ResizeDiskScript,
        data: { ...args, fileId: before.fileId },
      },
    );
    record = parseRow(
      DiskResizeRecord,
      oneEnvelope(raw, "resizeDisk"),
      "resizeDisk reply",
    );
    if (
      record.vmName !== before.vmName || record.diskPath !== args.diskPath ||
      record.vhdType !== before.vhdType || record.oldSizeBytes > target ||
      record.newSizeBytes !== target
    ) {
      throw new Error("disk resize read-back differs");
    }
  } catch (error) {
    const after = ctx.signal.aborted
      ? undefined
      : await observe().catch(() => undefined);
    const same = after && after.fileId === before.fileId &&
      after.vmName === before.vmName &&
      after.vhdType === before.vhdType;
    if (!same || after.sizeBytes !== target || before.sizeBytes > target) {
      const state = same && after.sizeBytes === before.sizeBytes
        ? "unchanged at read-back"
        : "unknown";
      const reason = error instanceof Error ? error.message : "resize failed";
      throw new Error(reason + "; disk size " + state);
    }
    record = {
      vmName: after.vmName,
      diskPath: after.diskPath,
      vhdType: after.vhdType,
      oldSizeBytes: before.sizeBytes,
      newSizeBytes: after.sizeBytes,
    };
  }
  return [
    await ctx.writeResource(
      "diskResize",
      await resourceId(
        targetKey(g),
        "disk-resize",
        record.vmName,
        foldWindowsPath(args.diskPath),
      ),
      record,
    ),
  ];
}

const StaticMemoryGuard = String.raw`
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled) {
  throw 'dynamic memory must be off'
}
`;

// A settings change does not depend on access to the VM's disks.
const SettingsResult = String.raw`
@{
  name = $vm.Name; state = $vm.State.ToString()
  cpuCount = $cpu.Count; startupBytes = $startupBytes
  nestedVirtualization = $cpu.ExposeVirtualizationExtensions
  automaticStopAction = $vm.AutomaticStopAction.ToString()
} | ConvertTo-Json -Compress
`;

const SetProcessorScript = OffVmScript + String.raw`
if ($Data.nestedVirtualization) {
` + StaticMemoryGuard + String.raw`
  if (@(Get-VMSnapshot -VM $vm).Count -gt 0) { throw 'VM must have no checkpoints' }
}
if ($Data.nestedVirtualization) { Set-VM -VM $vm -AutomaticStopAction ShutDown }
if ($null -eq $Data.nestedVirtualization) {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount
} elseif ($null -eq $Data.cpuCount) {
  Set-VMProcessor -VM $vm -ExposeVirtualizationExtensions $Data.nestedVirtualization
} else {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions $Data.nestedVirtualization
}
$vm = Get-VM -Id $vm.Id
$cpu = Get-VMProcessor -VM $vm
if ($null -ne $Data.cpuCount -and $cpu.Count -ne $Data.cpuCount) { throw 'CPU count read-back differs' }
if ($null -ne $Data.nestedVirtualization -and ($cpu.ExposeVirtualizationExtensions -xor $Data.nestedVirtualization)) {
  throw 'nested virtualization read-back differs'
}
if ($Data.nestedVirtualization -and -not (Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown')) {
  throw 'automatic stop action read-back differs'
}
$startupBytes = $vm.MemoryStartup
` + SettingsResult;

const SetMemoryScript = OffVmScript + StaticMemoryGuard + String.raw`
$bytes = [long]$Data.memoryGb * 1GB
Set-VMMemory -VM $vm -StartupBytes $bytes -DynamicMemoryEnabled $false
$vm = Get-VM -Id $vm.Id
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled -or $memory.Startup -ne $bytes) {
  throw 'static memory read-back differs'
}
$cpu = Get-VMProcessor -VM $vm
$startupBytes = $memory.Startup
` + SettingsResult;

async function changeSettings(
  method: string,
  args: z.infer<typeof ConfirmVmArgs>,
  script: string,
  ctx: Ctx,
) {
  if (args.vmName !== args.confirmName) {
    throw new Error("confirmName must match vmName exactly");
  }
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, { script, data: args });
  return { g, reply: oneEnvelope(raw, method) };
}

export async function setProcessor(
  input: z.infer<typeof SetProcessorArgs>,
  ctx: Ctx,
) {
  const args = SetProcessorArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setProcessor",
    args,
    SetProcessorScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setProcessor reply");
  if (args.cpuCount !== undefined && record.cpuCount !== args.cpuCount) {
    throw new Error("CPU count read-back differs");
  }
  if (
    args.nestedVirtualization !== undefined &&
    record.nestedVirtualization !== args.nestedVirtualization
  ) {
    throw new Error("nested virtualization read-back differs");
  }
  if (args.nestedVirtualization && record.automaticStopAction !== "ShutDown") {
    throw new Error("automatic stop action read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

export async function setMemory(
  input: z.infer<typeof SetMemoryArgs>,
  ctx: Ctx,
) {
  const args = SetMemoryArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setMemory",
    args,
    SetMemoryScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setMemory reply");
  if (record.startupBytes !== args.memoryGb * 2 ** 30) {
    throw new Error("static memory read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

/**
 * The host request for createVm: a bare VM. Guest setup is refused here as in
 * the method, so no caller can put an administrator password in an answer
 * file through this helper; provisionWindows has its own request.
 */
export function createVmRequest(input: unknown): StdinRequest {
  const { guest: _guest, ...args } = CreateBareVmArgsSchema.parse(input);
  return {
    data: args,
    script: withHostWork(
      CreateVmScript + "\n$additional = @{}\n" + VmResultScript,
    ),
  };
}

/**
 * Create the VM and its disk, writing any first-boot files into the disk.
 * On failure it removes what it created and rethrows.
 */
const CreateVmScript = PathPresence + PsText + FileIdentity + FolderCase +
  CasePath + String.raw`
$ProgressPreference = 'SilentlyContinue'
$name = $Data.vmName
if (@(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $name }).Count -ne 0) { throw 'VM already exists' }
if (@(Get-VMSwitch -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.switchName }).Count -ne 1) {
  throw 'switch does not exist'
}
$root = (Get-VMHost).VirtualMachinePath
if ($name -match '[\\/:<>|"?*]' -or $name.EndsWith('.', [StringComparison]::Ordinal)) { throw 'VM name is not a safe directory component' }
$folder = Join-Path $root $name
Assert-CaseInsensitivePath $folder
Assert-CaseInsensitivePath $Data.baseImage
if (-not (Test-Present $Data.baseImage)) { throw 'base image is missing' }
if (Test-Present $folder) { throw 'VM folder already exists' }
$diskPath = Join-Path $folder 'system.vhdx'
$parentPath = $null
$folderCreated = $false
$created = $false
$vm = $null
try {
  New-Item -Path $folder -ItemType Directory | Out-Null
  $folderCreated = $true
  if (Test-SameText $Data.diskMode 'differencing') {
    New-VHD -Path $diskPath -ParentPath $Data.baseImage -Differencing | Out-Null
    $parentPath = (Get-VHD -Path $diskPath).ParentPath
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
  }
  $created = $true
  if ($null -ne $Data.unattend) {
    $mounted = Mount-VHD -Path $diskPath -PassThru
    try {
      $windows = @(Get-Partition -DiskNumber $mounted.DiskNumber | Where-Object {
        $_.DriveLetter -and (Test-Path -LiteralPath ($_.DriveLetter + ':\Windows\System32\config\SYSTEM'))
      })
      if ($windows.Count -ne 1) { throw 'expected exactly one Windows partition' }
      $win = $windows[0].DriveLetter + ':\Windows'
      $panther = Join-Path $win 'Panther'
      $scripts = Join-Path $win 'Setup\Scripts'
      [void][IO.Directory]::CreateDirectory($panther)
      [void][IO.Directory]::CreateDirectory($scripts)
      $utf8 = [System.Text.UTF8Encoding]::new($false)
      [IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $Data.unattend, $utf8)
      [IO.File]::WriteAllText((Join-Path $scripts 'SetupComplete.ps1'), $Data.setupComplete, $utf8)
      [IO.File]::WriteAllText((Join-Path $scripts 'SetupComplete.cmd'), 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0SetupComplete.ps1"', $utf8)
    } finally { Dismount-VHD -Path $diskPath }
  }
  $vm = New-VM -Name $name -Path $root -Generation 2 -VHDPath $diskPath -SwitchName $Data.switchName -MemoryStartupBytes ($Data.memoryGb * 1GB)
  Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $Data.secureBootTemplate
  Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
  Set-VMProcessor -VM $vm -Count $Data.cpuCount
  Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface'
  $vm = Get-VM -Id $vm.Id
} catch {
  if ($vm) { Remove-VM -Force -VM $vm }
  if ($created) { Remove-Item -LiteralPath $diskPath }
  if ($folderCreated -and (Test-Path -LiteralPath $folder -PathType Container) -and
      @([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) {
    [IO.Directory]::Delete($folder, $false)
  }
  throw
}
`;

export async function createVm(
  input: z.infer<typeof CreateBareVmArgsSchema>,
  ctx: Ctx,
) {
  const args = CreateBareVmArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, createVmRequest(args));
  const record = parseRow(
    VmCreatedRecord,
    oneEnvelope(raw, "createVm"),
    "createVm reply",
  );
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

/** Where a provisionWindows run stopped. Fixed names only. */
export const ProvisionStage = z.enum([
  "configure",
  "start",
  "oobe-signal",
  "otp-login",
  "auth-cap",
  "checkpoint-present",
  "rotate",
  "prove",
  "setup-complete",
]);

/** What a failed run did with the VM it created. */
export const ProvisionCleanup = z.enum([
  "none",
  "removed",
  "disk-left",
  "turned-off",
  "left-running",
]);

/**
 * A failed provisionWindows reply, held to the combinations the script can
 * make: the password is rotated only just before the setup-complete stage,
 * and then nothing is cleaned up (the VM is kept); before rotation, cleanup
 * starts at left-running, so "none" cannot occur. Any other combination is
 * refused, and the caller gives the unresolved-password warning.
 */
export const ProvisionFailure = z.object({
  failed: ProvisionStage,
  rotated: z.boolean(),
  cleanup: ProvisionCleanup,
}).strict().refine(
  (f) =>
    f.rotated
      ? f.failed === "setup-complete" && f.cleanup === "none"
      : f.failed !== "setup-complete" && f.cleanup !== "none",
  { message: "failure fields disagree with each other" },
);

/** provisionWindows's two replies: the created VM, or a closed failure. */
export const ProvisionResponse = z.union([ProvisionFailure, VmCreatedRecord]);

/**
 * The warning for a provisioning reply that proves neither a rotated
 * password nor a removed disk: no reply, an unusable reply, or one whose
 * fields disagree. The original reason comes first.
 */
export function provisionUnresolvedMessage(e: unknown): string {
  const msg = e instanceof Error ? e.message : "provisionWindows failed";
  // Refused before this run created anything: the VM is not this run's,
  // and holds no one-time password from it. No deletion advice.
  if (msg.endsWith(": vm-already-exists")) {
    return `${msg}. A VM with that name existed before this run; this run ` +
      "created nothing, so do not delete that VM for this reason.";
  }
  return `${msg}. If this run created the VM (it did not exist before), ` +
    "provisioning may have stopped before the administrator password's " +
    "rotation was verified, and the one-time password may still be valid. " +
    REMEDY;
}

/** The cap on failed one-time-password logons, well below any lockout threshold. */
export const AUTH_FAILURE_CAP = 3;

/**
 * The cap on failed logon attempts of any kind after the guest's signal.
 *
 * Recognising an authentication failure depends on error text, which is
 * localised and not exhaustive (a locked-out account matches none of the
 * words). So unrecognised failures count too: the cap fails closed whatever
 * the host's language, and stays below the usual lockout threshold of 10.
 */
export const LOGON_ATTEMPT_CAP = 5;

const OTP_CLASSES = [
  "ABCDEFGHJKLMNPQRSTUVWXYZ",
  "abcdefghijkmnopqrstuvwxyz",
  "23456789",
  "-_.!#%+=",
];

function randomIndex(n: number): number {
  // Rejection sampling, so every index is equally likely.
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

/**
 * A random one-time administrator password: 32 characters with every
 * Windows complexity class present. It lives only in this process and in the
 * host request, and is rotated away before provisionWindows succeeds.
 */
export function oneTimePassword(): string {
  const all = OTP_CLASSES.join("");
  const chars = OTP_CLASSES.map((c) => c[randomIndex(c.length)]);
  while (chars.length < 32) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/** A fresh per-run nonce binding the guest's signals to this run. */
export function provisionNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Everything after the VM exists: boot, wait for the guest's credential-free
 * signal, log in with the one-time password, rotate to the caller's password,
 * prove the one-time password is rejected, then wait for setup to finish.
 *
 * Secrets travel only in $Data and reach the guest only through -ArgumentList,
 * never in script text, so script-block logging cannot capture them. Until
 * rotation is proven, any failure removes the VM and its disk, because the
 * one-time password is valid on that disk; the outcome is reported as fixed
 * names, never as remote text.
 */
const ProvisionScript = String.raw`
$stage = 'configure'
$rotated = $false
function Invoke-Guest($cred, [scriptblock]$block, [object[]]$argList) {
  try {
    $value = Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock $block -ArgumentList $argList -ErrorAction Stop
    return @{ kind = 'ok'; value = @($value) }
  } catch {
    $text = [string]$_.FullyQualifiedErrorId + ' ' + [string]$_.Exception.Message
    if ($text -match '(?i)credential|password|logon failure|user name') { return @{ kind = 'auth' } }
    return @{ kind = 'transport' }
  }
}
try {
  $timer = [Diagnostics.Stopwatch]::StartNew()
  Set-VM -VM $vm -AutomaticCheckpointsEnabled $false
  Enable-VMIntegrationService -VM $vm -Name 'Key-Value Pair Exchange'
  $stage = 'start'
  Start-VM -VM $vm
  $stage = 'oobe-signal'
  $system = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter ("Name='" + $vm.Id.Guid + "'")
  $seen = $false
  while (-not $seen -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $exchange = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_KvpExchangeComponent
    foreach ($item in @($exchange.GuestExchangeItems)) {
      try {
        $props = ([xml]$item).INSTANCE.PROPERTY
        $itemName = ($props | Where-Object { Test-SameText $_.NAME 'Name' }).VALUE
        $itemData = ($props | Where-Object { Test-SameText $_.NAME 'Data' }).VALUE
        if ((Test-SameText $itemName $Data.kvpName) -and (Test-SameText $itemData $Data.nonce)) { $seen = $true }
      } catch { <# an item that does not parse is not the setup signal: the wait goes on #> }
    }
    if (-not $seen) { Start-Sleep -Seconds 5 }
  }
  if (-not $seen) { throw 'stage' }
  $stage = 'otp-login'
  $otp = [pscredential]::new('Administrator', [Net.NetworkCredential]::new('', [string]$Data.otp).SecurePassword)
  $authFailures = 0
  $failures = 0
  $loggedIn = $false
  while (-not $loggedIn -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $attempt = Invoke-Guest $otp { $true } @()
    if (Test-SameText $attempt.kind 'ok') { $loggedIn = $true; break }
    $failures++
    if (Test-SameText $attempt.kind 'auth') { $authFailures++ }
    if ($authFailures -ge $Data.authFailureCap -or $failures -ge $Data.logonAttemptCap) {
      $stage = 'auth-cap'; throw 'stage'
    }
    Start-Sleep -Seconds (15 * $failures)
  }
  if (-not $loggedIn) { throw 'stage' }
  $stage = 'checkpoint-present'
  if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'stage' }
  $stage = 'rotate'
  $current = [pscredential]::new('Administrator', [Net.NetworkCredential]::new('', [string]$Data.adminPassword).SecurePassword)
  # Only a SecureString crosses to the guest: PowerShell Direct encrypts it in
  # transit, and no cmdlet on either side is handed the plaintext.
  $set = Invoke-Guest $otp {
    param([securestring]$pw)
    $ErrorActionPreference = 'Stop'
    $admin = @(Get-LocalUser | Where-Object { $_.SID.Value -match '^S-1-5-21-.+-500$' })
    if ($admin.Count -ne 1) { throw 'administrator' }
    Set-LocalUser -SID $admin[0].SID -Password $pw
    $true
  } @($current.Password)
  if (-not (Test-SameText $set.kind 'ok')) { throw 'stage' }
  $stage = 'prove'
  $probe = Invoke-Guest $otp { $true } @()
  if (-not (Test-SameText $probe.kind 'auth')) { throw 'stage' }
  $check = Invoke-Guest $current { $true } @()
  if (-not (Test-SameText $check.kind 'ok')) { throw 'stage' }
  $rotated = $true
  $stage = 'setup-complete'
  $done = $false
  while (-not $done -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $state = Invoke-Guest $current {
      param([string]$nonce, [string]$marker)
      $scripts = Join-Path $env:WINDIR 'Setup\Scripts'
      $path = Join-Path $scripts $marker
      # SetupComplete.ps1 counts as gone only on a real not-found error: a
      # read that fails is not "removed" (it throws, and the wait goes on).
      $gone = $false
      try { $null = Get-Item -LiteralPath (Join-Path $scripts 'SetupComplete.ps1') -Force -ErrorAction Stop }
      catch [System.Management.Automation.ItemNotFoundException] { $gone = $true }
      (Test-Path -LiteralPath $path) -and [string]::Equals([IO.File]::ReadAllText($path), [string]$nonce, [StringComparison]::Ordinal) -and $gone
    } @($Data.nonce, $Data.doneMarker)
    if (Test-SameText $state.kind 'auth') { throw 'stage' }
    if ((Test-SameText $state.kind 'ok') -and ($state.value | Select-Object -Last 1) -eq $true) { $done = $true }
    else { Start-Sleep -Seconds 5 }
  }
  if (-not $done) { throw 'stage' }
} catch {
  $cleanup = 'none'
  if (-not $rotated) {
    $cleanup = 'left-running'
    try { Stop-VM -VM $vm -TurnOff -Force -ErrorAction Stop; $cleanup = 'turned-off' } catch { <# cleanup stays left-running, which is reported #> }
    try {
      Remove-VM -Force -VM $vm -ErrorAction Stop
      $cleanup = 'disk-left'
      Remove-Item -LiteralPath $diskPath -ErrorAction Stop
      # A search that fails must not read as "nothing left": it stops here
      # and the cleanup stays 'disk-left'.
      $left = @(Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction Stop |
        Where-Object { (Test-SameName $_.Extension '.vhdx') -or (Test-SameName $_.Extension '.avhdx') })
      if ($left.Count -eq 0) {
        $cleanup = 'removed'
        if (@([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) { [IO.Directory]::Delete($folder, $false) }
      }
    } catch { <# cleanup stays at its last stage, which is reported #> }
  }
  @{ failed = $stage; rotated = $rotated; cleanup = $cleanup } | ConvertTo-Json -Compress
  return
}
$vm = Get-VM -Id $vm.Id
$additional = @{}
`;

/** Build the provisionWindows host request. Secrets go only in data. */
export function provisionWindowsRequest(
  input: unknown,
  otp: string,
  nonce: string,
): StdinRequest {
  const { guest, timeoutSec, ...vm } = ProvisionWindowsArgsSchema.parse(input);
  const run = { nonce: ProvisionNonce.parse(nonce) };
  const oneTime = AdminPassword.parse(otp);
  if (oneTime === guest.adminPassword) {
    throw new Error("one-time password must differ from adminPassword");
  }
  return {
    data: {
      ...vm,
      secureBootTemplate: "MicrosoftWindows",
      unattend: renderUnattend({ ...guest, adminPassword: oneTime }),
      setupComplete: renderSetupComplete(guest, run),
      timeoutSec,
      nonce: run.nonce,
      kvpName: KVP_NONCE_NAME,
      doneMarker: DONE_MARKER,
      authFailureCap: AUTH_FAILURE_CAP,
      logonAttemptCap: LOGON_ATTEMPT_CAP,
      otp: oneTime,
      adminPassword: guest.adminPassword,
    },
    script: withHostWork(CreateVmScript + ProvisionScript + VmResultScript),
  };
}

const STAGE_TEXT: Record<z.infer<typeof ProvisionStage>, string> = {
  "configure": "configuring the new VM",
  "start": "starting the VM",
  "oobe-signal": "waiting for the guest's setup signal",
  "otp-login": "logging in with the one-time password",
  "auth-cap":
    "logging in with the one-time password (failed-logon cap reached)",
  "checkpoint-present": "checking for checkpoints (one exists)",
  "rotate": "setting the administrator password",
  "prove": "proving the one-time password is rejected",
  "setup-complete": "waiting for first-boot setup to finish",
};

const REMEDY = "Delete that VM and its system.vhdx: the one-time password " +
  "set during setup may still be valid on that disk.";

/** The fixed error text for a failed provisionWindows result. */
export function provisionFailureMessage(
  stage: z.infer<typeof ProvisionStage>,
  cleanup: z.infer<typeof ProvisionCleanup>,
  rotated: boolean,
): string {
  const at = STAGE_TEXT[stage];
  if (rotated) {
    return `provisionWindows: the administrator password was rotated, but ` +
      `${at} did not complete. The VM is kept for inspection.`;
  }
  if (cleanup === "removed") {
    return `provisionWindows failed while ${at}, before the administrator ` +
      `password's rotation was verified. The VM and its disk were removed.`;
  }
  if (cleanup === "disk-left") {
    return `provisionWindows failed while ${at}, before the administrator ` +
      `password's rotation was verified. The VM was removed, but a virtual ` +
      `disk in its ` +
      `folder could not be. Delete that VM's system.vhdx and any .avhdx ` +
      `beside it: the one-time password set during setup may still be ` +
      `valid on that disk.`;
  }
  const state = cleanup === "turned-off"
    ? "The VM was turned off but could not be removed."
    : "The VM could not be turned off or removed.";
  return `provisionWindows failed while ${at}, before the administrator ` +
    `password's rotation was verified. ${state} ${REMEDY}`;
}

export async function provisionWindows(
  input: z.infer<typeof ProvisionWindowsArgsSchema>,
  ctx: Ctx,
) {
  const args = ProvisionWindowsArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = provisionWindowsRequest(
    args,
    oneTimePassword(),
    provisionNonce(),
  );
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec + 300 },
      "",
      ctx.signal,
      request,
    );
  } catch (e) {
    throw new Error(provisionUnresolvedMessage(e));
  }
  // One rule: unless the reply proves that the password was rotated or the
  // disk was removed, the error gives the unresolved-password warning. Success
  // and failure are parsed whole, as one closed union, before any field is
  // read; a reply that does not parse, or whose fields disagree, proves
  // neither.
  let result: z.infer<typeof ProvisionResponse>;
  try {
    result = parseRow(
      ProvisionResponse,
      oneEnvelope(raw, "provisionWindows"),
      "provisionWindows reply",
    );
    // A success reply about another VM proves nothing about this one.
    if (!("failed" in result) && !sameName(result.name, args.vmName)) {
      throw new Error("VM result target mismatch");
    }
  } catch (e) {
    throw new Error(provisionUnresolvedMessage(e));
  }
  if ("failed" in result) {
    throw new Error(
      provisionFailureMessage(result.failed, result.cleanup, result.rotated),
    );
  }
  return await writeProvisionVm(g, args.vmName, result, ctx);
}

/** provisionLinux's success reply: the VM record and what was set. */
export const LinuxVmCreatedRecord = VmCreatedRecord.extend({
  secureBoot: z.enum(["On", "Off"]),
  secureBootTemplate: z.literal("MicrosoftUEFICertificateAuthority")
    .nullable(),
  nestedVirtualization: z.boolean(),
  automaticCheckpoints: z.literal(false),
  seedPath: WindowsPath,
}).strict();

/** The host request for provisionLinux. The seed travels only in $Data. */
export function provisionLinuxRequest(
  input: unknown,
  instanceId: string,
): StdinRequest {
  const args = ProvisionLinuxArgsSchema.parse(input);
  const seed = renderLinuxSeed(args.guest, instanceId);
  const { guest: _guest, ...rest } = args;
  return {
    data: { ...rest, metaData: seed.metaData, userData: seed.userData },
    script: withHostWork(ProvisionLinuxScript),
  };
}

/**
 * Create the VM, its system disk and its seed disk, then set firmware,
 * memory, processor and checkpoints. The VM stays Off. On any failure it
 * removes what it created (VM, system.vhdx, seed.vhdx, an empty folder) and
 * rethrows; the base image is never touched.
 *
 * The seed is a small FAT32 disk with the volume label CIDATA and the files
 * meta-data and user-data, which cloud-init's NoCloud source reads. It is
 * made with the host's own disk cmdlets: no ISO tool and no upload.
 */
const ProvisionLinuxScript = PathPresence + PsText + FileIdentity +
  FolderCase + CasePath + String.raw`
$ProgressPreference = 'SilentlyContinue'
$name = $Data.vmName
if (@(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $name }).Count -ne 0) { throw 'VM already exists' }
if (@(Get-VMSwitch -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.switchName }).Count -ne 1) {
  throw 'switch does not exist'
}
$root = (Get-VMHost).VirtualMachinePath
if ($name -match '[\\/:<>|"?*]' -or $name.EndsWith('.', [StringComparison]::Ordinal)) { throw 'VM name is not a safe directory component' }
$folder = Join-Path $root $name
Assert-CaseInsensitivePath $folder
Assert-CaseInsensitivePath $Data.baseImage
if (-not (Test-Present $Data.baseImage)) { throw 'base image is missing' }
if (Test-Present $folder) { throw 'VM folder already exists' }
# A copy of a differencing disk still needs its parent, so delete would
# refuse its disks (base-disk-in-chain). Copy mode takes a standalone disk only.
if ((Test-SameText $Data.diskMode 'copy') -and (Get-VHD -Path $Data.baseImage).ParentPath) {
  throw 'copy mode needs a base image without a parent disk'
}
$diskPath = Join-Path $folder 'system.vhdx'
$seedPath = Join-Path $folder 'seed.vhdx'
$parentPath = $null
$folderCreated = $false
$created = $false
$seedCreated = $false
$seedMounted = $false
$vm = $null
try {
  New-Item -Path $folder -ItemType Directory | Out-Null
  $folderCreated = $true
  # Set before each disk is made: the folder is new, so any file at these
  # paths is this run's, also a partial copy or a disk whose read failed.
  $created = $true
  if (Test-SameText $Data.diskMode 'differencing') {
    New-VHD -Path $diskPath -ParentPath $Data.baseImage -Differencing | Out-Null
    $parentPath = (Get-VHD -Path $diskPath).ParentPath
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
    if ((Get-VHD -Path $diskPath).ParentPath) { throw 'copied system disk has a parent disk' }
  }
  $seedCreated = $true
  New-VHD -Path $seedPath -SizeBytes 256MB -Dynamic | Out-Null
  $mounted = Mount-VHD -Path $seedPath -NoDriveLetter -PassThru
  $seedMounted = $true
  Initialize-Disk -Number $mounted.DiskNumber -PartitionStyle MBR
  $partition = New-Partition -DiskNumber $mounted.DiskNumber -UseMaximumSize -AssignDriveLetter
  Format-Volume -Partition $partition -FileSystem FAT32 -NewFileSystemLabel 'CIDATA' -Confirm:$false -Force | Out-Null
  $letter = (Get-Partition -DiskNumber $mounted.DiskNumber -PartitionNumber $partition.PartitionNumber).DriveLetter
  if (-not $letter) { throw 'seed volume got no drive letter' }
  $utf8 = [System.Text.UTF8Encoding]::new($false)
  [IO.File]::WriteAllText(($letter + ':\meta-data'), $Data.metaData, $utf8)
  [IO.File]::WriteAllText(($letter + ':\user-data'), $Data.userData, $utf8)
  Dismount-VHD -Path $seedPath
  $seedMounted = $false
  $vm = New-VM -Name $name -Path $root -Generation 2 -VHDPath $diskPath -SwitchName $Data.switchName -MemoryStartupBytes ($Data.memoryGb * 1GB)
  Add-VMHardDiskDrive -VM $vm -Path $seedPath
  $systemDrive = @(Get-VMHardDiskDrive -VM $vm | Where-Object { Test-SameName $_.Path $diskPath })
  if ($systemDrive.Count -ne 1) { throw 'system disk drive not found' }
  if (Test-SameText $Data.secureBoot 'off') {
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $systemDrive[0]
  } else {
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority' -FirstBootDevice $systemDrive[0]
  }
  Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
  Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions ([bool]$Data.nestedVirtualization)
  if ([bool]$Data.nestedVirtualization) {
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
  } else {
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false
  }
  Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface'
  $vm = Get-VM -Id $vm.Id
  # Read back what was set: a zero exit is not proof.
  $firmware = Get-VMFirmware -VM $vm
  $secureBoot = $firmware.SecureBoot.ToString()
  $wantBoot = if (Test-SameText $Data.secureBoot 'off') { 'Off' } else { 'On' }
  if (-not (Test-SameName $secureBoot $wantBoot)) { throw 'Secure Boot read-back differs' }
  $nested = [bool](Get-VMProcessor -VM $vm).ExposeVirtualizationExtensions
  if ($nested -xor [bool]$Data.nestedVirtualization) { throw 'nested virtualization read-back differs' }
  if ((Get-VMMemory -VM $vm).DynamicMemoryEnabled) { throw 'dynamic memory read-back differs' }
  if ($vm.AutomaticCheckpointsEnabled) { throw 'automatic checkpoints read-back differs' }
  if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'new VM has checkpoints' }
  $template = $null
  if (Test-SameText $wantBoot 'On') {
    $template = [string]$firmware.SecureBootTemplate
    if (-not (Test-SameName $template 'MicrosoftUEFICertificateAuthority')) { throw 'Secure Boot template read-back differs' }
    # Matched ignoring case, as Hyper-V names are; report the one spelling.
    $template = 'MicrosoftUEFICertificateAuthority'
  }
  $first = @($firmware.BootOrder)[0]
  if ($null -eq $first -or $null -eq $first.Device -or -not (Test-SameName ([string]$first.Device.Path) $diskPath)) {
    throw 'boot order read-back differs'
  }
  if ([bool]$Data.nestedVirtualization -and -not (Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown')) {
    throw 'automatic stop action read-back differs'
  }
} catch {
  if ($seedMounted) { try { Dismount-VHD -Path $seedPath } catch { <# cleanup goes on; the first error is rethrown #> } }
  if ($vm) { Remove-VM -Force -VM $vm }
  if ($seedCreated -and (Test-Present $seedPath)) { Remove-Item -LiteralPath $seedPath }
  if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }
  if ($folderCreated -and (Test-Path -LiteralPath $folder -PathType Container) -and
      @([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) {
    [IO.Directory]::Delete($folder, $false)
  }
  throw
}
$additional = @{
  secureBoot = $wantBoot; secureBootTemplate = $template
  nestedVirtualization = $nested; automaticCheckpoints = $false
  seedPath = [string]$seedPath
}
` + VmResultScript;

export async function provisionLinux(
  input: z.infer<typeof ProvisionLinuxArgsSchema>,
  ctx: Ctx,
) {
  const args = ProvisionLinuxArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    g,
    "",
    ctx.signal,
    provisionLinuxRequest(args, provisionNonce()),
  );
  const record = parseRow(
    LinuxVmCreatedRecord,
    oneEnvelope(raw, "provisionLinux"),
    "provisionLinux reply",
  );
  if (record.secureBoot !== (args.secureBoot === "off" ? "Off" : "On")) {
    throw new Error("provisionLinux: Secure Boot differs from the request");
  }
  if ((record.secureBootTemplate === null) !== (args.secureBoot === "off")) {
    throw new Error("provisionLinux: Secure Boot template differs");
  }
  if (record.nestedVirtualization !== args.nestedVirtualization) {
    throw new Error("provisionLinux: nested virtualization differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

/**
 * The IPv4 addresses the host's neighbour (ARP) table holds for the VM's MAC
 * addresses, each once. Only usable entries count (not Unreachable or
 * Incomplete), and link-local, loopback and zero addresses never do. The
 * table is listed whole with errors stopping, so a failed read is an error,
 * not "no address". The caller refuses more than one.
 */
export const FindNeighborAddress = String.raw`
function Format-Mac([string]$mac) {
  if (-not [regex]::IsMatch($mac, '^[0-9A-Fa-f]{12}$')) { return $null }
  $u = $mac.ToUpperInvariant()
  return [string]::Join('-', @(0, 2, 4, 6, 8, 10 | ForEach-Object { $u.Substring($_, 2) }))
}
function Find-NeighborAddress($vm) {
  $macs = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { Format-Mac ([string]$_.MacAddress) } |
    Where-Object { $_ -and -not (Test-SameText $_ '00-00-00-00-00-00') })
  if ($macs.Count -eq 0) { return @() }
  $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
  foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
    if (-not (Test-TextIn ([string]$n.LinkLayerAddress).ToUpperInvariant() $macs)) { continue }
    if (-not (Test-TextIn ([string]$n.State) @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent'))) { continue }
    $a = [string]$n.IPAddress
    if (-not [regex]::IsMatch($a, '^\d{1,3}(\.\d{1,3}){3}$') -or [regex]::IsMatch($a, '^(169\.254|127\.|0\.)')) { continue }
    [void]$seen.Add($a)
  }
  return @($seen)
}
`;

/**
 * waitReady's three replies. Each is closed, and their keys differ, so exactly
 * one can match: ready (a full VM record), a failed heartbeat (one of the
 * failure names only), or a timeout (which condition, and the last heartbeat
 * seen, which may be any bounded text or none).
 */
export const WaitReadyResponse = z.union([
  VmReadyRecord,
  z.object({
    failed: z.literal(true),
    heartbeat: z.enum(FAILED_HEARTBEATS),
  }).strict(),
  z.object({
    timeout: z.enum(["heartbeat", "ipv4", "tcp"]),
    heartbeat: RemoteText(64).nullable(),
  }).strict(),
  z.object({
    ambiguous: z.literal(true),
    heartbeat: RemoteText(64).nullable(),
  }).strict(),
]);

/**
 * Classify only exact Hyper-V heartbeat names, from the same lists the
 * waitReady script and its strict reply schema use.
 */
export function classifyHeartbeat(
  value: unknown,
): "ready" | "waiting" | "failed" {
  if ((READY_HEARTBEATS as readonly unknown[]).includes(value)) return "ready";
  if ((FAILED_HEARTBEATS as readonly unknown[]).includes(value)) {
    return "failed";
  }
  return "waiting";
}

export async function waitReady(
  input: z.infer<typeof WaitReadyArgsSchema>,
  ctx: Ctx,
) {
  const args = WaitReadyArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = {
    data: {
      ...args,
      readyHeartbeats: READY_HEARTBEATS,
      failedHeartbeats: FAILED_HEARTBEATS,
    },
    script: String.raw`
$ProgressPreference = 'SilentlyContinue'
` + FindNeighborAddress + RESOLVE_ONE_VM_FROM_DATA + String.raw`$vmId = $vm.Id
$timer = [Diagnostics.Stopwatch]::StartNew()
$condition = 'heartbeat'
while ($timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
  $vm = Get-VM -Id $vmId
  $heartbeat = [string]$vm.Heartbeat
  if (Test-TextIn $heartbeat $Data.failedHeartbeats) {
    @{ heartbeat = $heartbeat; failed = $true } | ConvertTo-Json -Compress
    return
  }
  if (Test-TextIn $heartbeat $Data.readyHeartbeats) {
    $condition = 'ipv4'
    $ip = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $_.IPAddresses } |
      Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^(169\.254|127\.|0\.)' } |
      Select-Object -First 1)
    $source = 'kvp'
    if (-not $ip.Count -and (Test-SameText $Data.addressFrom 'kvp-or-neighbor')) {
      $found = @(Find-NeighborAddress $vm)
      if ($found.Count -gt 1) { @{ ambiguous = $true; heartbeat = $heartbeat } | ConvertTo-Json -Compress; return }
      $ip = $found
      $source = 'neighbor'
    }
    if ($ip.Count) {
      $condition = 'tcp'
      if (-not $Data.tcpPort -or (Test-NetConnection -ComputerName $ip[0] -Port $Data.tcpPort -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        $diskPath = Get-VMHardDiskDrive -VM $vm | Select-Object -First 1 -ExpandProperty Path
        $parentPath = if ($diskPath) { (Get-VHD -Path $diskPath).ParentPath } else { $null }
        $additional = @{ ipv4 = $ip[0]; heartbeat = $heartbeat; elapsedMs = $timer.ElapsedMilliseconds }
        if (Test-SameText $source 'neighbor') { $additional.addressSource = 'neighbor' }
        break
      }
    }
  } else { $condition = 'heartbeat' }
  Start-Sleep -Seconds 2
}
if (-not $additional) { @{ timeout = $condition; heartbeat = $heartbeat } | ConvertTo-Json -Compress; return }
` + VmResultScript,
  };
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec + 15 },
    "",
    ctx.signal,
    request,
  );
  // Parsed whole, as one closed union of mutually exclusive replies, before
  // anything is classified or written.
  const result = parseRow(
    WaitReadyResponse,
    oneEnvelope(raw, "waitReady"),
    "waitReady reply",
  );
  if ("failed" in result) {
    throw new Error(`waitReady failed on heartbeat ${result.heartbeat}`);
  }
  if ("timeout" in result) {
    throw new Error(`waitReady timed out waiting for ${result.timeout}`);
  }
  if ("ambiguous" in result) {
    throw new Error(
      "waitReady refused: the host's neighbour table holds more than one " +
        "IPv4 address for this VM's MAC address",
    );
  }
  return await writeProvisionVm(g, args.vmName, result, ctx);
}

/** Prepare the PowerShell Direct request, carrying credentials only in data. */
export function guestExecRequest(input: unknown): StdinRequest {
  const args = GuestExecArgsSchema.parse(input);
  return {
    data: args,
    script: RESOLVE_ONE_VM_FROM_DATA +
      String
        .raw`$secure = [Net.NetworkCredential]::new('', [string]$Data.password).SecurePassword
$cred = [pscredential]::new($Data.user, $secure)
Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $Data.script, $secure -ScriptBlock {
  param([string]$text, [Security.SecureString]$secret)
  # The password's forms, as the host scrubs them (shapeExecRecord), are
  # removed from each output line BEFORE the cap, so the cap cannot cut a
  # form in half and leave its start. They are made here from the
  # SecureString, so the password is never a plain cmdlet argument.
  # Built with .NET and a foreach statement only: a cmdlet such as
  # Where-Object would show the forms to module logging as pipeline input.
  $plain = [Net.NetworkCredential]::new('', $secret).Password
  $forms = [Collections.Generic.List[string]]::new()
  foreach ($f in @(
      $plain,
      [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain)),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain)),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain + 'AdministratorPassword')),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain + 'Password')))) {
    if ($f.Length -gt 0) { $forms.Add($f) }
  }
  $status = 0
  $global:LASTEXITCODE = 0
  $limit = 524288
  $items = @()
  try {
    # No cmdlet and no function gets the raw output: an assignment collects
    # it (2>&1, so error records too) and a foreach statement walks it. A
    # pipeline into ForEach-Object would show each raw line to module
    # logging before the scrub. The whole output is in guest memory until
    # the script ends. A script that stops with a terminating error keeps
    # none of its output.
    $items = & ([scriptblock]::Create($text)) 2>&1
    if ($LASTEXITCODE) { $status = $LASTEXITCODE }
  } catch { $status = 1; $items = @() }
  $buffer = [Text.StringBuilder]::new()
  $truncated = $false
  foreach ($item in @($items)) {
    if ($item -is [Management.Automation.ErrorRecord]) { $status = 1 }
    # The scrub, with .NET only, BEFORE the cap.
    $line = [string]$item
    foreach ($f in $forms) { $line = $line.Replace($f, '[redacted]') }
    $remaining = $limit - $buffer.Length
    if ($line.Length + 1 -gt $remaining) { $truncated = $true }
    if ($remaining -gt 0) {
      $value = $line + [char]10
      [void]$buffer.Append($value, 0, [Math]::Min($remaining, $value.Length))
    }
  }
  # The cap keeps the head, never the tail, so only the end can hold a cut
  # form: after a cut, drop any tail that is the start of a form, of any
  # length (more than needed, never less).
  $output = $buffer.ToString()
  if ($truncated) {
    $changed = $true
    while ($changed) {
      $changed = $false
      foreach ($f in $forms) {
        for ($k = [Math]::Min($f.Length - 1, $output.Length); $k -ge 1; $k--) {
          if ($output.EndsWith($f.Substring(0, $k), [StringComparison]::Ordinal)) {
            $output = $output.Substring(0, $output.Length - $k)
            $changed = $true
            break
          }
        }
      }
    }
  }
  # A password can contain the replacement text, so a replacement can make
  # a form again: if any form remains, the whole output is dropped.
  foreach ($f in $forms) {
    if ($output.Contains($f)) { $output = ''; break }
  }
  @{ output = $output; exitStatus = $status; truncated = $truncated } | ConvertTo-Json -Compress
}
`,
  };
}

/** Every form of a password the scrub knows (the guest makes the same list). */
export function passwordForms(password: string): string[] {
  return [
    password,
    btoa(
      Array.from(
        new TextEncoder().encode(password),
        (byte) => String.fromCharCode(byte),
      ).join(""),
    ),
    encodeCommand(password),
    encodeUnattendPassword(password, "AdministratorPassword"),
    encodeUnattendPassword(password, "Password"),
  ].filter((f) => f.length > 0);
}

/**
 * Drop any tail of `text` that is the start of a form, of any length, until
 * none is left. Used after a cut: it drops more than needed, never less.
 */
export function dropTrailingPrefix(text: string, forms: string[]): string {
  let out = text;
  let changed = true;
  while (changed) {
    changed = false;
    for (const f of forms) {
      for (let k = Math.min(f.length - 1, out.length); k >= 1; k--) {
        if (out.endsWith(f.slice(0, k))) {
          out = out.slice(0, out.length - k);
          changed = true;
          break;
        }
      }
    }
  }
  return out;
}

/**
 * Prepare an exec record for storage: drop the output unless storeOutput is
 * set, and scrub every known form of the supplied password from it. The
 * guest already scrubbed before its cap; this repeats it, and after a cut
 * also drops a trailing start of a form, in case a guest did not.
 */
export function shapeExecRecord(
  record: { output?: string; truncated?: boolean },
  args: { password: string; storeOutput: boolean },
): void {
  if (!args.storeOutput) {
    delete record.output;
  }
  if (record.output === undefined) return;
  const forms = passwordForms(args.password);
  for (const value of forms) {
    record.output = record.output.replaceAll(value, "[redacted]");
  }
  if (record.truncated) {
    record.output = dropTrailingPrefix(record.output, forms);
  }
  // A password can contain "[redacted]", so a replacement can make a form
  // again: if any form remains, the whole output is dropped.
  if (forms.some((f) => record.output!.includes(f))) record.output = "";
}

export async function guestExec(
  input: z.infer<typeof GuestExecArgsSchema>,
  ctx: Ctx,
) {
  const args = GuestExecArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec },
    "",
    ctx.signal,
    guestExecRequest(args),
  );
  const reply = parseRow(
    ExecReply,
    oneEnvelope(raw, "guestExec"),
    "guestExec reply",
  );
  const record = ExecSchema.parse({ ...reply, vmName: args.vmName });
  shapeExecRecord(record, args);
  return [
    await ctx.writeResource(
      "exec",
      await resourceId(targetKey(g), "exec", args.vmName, crypto.randomUUID()),
      record,
    ),
  ];
}

/** Render the VM deletion command after validating the requested target. */
export function renderDeleteScript(input: unknown): string {
  const args = DeleteArgsSchema.parse(input);
  assertDeleteConfirmed(args.vmName, args.confirmName);
  // Disk removal reports per file. It used to run with -ErrorAction
  // SilentlyContinue while the method logged "disks removed" and threw the
  // result object away, so a disk that could not be deleted -- locked, in use,
  // on a disconnected volume -- was indistinguishable from one that was.
  return withHostWork(
    `# Everything before Remove-VM runs in one try. Each guard throws a fixed
# verdict, hyperv-delete:<code>, and the catch below passes only that code on
# (any other failure becomes pre-check-failed), so classifyRemote can tell the
# operator which guard fired. Before this, every refusal here reached the
# caller as "unclassified".
try {
${resolveOneVm(args.vmName)}
$allowForce = ${args.confirmForcePowerOff ? "$true" : "$false"}
$allowBase = ${args.allowBaseDisk ? "$true" : "$false"}
# The VM's own folder, read now: after Remove-VM only an empty
# "Virtual Machines" folder is left in it, and a new VM of the same name
# would be refused. It is removed at the end, only if it holds no file.
$vmFolder = [string]$vm.Path
$vmNameNow = [string]$vm.Name
$hostRoot = [string](Get-VMHost).VirtualMachinePath
${
      args.deleteDisks
        ? `${PathPresence}${VmDrivePaths}${FileIdentity}${FolderCase}${CasePath}${DiskChain}
# Disks are compared by file identity in every check below. A failure to read
# one is a refusal, never "not shared".
function Get-DiskIdentity([string]$p) {
  try { return Get-FileIdentity $p } catch { throw "hyperv-delete:disk-identity-unreadable" }
}
# Get-DiskChain with its fixed errors turned into this script's verdicts.
function Get-DeleteChain([string]$p) {
  try { return ,(Get-DiskChain $p) } catch {
    $why = [string]$_.Exception.Message
    if (Test-SameText $why 'disk chain too deep') { throw "hyperv-delete:disk-chain-too-deep" }
    if (Test-SameText $why 'disk chain is cyclic') { throw "hyperv-delete:disk-chain-cyclic" }
    if (Test-SameText $why 'file identity unreadable') { throw "hyperv-delete:disk-identity-unreadable" }
    throw "hyperv-delete:disk-chain-unreadable"
  }
}
# Get-VMHardDiskDrive reports the file the drive is CURRENTLY attached to.
# The moment a VM has a checkpoint, Hyper-V repoints that drive at an
# automatic differencing disk (.avhdx) and the base .vhdx -- the file holding
# the data anyone cares about -- becomes a read-only parent further up the
# chain. So on any checkpointed VM this list named the wrong files: the
# .avhdx, which Remove-VM was about to clean up anyway (reporting a false
# deletion failure for a file already gone), while the real disk was never in
# the set at all and would have survived, orphaned and unaccounted for, with
# the method still reporting success.
#
# Collect each attached disk AND every parent behind it, so the set is the
# storage this VM actually owns. Shared and self-duplicate checks below then
# apply to the whole chain, which is what stops a base disk another VM
# depends on from going with it.
#
# But a chain does not only lead to storage this VM owns. A differencing disk
# made from a golden image names that image as its parent, and when no other
# VM had the image attached, nothing here protected it: it joined the
# deletion set (seen live, 2026-12-06). So a parent counts as this VM's own
# only when Hyper-V made the child as a checkpoint disk (.avhdx) and it sits
# in the same folder. Any other parent is a base disk: the delete refuses,
# before anything is touched, unless allowBaseDisk was given.
function Normalise-Path([string]$p) {
  try { return [System.IO.Path]::GetFullPath($p) } catch { return $p }
}
function Test-OwnParent([string]$child, [string]$parent) {
  # Ordinal: a linguistic compare ignores characters such as a soft hyphen,
  # so another extension could pass as Hyper-V's own .avhdx.
  if (-not (Test-SameName ([System.IO.Path]::GetExtension($child)) '.avhdx')) { return $false }
  # The same folder by file identity, not by path text.
  $childDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $child))
  $parentDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $parent))
  return (Test-SameText (Get-DiskIdentity $childDir) (Get-DiskIdentity $parentDir))
}
$disks = @()
foreach ($attached in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | Select-Object -ExpandProperty Path)) {
  if (-not $attached) { continue }
  $chain = Get-DeleteChain $attached
  # Every own disk: not under a case-sensitive folder (one rule for paths).
  foreach ($link in $chain) {
    try { Assert-CaseInsensitivePath $link.path } catch {
      if (Test-SameText ([string]$_.Exception.Message) 'path is under a case-sensitive folder') { throw "hyperv-delete:disk-path-case-sensitive" }
      throw "hyperv-delete:case-sensitivity-unreadable"
    }
  }
  for ($i = 0; $i -lt $chain.Count; $i++) {
    # Judge each parent before it joins the set: a base disk never does.
    if ($i -gt 0 -and -not $allowBase -and -not (Test-OwnParent $chain[$i - 1].path $chain[$i].path)) {
      throw "hyperv-delete:base-disk-in-chain"
    }
    $disks += $chain[$i].path
  }
}
# NOT deduplicated here. The self-duplicate guard below exists to notice the
# same file attached twice, and collapsing the list first made that guard
# structurally incapable of ever firing -- it would have been reading a list
# with the duplicates already removed.
# A VHDX can be attached to more than one VM -- shared disks, differencing
# chains, or simply the same file added twice. Deleting this VM's disks would
# then destroy storage another machine is still using, and Remove-Item has no
# idea it is doing that. Collect every path attached to any OTHER VM and treat
# those as untouchable.
function Get-OtherDiskSet {
  # Normalise before comparing. Two spellings of one file -- a relative
  # segment, a trailing slash, different case on a case-insensitive volume --
  # are the same storage, and a plain string compare calls them different and
  # deletes one of them.
  $set = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
  # Attached paths are not the whole story. A differencing disk names a
  # PARENT, and that parent is storage another VM depends on just as directly
  # -- deleting it destroys the child. Walk each chain to its root, with a
  # depth bound so a corrupt or circular chain cannot spin here forever.
  # Each other VM's disks follow Get-VmDrivePaths, the rule Find-AttachedDisk
  # uses: current drives AND every checkpoint's drives, since a disk only a
  # checkpoint keeps is what that VM needs to restore it. Other VMs are
  # selected by ID, not name: Hyper-V allows two VMs with one name, and a
  # name compare would skip the second one's disks. Any enumeration error
  # throws (fail closed); nothing is skipped silently.
  $paths = @(foreach ($other in @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -ne $vm.Id })) {
    Get-VmDrivePaths $other
  })
  foreach ($p in $paths) {
    # A pass-through (physical) disk has no Path -- it is addressed by disk
    # number -- so there is no file to protect and nothing to walk. Skipping
    # it is correct; feeding $null to Get-VHD is a parameter-binding failure
    # that the fail-closed catch below would turn into a host-wide refusal to
    # delete ANY VM's disks, for a disk that was never a file.
    if (-not $p) { continue }
    # Get-DeleteChain fails CLOSED: a chain too long, cyclic or unreadable
    # refuses, because deleting from a set known to be incomplete is how a
    # base disk another VM depends on gets deleted.
    foreach ($link in (Get-DeleteChain $p)) { [void]$set.Add($link.id) }
  }
  # The unary comma is load-bearing. A bare return lets PowerShell ENUMERATE
  # the HashSet on the way out, so the caller receives null, a bare string, or
  # an array depending on how many items it held -- and Contains() on an
  # array is case-SENSITIVE, which silently undoes the normalisation this
  # function exists for. Wrapping in a single-element array suppresses that.
  return ,$set
}
$othersDisks = Get-OtherDiskSet
$shared = @($disks | Where-Object { $othersDisks.Contains((Get-DiskIdentity $_)) })
# The same file attached twice to THIS VM is the other half of the promise the
# README makes, and it was never implemented. Left undetected, the first pass
# deletes the file and the second reports a failure for a disk that is already
# gone -- after Remove-VM has run, so there is nothing left to abort into.
$selfSeen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
$selfDup = @()
foreach ($d in $disks) {
  $n = Get-DiskIdentity $d
  if (-not $selfSeen.Add($n)) { $selfDup += $n }
}
# No collapse is needed: the guard above refuses any file seen twice (by
# identity, so two spellings of one file too), so each disk is in the list
# once.
# Each disk's identity, read now: after Remove-VM a file Hyper-V cleaned up
# is gone and has no identity to read.
$diskIds = @($disks | ForEach-Object { Get-DiskIdentity $_ })
# Order matters: once Remove-VM has run, the attachment information this
# check depends on no longer exists, so a shared disk would be undetectable
# at exactly the moment it is about to be deleted. It also runs before the
# power-off, so a refused delete no longer cuts a running VM's power first.
if ($shared.Count -gt 0) {
  throw "hyperv-delete:shared-disk"
}
if ($selfDup.Count -gt 0) {
  throw "hyperv-delete:disk-attached-twice"
}`
        : "# Disks are staying: no chain is walked and no ownership judged. An\n# unreadable VHD chain must not block an operation that never asked to\n# touch a disk."
    }
$state = $vm.State.ToString()
# The acknowledgement is enforced HERE, not only before the call. Checking
# state in one SSH round trip and powering off in a later one leaves a window
# where a VM starts in between -- and the old script then cut its power
# regardless of what the caller had agreed to. The host makes this decision
# with the state it has at that instant.
if (-not (Test-SameText $state 'Off')) {
  if (-not $allowForce) {
    throw "hyperv-delete:vm-running-unconfirmed"
  }
  try { Stop-VM -VM $vm -TurnOff -Force } catch { throw "hyperv-delete:power-off-failed" }
}
} catch {
  $why = [string]$_.Exception.Message
  if ($why -match '^hyperv-delete:([a-z-]+)$') { throw $why }
  if ($why.StartsWith('expected exactly one VM', [StringComparison]::Ordinal)) { throw "hyperv-delete:vm-not-unique" }
  throw "hyperv-delete:pre-check-failed"
}
try { Remove-VM -VM $vm -Force } catch { throw "hyperv-delete:remove-vm-failed" }
$results = @()
${
      args.deleteDisks
        ? `# Re-check ownership immediately before each delete, not once up front. The
# earlier snapshot cannot be atomic -- another VM can attach a disk in the
# window -- so the window is made as small as this transport allows rather
# than pretended away. A disk that became shared since the snapshot is
# refused here and reported, not removed.
for ($i = 0; $i -lt $disks.Count; $i++) {
  $d = $disks[$i]
  $ok = $false
  # Per iteration, not once before the loop. A single snapshot ahead of the
  # loop is the same non-atomic check this was supposed to replace, just
  # slightly later -- and the window grows with every disk deleted.
  # Past the point of no return, this loop must never THROW. Get-OtherDiskSet
  # fails closed by design -- an unreadable differencing chain refuses rather
  # than guesses -- which is right BEFORE Remove-VM and catastrophic after it:
  # a transient Get-VHD failure on some unrelated VM's storage would abort the
  # whole script with the VM already gone and disks already deleted, returning
  # nothing but a generic transport error. The caller would not learn the VM
  # was destroyed, nor which disks went with it. So here a failed re-check
  # means "do not delete this one", recorded and reported, not "abandon
  # everything mid-way".
  # One read decides: absent (already gone, as Hyper-V's own cleanup leaves
  # automatic differencing disks), or present and then checked. Only a
  # present file that passes both checks reaches Remove-Item; there is no
  # second presence read that could let an unchecked file through.
  $blocked = $false
  $gone = $false
  try {
    if (-not (Test-Present $d)) {
      $gone = $true
    } else {
      # The file at this path NOW, not the one read before Remove-VM: if the
      # path leads to another file, or another VM uses it, it is not removed.
      $now = Get-DiskIdentity $d
      if (-not (Test-SameText $now $diskIds[$i])) { $blocked = $true }
      $current = Get-OtherDiskSet
      if ($current.Contains($now)) { $blocked = $true }
    }
  } catch {
    # Any failure in the checks: this disk is not removed (and this loop,
    # past the point of no return, does not throw).
    $blocked = $true
  }
  if ($blocked) {
    $ok = $false
  } elseif ($gone) {
    $ok = $true
  } else {
    try { Remove-Item -LiteralPath $d -Force -ErrorAction Stop; $ok = $true } catch { $ok = $false }
    # Verify absence rather than trusting the call: this can only turn a
    # claimed success into a failure, never the reverse.
    try { if (Test-Present $d) { $ok = $false } } catch { $ok = $false }
  }
  $results += [pscustomobject]@{ index = $i; removed = $ok }
}`
        : ""
    }
# The VM's folder, only when it is the VM's own (named like the VM, not the
# host's VM path), holds no file at any depth and no reparse point. Empty
# directories go one by one, deepest first, each with a non-recursive delete,
# so a file that appears meanwhile stops it. Past the point of no return:
# nothing here throws; the outcome is reported.
$folder = 'absent'
try { $folderThere = Test-Path -LiteralPath $vmFolder -PathType Container } catch { $folderThere = $false; $folder = 'remove-failed' }
if ($folderThere) {
  try {
    $full = [System.IO.Path]::GetFullPath($vmFolder).TrimEnd('\\')
    $rootFull = [System.IO.Path]::GetFullPath($hostRoot).TrimEnd('\\')
    # Not the VM's own when the host's VM path is this folder or lies below it.
    $rootInside = (Test-SameName $full $rootFull) -or
      $rootFull.StartsWith($full + '\\', [StringComparison]::OrdinalIgnoreCase)
    # Not when the folder or any folder above it is a reparse point: the
    # enumeration below would follow it to another place.
    $linked = $false
    for ($cur = $full; $cur; $cur = [System.IO.Path]::GetDirectoryName($cur)) {
      if ((Get-Item -LiteralPath $cur -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { $linked = $true }
    }
    if (-not (Test-SameName ([System.IO.Path]::GetFileName($full)) $vmNameNow) -or $rootInside -or $linked) {
      $folder = 'kept-not-own'
    } else {
      $entries = @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction Stop)
      if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
        $folder = 'kept-not-own'
      } elseif (@($entries | Where-Object { -not $_.PSIsContainer }).Count -gt 0) {
        $folder = 'kept-files'
      } else {
        $dirs = @($entries | ForEach-Object { $_.FullName } | Sort-Object -Property Length -Descending)
        foreach ($d in $dirs) { [IO.Directory]::Delete($d, $false) }
        [IO.Directory]::Delete($full, $false)
        $folder = 'removed'
      }
    }
  } catch { $folder = 'remove-failed' }
}
[pscustomobject]@{ diskCount = ${
      args.deleteDisks ? "$disks.Count" : "0"
    }; results = @($results); folder = $folder } | ConvertTo-Json -Depth 4 -Compress`
      .trim(),
  );
}

export async function deleteVm(
  args: z.infer<typeof DeleteArgsSchema>,
  ctx: Ctx,
) {
  assertDeleteConfirmed(args.vmName, args.confirmName);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);

  // A courtesy pre-check: it fails fast with a clear message before anything
  // is touched. It is NOT the guard -- a VM can start between this call and
  // the delete script, so the binding refusal lives inside that script, on
  // the host, using the state it sees at the moment it acts.
  if (before !== "Off" && !args.confirmForcePowerOff) {
    throw new Error(
      `${args.vmName} is ${
        safeState(before)
      }. Deleting it cuts power with no graceful ` +
        `shutdown, risking the guest filesystem. Stop it first, or pass ` +
        `confirmForcePowerOff to accept that.`,
    );
  }

  // Over stdin, through the fixed launcher: with deleteDisks the script is
  // far longer than the Windows command line accepts. It carries no secrets,
  // so the request has no data.
  const ps = renderDeleteScript(args);
  const envelope = parseRow(
    DiskDeleteEnvelope,
    oneEnvelope(
      await runPowerShell(g, "", ctx.signal, { script: ps, data: {} }),
      "disk deletion",
    ),
    "disk deletion envelope",
  );

  // The disk results are reconciled FIRST, so no message below can claim an
  // accounting the reply does not support. diskProblem is the first thing
  // wrong with them, or null.
  let diskProblem: string | null = null;
  const results = envelope.results;
  if (
    !args.deleteDisks &&
    (envelope.diskCount !== 0 || envelope.results.length !== 0)
  ) {
    // Disks were not to be touched: a reply that reports disks contradicts
    // the request and is not trusted.
    diskProblem = "the host reported disk results for a delete that keeps " +
      "disks; check the VM's disks";
  } else if (args.deleteDisks) {
    // Reconcile before judging. Fewer results than disks means the loop did
    // not finish, and an all-`removed` list of the wrong length is not proof.
    // Count alone is not coverage: three results for three disks can still be
    // indices 0, 0, 1, leaving disk 2 unaccounted for while the totals agree.
    // Require exactly one result per index over 0..diskCount-1.
    const seen = new Set(results.map((r) => r.index));
    const covered = seen.size === envelope.diskCount &&
      results.length === envelope.diskCount &&
      [...Array(envelope.diskCount).keys()].every((i) => seen.has(i));
    if (!covered) {
      diskProblem = "disk removal is unaccounted for: the host reported " +
        `${envelope.diskCount} disk(s) and returned ${results.length} ` +
        `result(s) covering ${seen.size} distinct position(s)`;
    }
  }

  // Read back rather than trust the cmdlet -- but do not let the READ-BACK's
  // own failure erase what the envelope above already proved. It is a
  // separate SSH round trip and can fail on its own (a transport blip, a
  // timeout); both failures are kept in the message.
  let after: string | null;
  try {
    after = await vmState(g, args.vmName, ctx.signal);
  } catch (e) {
    const why = e instanceof Error ? e.message : "unknown error";
    throw new Error(
      diskProblem !== null
        ? `${args.vmName}: the host reported the delete, but ${diskProblem}; ` +
          `and the confirming read failed: ${why}.`
        : `${args.vmName} WAS deleted and its disks were accounted for ` +
          `(${results.filter((r) => r.removed).length}/` +
          `${envelope.diskCount} removed), but the confirming read failed: ` +
          `${why}. No further action is needed for the VM itself.`,
    );
  }
  if (after !== null) {
    throw new Error(
      `delete did not take: ${args.vmName} still present (${safeState(after)})`,
    );
  }
  if (diskProblem !== null) {
    throw new Error(`${args.vmName} was deleted, but ${diskProblem}`);
  }
  if (args.deleteDisks) {
    const failed = results.filter((r) => !r.removed).length;
    if (failed > 0) {
      // Positions, never paths: a disk path names a volume layout and often
      // the VM, and this message reaches logs and resources.
      throw new Error(
        `${args.vmName} was deleted, but ${failed} of ${results.length} ` +
          `disk(s) could not be removed and are still on disk ` +
          `(positions: ${
            results.filter((r) => !r.removed).map((r) => r.index).join(", ")
          })`,
      );
    }
    ctx.logger.info(
      `${args.vmName}: deleted, ${results.length} disk(s) removed and verified absent`,
    );
  } else {
    ctx.logger.info(`${args.vmName}: deleted (disks left in place)`);
  }
  // The folder is tidy-up after a delete that succeeded: its outcome is a
  // log line, never an error.
  if (envelope.folder === "removed") {
    ctx.logger.info(`${args.vmName}: its empty VM folder was removed`);
  } else if (envelope.folder === "remove-failed") {
    ctx.logger.warning(
      `${args.vmName}: its VM folder could not be removed; createVm and ` +
        "provisionLinux refuse this name until the folder is gone",
    );
  } else if (envelope.folder === "kept-files") {
    ctx.logger.info(
      `${args.vmName}: its VM folder still holds files (disks left in ` +
        "place, or other files) and was kept",
    );
  }
  return [];
}

/**
 * WHY CALLER-SUPPLIED NAMES STAY IN ERRORS AND LOGS -- a deliberate decision,
 * recorded here so it is reviewable rather than assumed.
 *
 * Messages like `no VM named <your-vm-name>` name infrastructure, and this model is
 * emphatic elsewhere about not doing that. The distinction is where the string
 * came from. Remote OUTPUT is screened hard: stderr is classified to a fixed
 * verdict, malformed stdout is reported as a byte count, and parse failures
 * name the field rather than the value -- because none of that was chosen by
 * the caller and all of it can carry things nobody asked for.
 *
 * A `vmName` is different. The caller typed it. It is already in the workflow
 * definition that invoked the method, and -- per the retention trade-off the
 * README states plainly -- it is already stored as a resource field, as a tag,
 * and in readable form inside the resource ID itself. Redacting it from the
 * error while writing it to the record beside that error protects nothing; it
 * only makes a destructive method impossible to diagnose. "delete refused"
 * without saying which machine is worse than useless when a workflow passes
 * the wrong input, which is precisely the failure the confirmation guards
 * exist to catch.
 *
 * The honest description is that this model treats caller-supplied names as
 * the operator's own data, and remote output as untrusted. Anyone unwilling to
 * accept the first half should not accept the resource records either, and
 * that is the operator-decision the README already asks them to make.
 */

const ThumbnailArgs = VmNameArgs.extend({
  width: z.number().int().min(80).max(1024).default(640),
  height: z.number().int().min(60).max(768).default(480),
});

const PNG_LIMIT = 2 * 1024 * 1024;
const ThumbnailReply = z.object({
  width: z.number().int().min(80).max(1024),
  height: z.number().int().min(60).max(768),
  pngBase64: z.string().max(4 * Math.ceil(PNG_LIMIT / 3)).refine((value) => {
    if (
      value.length > 4 * Math.ceil(PNG_LIMIT / 3) ||
      !z.base64().safeParse(value).success
    ) return false;
    const bytes = atob(value);
    return bytes.length <= PNG_LIMIT &&
      bytes.startsWith(String.fromCharCode(137, 80, 78, 71, 13, 10, 26, 10));
  }),
}).strict();

const ThumbnailScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Running')) { throw 'VM must be running' }
$ns = 'root\virtualization\v2'
$service = @(Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService)
# The realised settings use the VM ID. Checkpoint settings have their own IDs.
$settings = @(Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemSettingData -Filter "InstanceID='Microsoft:$($vm.Id)'")
if ($service.Count -ne 1 -or $settings.Count -ne 1) { throw 'expected one service and one VM configuration' }
$w = [int]$Data.width
$h = [int]$Data.height
$result = Invoke-CimMethod -InputObject $service[0] -MethodName GetVirtualSystemThumbnailImage -Arguments @{
  TargetSystem=$settings[0]; WidthPixels=[uint16]$w; HeightPixels=[uint16]$h
}
if ($null -eq $result.ReturnValue -or $result.ReturnValue -ne 0) { throw 'thumbnail failed' }
[byte[]]$rgb = $result.ImageData
if ($rgb.Length -ne (2 * $w * $h)) { throw 'unexpected thumbnail length' }
Add-Type -AssemblyName System.Drawing
$format = [Drawing.Imaging.PixelFormat]::Format16bppRgb565
$bitmap = [Drawing.Bitmap]::new($w, $h, $format)
try {
  $rect = [Drawing.Rectangle]::new(0, 0, $w, $h)
  $bits = $bitmap.LockBits($rect, [Drawing.Imaging.ImageLockMode]::WriteOnly, $format)
  try {
    # GDI+ pads odd-width rows to a four-byte boundary.
    for ($y = 0; $y -lt $h; $y++) {
      $row = [IntPtr]::Add($bits.Scan0, $y * $bits.Stride)
      [Runtime.InteropServices.Marshal]::Copy($rgb, $y * $w * 2, $row, $w * 2)
    }
  } finally { $bitmap.UnlockBits($bits) }
  $png = [IO.MemoryStream]::new()
  try {
    $bitmap.Save($png, [Drawing.Imaging.ImageFormat]::Png)
    if ($png.Length -gt 2097152) { throw 'thumbnail too large' }
    [pscustomobject]@{ width=$w; height=$h; pngBase64=[Convert]::ToBase64String($png.ToArray()) } | ConvertTo-Json -Compress
  } finally { $png.Dispose() }
} finally { $bitmap.Dispose() }
`;

async function consoleThumbnail(input: unknown, ctx: Ctx) {
  const args = ThumbnailArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, {
    script: ThumbnailScript,
    data: args,
  });
  const reply = parseRow(
    ThumbnailReply,
    oneEnvelope(raw, "consoleThumbnail"),
    "consoleThumbnail",
  );
  if (reply.width !== args.width || reply.height !== args.height) {
    throw new Error("consoleThumbnail returned unexpected dimensions");
  }
  return [
    await ctx.writeResource(
      "consoleThumbnail",
      await resourceId(targetKey(g), "console-thumbnail", args.vmName),
      { vmName: args.vmName, ...reply, takenAt: new Date().toISOString() },
    ),
  ];
}

const IsoPath = WindowsPath.refine((path) => /\.iso$/i.test(path));
const IsoHash = z.string().regex(/^[0-9a-f]{64}$/);
const IsoTarget = z.object({
  vmName: SafeName,
  confirmName: SafeName.describe("Repeat vmName exactly, including case."),
});
const DetachIsoArgs = IsoTarget.refine((v) => v.vmName === v.confirmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});
const AttachIsoArgs = IsoTarget.extend({
  timeoutSec: z.number().int().min(60).max(3600).default(1800),
  isoPath: IsoPath.describe("Existing ISO under the host VirtualMachinePath."),
  isoSha256: IsoHash.describe("Expected SHA-256 in lower-case hexadecimal."),
  bootFirst: z.boolean().default(false),
}).refine((v) => v.vmName === v.confirmName, {
  message: "confirmName must match vmName exactly",
  path: ["confirmName"],
});

const IsoVm = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }
$dvds = @(Get-VMDvdDrive -VM $vm)
function Test-FirstDevice($drive) {
  $first = @((Get-VMFirmware -VM $vm).BootOrder)[0]
  return ($null -ne $first.Device -and $drive.Id -and (Test-SameName ([string]$first.Device.Id) ([string]$drive.Id)))
}
`;

const IsoRead = IsoVm + String.raw`
if ($dvds.Count -gt 1) { throw 'expected exactly one DVD drive' }
$firstBoot = $false
$driveId = ''
$mediaPath = ''
if ($dvds.Count -eq 1) {
  $driveId = [string]$dvds[0].Id
  if (-not $driveId) { throw 'DVD read-back differs' }
  $mediaPath = [string]$dvds[0].Path
  if (Test-SameText $vm.Generation.ToString() '1') {
    $firstBoot = Test-SameName ([string](Get-VMBios -VM $vm).StartupOrder[0]) 'CD'
  } else { $firstBoot = Test-FirstDevice $dvds[0] }
}
[pscustomobject]@{
  vmId = [string]$vm.Id
  driveId = $driveId
  path = $mediaPath
  firstBoot = $firstBoot
} | ConvertTo-Json -Compress
`;

const IsoPinned = IsoVm + String.raw`
if (-not (Test-SameName ([string]$vm.Id) $Data.vmId)) { throw 'VM name differs' }
`;

const VerifyIso = IsoPinned + PathPresence + FileIdentity + FolderCase +
  CasePath + String.raw`
if (-not (Test-SameText $vm.Generation.ToString() '2')) { throw 'ISO requires Generation 2' }
if ($dvds.Count -gt 1) { throw 'VM already has a DVD drive' }
$path = [IO.Path]::GetFullPath($Data.isoPath)
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'ISO file missing' }
$root = [IO.Path]::GetFullPath((Get-VMHost).VirtualMachinePath).TrimEnd('\')
$inside = $false
for ($cur = $path; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {
  if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ISO path has a reparse point' }
  if (Test-SameName ($cur.TrimEnd('\')) $root) { $inside = $true }
}
if (-not $inside) { throw 'ISO outside VirtualMachinePath' }
Assert-CaseInsensitivePath $path
$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
if (-not (Test-SameName $hash $Data.isoSha256)) { throw 'ISO hash mismatch' }
# Hashing can take time. Check the same VM again before adding the drive.
$vm = Get-VM -Id $vm.Id
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
if (-not (Test-SameText $vm.Name $Data.vmName)) { throw 'VM name differs' }
$dvds = @(Get-VMDvdDrive -VM $vm)
if ($dvds.Count -gt 0) {
  if ($dvds.Count -ne 1 -or -not (Test-SameName $dvds[0].Path $path)) { throw 'VM already has a DVD drive' }
  $firstBoot = Test-FirstDevice $dvds[0]
  if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }
  [pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress
  return
}
`;

const AttachIsoScript = withHostWork(
  VerifyIso + String.raw`
if ($Data.bootFirst -and @(Get-VMHardDiskDrive -VM $vm).Count -eq 0) { throw 'no hard disk for boot' }
$order = @((Get-VMFirmware -VM $vm).BootOrder)
$dvd = $null
try {
  $dvd = Add-VMDvdDrive -VM $vm -Path $path -PassThru
  if ($Data.bootFirst) { Set-VMFirmware -VM $vm -FirstBootDevice $dvd }
  $after = @(Get-VMDvdDrive -VM $vm)
  if ($after.Count -ne 1 -or -not (Test-SameName $after[0].Path $path)) { throw 'DVD read-back differs' }
  $firstBoot = Test-FirstDevice $after[0]
  if ($Data.bootFirst -and -not $firstBoot) { throw 'boot order read-back differs' }
  [pscustomobject]@{ firstBoot = $firstBoot } | ConvertTo-Json -Compress
} catch {
  try {
    if ($null -eq $dvd) {
      # Add can fail after creating a drive. Do not remove an unidentified drive.
      if (@(Get-VMDvdDrive -VM $vm).Count -ne 0) { throw 'DVD read-back differs' }
    } else {
      try { Remove-VMDvdDrive -VMDvdDrive $dvd -Confirm:$false }
      finally { Set-VMFirmware -VM $vm -BootOrder $order }
    }
  } catch { throw 'ISO rollback failed drive or boot order may have changed' }
  throw
}
`,
);

const DetachIsoScript = IsoPinned + String.raw`
if ($dvds.Count -eq 0) {
  [pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress
  return
}
if ($dvds.Count -ne 1) { throw 'expected exactly one DVD drive' }
if (-not (Test-SameName ([string]$dvds[0].Id) $Data.driveId)) { throw 'DVD read-back differs' }
$legacy = Test-SameText $vm.Generation.ToString() '1'
if ($legacy) {
  $order = @((Get-VMBios -VM $vm).StartupOrder)
  $firstBoot = Test-SameName ([string]$order[0]) 'CD'
} else {
  $firstBoot = Test-FirstDevice $dvds[0]
}
if ($firstBoot) {
  $disks = @(Get-VMHardDiskDrive -VM $vm)
  if ($disks.Count -eq 0) { throw 'no hard disk for boot' }
  if ($legacy) {
    $rest = @($order | Where-Object { -not (Test-SameName ([string]$_) 'IDE') })
    Set-VMBios -VM $vm -StartupOrder (@('IDE') + $rest)
    if (-not (Test-SameName ([string](Get-VMBios -VM $vm).StartupOrder[0]) 'IDE')) { throw 'boot order read-back differs' }
  } else {
    $bootDisk = $disks[0]
    :chooseDisk foreach ($entry in (Get-VMFirmware -VM $vm).BootOrder) {
      foreach ($disk in $disks) {
        if ($entry.Device -and $disk.Id -and (Test-SameName ([string]$entry.Device.Id) ([string]$disk.Id))) {
          $bootDisk = $disk
          break chooseDisk
        }
      }
    }
    Set-VMFirmware -VM $vm -FirstBootDevice $bootDisk
    if (-not (Test-FirstDevice $bootDisk)) { throw 'boot order read-back differs' }
  }
}
Remove-VMDvdDrive -VMDvdDrive $dvds[0] -Confirm:$false
if (@(Get-VMDvdDrive -VM $vm).Count -ne 0) { throw 'DVD read-back differs' }
[pscustomobject]@{ firstBoot = $false } | ConvertTo-Json -Compress
`;

async function changeIso(input: unknown, ctx: Ctx, attach: boolean) {
  const iso = attach ? AttachIsoArgs.parse(input) : null;
  const args = iso ?? DetachIsoArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const what = attach ? "attachIso" : "detachIso";
  const host = iso ? { ...g, timeoutSec: iso.timeoutSec } : g;
  async function observe() {
    const raw = await runPowerShell(g, "", ctx.signal, {
      script: IsoRead,
      data: { vmName: args.vmName },
    });
    return parseRow(
      z.object({
        vmId: z.string().min(1),
        driveId: z.string(),
        path: z.string(),
        firstBoot: z.boolean(),
      }).strict(),
      oneEnvelope(raw, what),
      what,
    );
  }
  const before = await observe();
  async function execute(script: string) {
    const raw = await runPowerShell(host, "", ctx.signal, {
      script,
      data: { ...args, vmId: before.vmId, driveId: before.driveId },
    });
    const { firstBoot } = parseRow(
      z.object({ firstBoot: z.boolean() }).strict(),
      oneEnvelope(raw, what),
      what,
    );
    if (iso ? iso.bootFirst && !firstBoot : firstBoot) {
      throw new Error("boot order read-back differs");
    }
    return firstBoot;
  }
  let firstBoot: boolean;
  try {
    firstBoot = await execute(attach ? AttachIsoScript : DetachIsoScript);
  } catch (error) {
    const reason = error instanceof Error ? error.message : "ISO change failed";
    const after = ctx.signal.aborted
      ? undefined
      : await observe().catch(() => undefined);
    const sameVm = after && after.vmId === before.vmId;
    const rollback = reason.includes("iso-rollback-failed");
    let recovered: boolean | undefined;
    if (sameVm && !rollback) {
      if (iso && after.driveId) {
        recovered = await execute(
          withHostWork(VerifyIso + "throw 'DVD read-back differs'"),
        ).catch(() => undefined);
      } else if (!iso && !after.driveId && !after.path && !after.firstBoot) {
        recovered = false;
      }
    }
    if (recovered === undefined) {
      const state = !rollback && sameVm && after.driveId === before.driveId &&
          after.path === before.path && after.firstBoot === before.firstBoot
        ? "unchanged at read-back"
        : "unknown";
      throw new Error(reason + "; DVD state " + state);
    }
    firstBoot = recovered;
  }
  return [
    await ctx.writeResource(
      "dvdDrive",
      await resourceId(targetKey(g), "dvd-drive", args.vmName),
      {
        vmName: args.vmName,
        isoPath: iso?.isoPath ?? null,
        isoSha256: iso?.isoSha256 ?? null,
        firstBoot,
      },
    ),
  ];
}

/** The methods of this area. @jpisgeek/hyperv/vm and @jpisgeek/hyperv share them. */
export const VM_METHODS = {
  createVm: {
    description:
      "Create a stopped Generation 2 VM from a prepared disk image, with no guest setup. Secure Boot is on; for a Linux image set secureBootTemplate. For a configured Windows guest use provisionWindows. For a differencing child, leave disks in place when deleting the VM, then remove only its child with deleteDisk.",
    arguments: CreateBareVmArgsSchema,
    execute: logged("createVm", createVm),
  },
  provisionWindows: {
    description:
      "Create, boot and configure a Windows guest in one run. Setup uses a random one-time administrator password, rotated to adminPassword and proven rejected before success; adminPassword is never written to a guest file or passed to a cmdlet in plain text. A failure before the rotation is verified removes the VM and its disk; if that cleanup fails, the one-time password may still work on that disk, so the disk must be deleted.",
    arguments: ProvisionWindowsArgsSchema,
    execute: logged("provisionWindows", provisionWindows),
  },
  provisionLinux: {
    description:
      "Create a stopped Generation 2 VM from a Linux disk image, with a cloud-init NoCloud seed disk (seed.vhdx, FAT32, label CIDATA) that holds the host name, one user with SSH public keys and no password, and optional packages. secureBoot is required: on uses the MicrosoftUEFICertificateAuthority template, off turns Secure Boot off for this VM. nestedVirtualization exposes the processor's virtualization extensions. Memory is static and automatic checkpoints are off. A failure removes the VM, its system disk and its seed disk. With diskMode copy (the default; the base image must have no parent), delete with deleteDisks removes both disks; with differencing, see the diskMode argument.",
    arguments: ProvisionLinuxArgsSchema,
    execute: logged("provisionLinux", provisionLinux),
  },
  waitReady: {
    description: "Wait for heartbeat, IPv4, and the optional TCP port. " +
      "addressFrom kvp-or-neighbor also reads the host's neighbour table " +
      "by MAC address when the guest reports no address.",
    arguments: WaitReadyArgsSchema,
    execute: logged("waitReady", waitReady),
  },
  consoleThumbnail: {
    description:
      "Capture a running VM's console as a base64 PNG of at most 2 MiB. The screen may show secrets.",
    arguments: ThumbnailArgs,
    execute: logged("consoleThumbnail", consoleThumbnail),
  },
  guestExec: {
    description: "Execute a PowerShell script inside the VM. Output is " +
      "stored only when storeOutput is set.",
    arguments: GuestExecArgsSchema,
    execute: logged("guestExec", guestExec),
  },
  setProcessor: {
    description:
      "Change the CPU count (1 to 64), nested virtualization, or both on an Off VM. Enabling nesting requires static memory and no checkpoints. It sets the automatic stop action to ShutDown.",
    arguments: SetProcessorArgs,
    execute: logged("setProcessor", setProcessor),
  },
  setMemory: {
    description:
      "Set static startup memory (1 to 256 GiB) on an Off VM. Refuse a VM that uses dynamic memory.",
    arguments: SetMemoryArgs,
    execute: logged("setMemory", setMemory),
  },
  setNetworkAdapter: {
    description:
      "Set MAC address spoofing on one adapter by MAC address, even while the VM runs. Read the setting back. Spoofing removes a network protection: enable it only for a trusted guest that needs it, for example one that runs its own VMs on the same network.",
    arguments: SetNetworkAdapterArgs,
    execute: logged("setNetworkAdapter", setNetworkAdapter),
  },
  resizeDisk: {
    description:
      "Grow a fixed or dynamic VHDX on an Off VM without checkpoints. The guest partition and file system do not grow here. On most Linux cloud images, cloud-init runs growpart on the next boot.",
    arguments: ResizeDiskArgs,
    execute: logged("resizeDisk", resizeDisk),
  },
  attachIso: {
    description:
      "Verify an ISO and add a DVD drive to a stopped Generation 2 VM without a DVD drive. Optionally boot from it first.",
    arguments: AttachIsoArgs,
    execute: logged("attachIso", (input, ctx) => changeIso(input, ctx, true)),
  },
  detachIso: {
    description:
      "Remove the only DVD drive from a stopped VM. If it boots first, move the first hard disk ahead of it.",
    arguments: DetachIsoArgs,
    execute: logged("detachIso", (input, ctx) => changeIso(input, ctx, false)),
  },
  start: {
    description: "Start a VM. No-op if already running; verifies by " +
      "reading the state back rather than trusting the cmdlet's exit.",
    arguments: VmNameArgs,
    execute: logged("start", start),
  },
  stop: {
    description: "Stop a VM. Graceful by default, which needs the guest's " +
      "Shutdown integration service responding. force cuts power instead " +
      "and risks the guest filesystem; it warns when used.",
    arguments: StopArgsSchema,
    execute: logged("stop", stop),
  },
  checkpoint: {
    description: "Take a checkpoint. Verifies the checkpoint actually " +
      "appeared afterwards -- a zero exit is not proof it exists.",
    arguments: CheckpointArgsSchema,
    execute: logged("checkpoint", checkpoint),
  },
  restoreCheckpoint: {
    description: "Roll a VM back to a checkpoint. DESTRUCTIVE: everything " +
      "since that checkpoint is discarded, silently and with no undo, so " +
      "confirmDiscardSince must repeat the checkpoint name.",
    arguments: RestoreArgsSchema,
    execute: logged("restoreCheckpoint", restoreCheckpoint),
  },
  removeCheckpoint: {
    description: "Delete a checkpoint, merging its differencing disk. " +
      "Does not change the running state of the VM.",
    arguments: RemoveCheckpointArgsSchema,
    execute: logged("removeCheckpoint", removeCheckpoint),
  },
  delete: {
    description: "Delete a VM. DESTRUCTIVE: confirmName must exactly " +
      "equal vmName. Disks are LEFT IN PLACE unless deleteDisks is set, " +
      "matching Hyper-V's default. With deleteDisks, a base image behind a " +
      "differencing disk makes it refuse (base-disk-in-chain) unless " +
      "allowBaseDisk is set. For a differencing VM, leave disks in place " +
      "and use deleteDisk on its child. Afterwards it removes the VM's own " +
      "folder (named like the VM) when that folder holds no file, so the " +
      "name can be used again.",
    arguments: DeleteArgsSchema,
    execute: logged("delete", deleteVm),
  },
};

/** The records the methods of this area write. */
export const VM_RESOURCES = {
  dvdDrive: {
    description:
      "Verified DVD drive state after attaching or detaching an ISO.",
    schema: z.object({
      vmName: SafeName,
      isoPath: IsoPath.nullable(),
      isoSha256: IsoHash.nullable(),
      firstBoot: z.boolean(),
    }).strict(),
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  networkAdapter: {
    description: "Verified MAC address spoofing setting for one VM adapter.",
    schema: NetworkAdapterRecord,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  diskResize: {
    description: "Verified disk sizes before and after growth.",
    schema: DiskResizeRecord,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  exec: {
    description: "PowerShell Direct status, and output only when " +
      "storeOutput is set. Kept for seven days.",
    schema: ExecSchema,
    lifetime: "7d" as const,
    garbageCollection: 10,
  },
  consoleThumbnail: {
    description: "The guest screen at capture time. Kept for seven days.",
    schema: ThumbnailReply.extend({
      vmName: SafeName,
      takenAt: z.iso.datetime(),
    }),
    lifetime: "7d" as const,
    garbageCollection: 10,
  },
  checkpoint: {
    description: "One record per checkpoint. createdAt is normalised to " +
      "ISO-8601 from the /Date(ms)/ form PowerShell emits.",
    schema: CheckpointSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  vm: VM_RESOURCE,
};

/** Methods of this area that change the host or a guest. */
export const VM_MUTATING_METHODS = [
  "createVm",
  "provisionWindows",
  "provisionLinux",
  "guestExec",
  "setProcessor",
  "setMemory",
  "setNetworkAdapter",
  "resizeDisk",
  "attachIso",
  "detachIso",
  "start",
  "stop",
  "checkpoint",
  "restoreCheckpoint",
  "removeCheckpoint",
  "delete",
] as const;

/**
 * @jpisgeek/hyperv/vm: Hyper-V virtual machines: create, start, stop, processor and memory, checkpoints, delete, readiness and guest commands.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/vm",
  version: "2026.12.26.2",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(VM_MUTATING_METHODS),
  upgrades: [],
  resources: VM_RESOURCES,
  methods: VM_METHODS,
};
