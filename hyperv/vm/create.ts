import { z } from "npm:zod@4";
import { withHostWork } from "../_lib/host_state.ts";
import { oneEnvelope, parseRow } from "../_lib/parse.ts";
import {
  CasePath,
  FileIdentity,
  FolderCase,
  PathPresence,
} from "../_lib/ps.ts";
import {
  VmCreatedRecord,
  VmNameArgs,
  VmResultScript,
  writeProvisionVm,
} from "../_lib/records.ts";
import {
  AdminPassword,
  AuthorizedKeys,
  hasControlChar,
  psQuote,
  PsText,
  SafeName,
  sameName,
  VhdxPath,
  WindowsPath,
} from "../_lib/text.ts";
import type { Ctx, StdinRequest } from "../_lib/transport.ts";
import { GlobalArgsSchema, runPowerShell } from "../_lib/transport.ts";
import { encodeUnattendPassword } from "./shared.ts";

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
if (-not (Test-Present $kvp)) { New-Item -Path $kvp | Out-Null }
Set-ItemProperty -LiteralPath $kvp -Name '${KVP_NONCE_NAME}' -Value '${nonce}'
`;
  const done = nonce === undefined
    ? ""
    : `[IO.File]::WriteAllText((Join-Path $env:WINDIR 'Setup\\Scripts\\${DONE_MARKER}'), '${nonce}', (New-Object System.Text.UTF8Encoding($false)))
`;
  const ssh = enableSsh
    ? `$branch = 'preinstalled'
if (-not (Get-Service -ErrorAction Stop | Where-Object { [string]::Equals($_.Name, 'sshd', [StringComparison]::OrdinalIgnoreCase) })) {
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
if (Test-Present $config) { Remove-Item -LiteralPath $config -Force }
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
if (-not (Get-NetFirewallRule -ErrorAction Stop | Where-Object { [string]::Equals($_.Name, 'Swamp-OpenSSH-Server', [StringComparison]::OrdinalIgnoreCase) })) {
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
${PathPresence}${signal}${ssh}Remove-Item -LiteralPath (Join-Path $env:WINDIR 'Panther\\unattend.xml') -Force
${done}Remove-Item -LiteralPath $PSCommandPath -Force
`;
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

const RemoveNewFolder = String.raw`
function Remove-NewFolder {
  if (Test-Present $folder) {
    $rootItem = Get-Item -LiteralPath $folder -Force -ErrorAction Stop
    if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'leftover' }
    $dirs = @(Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction Stop | ForEach-Object {
      if (-not $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'leftover' }
      $_.FullName
    } | Sort-Object -Property Length -Descending)
    foreach ($d in $dirs) { [IO.Directory]::Delete($d, $false) }
    [IO.Directory]::Delete($folder, $false)
  }
  if ((Test-Present $diskPath) -or (Test-Present $folder)) { throw 'leftover' }
}
`;

/**
 * Create the VM and its disk, writing any first-boot files into the disk.
 * On failure it removes what it created and rethrows.
 */
const CreateVmScript = PathPresence + PsText + FileIdentity + FolderCase +
  CasePath + RemoveNewFolder + String.raw`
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
  $created = $true
  if (Test-SameText $Data.diskMode 'differencing') {
    New-VHD -Path $diskPath -ParentPath $Data.baseImage -Differencing | Out-Null
    $parentPath = (Get-VHD -Path $diskPath).ParentPath
    if (-not $parentPath) { throw 'disk chain unreadable' }
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
    $copyParent = (Get-VHD -Path $diskPath).ParentPath
    if ($copyParent -isnot [string] -or $copyParent) { throw 'copied system disk has a parent disk' }
  }
  if ($null -ne $Data.unattend) {
    try {
      $mounted = Mount-VHD -Path $diskPath -PassThru
      if ($null -eq $mounted.DiskNumber) { throw 'disk number unreadable' }
      $windows = @(Get-Partition -DiskNumber $mounted.DiskNumber | Where-Object {
        $_.DriveLetter -and (Test-Present ($_.DriveLetter + ':\Windows\System32\config\SYSTEM'))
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
  $firstError = $_.Exception.Message
  try {
    if ($vm) { Remove-VM -Force -VM $vm }
    if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }
    if ($folderCreated) { Remove-NewFolder }
  } catch { throw "$firstError$([char]10)hyperv-host:vm-cleanup-failed" }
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
  // The VM is gone. The disk, other files or just the folder may remain.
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
  if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'stage' }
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
      if ($folderCreated) {
        Remove-NewFolder
        $cleanup = 'removed'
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
      `password's rotation was verified. The VM was removed. Check its folder ` +
      `and remove any remaining system.vhdx and .avhdx files: the one-time password set during setup may still be ` +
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
  FolderCase + CasePath + RemoveNewFolder + String.raw`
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
$baseParent = (Get-VHD -Path $Data.baseImage).ParentPath
if ((Test-SameText $Data.diskMode 'copy') -and ($baseParent -isnot [string] -or $baseParent)) {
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
    if (-not $parentPath) { throw 'disk chain unreadable' }
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
    $copyParent = (Get-VHD -Path $diskPath).ParentPath
    if ($copyParent -isnot [string] -or $copyParent) { throw 'copied system disk has a parent disk' }
  }
  $seedCreated = $true
  New-VHD -Path $seedPath -SizeBytes 256MB -Dynamic | Out-Null
  $seedMounted = $true
  $mounted = Mount-VHD -Path $seedPath -NoDriveLetter -PassThru
  if ($null -eq $mounted.DiskNumber) { throw 'disk number unreadable' }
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
  $nested = (Get-VMProcessor -VM $vm).ExposeVirtualizationExtensions
  if ($nested -isnot [bool]) { throw 'nested virtualization unreadable' }
  if ($nested -xor [bool]$Data.nestedVirtualization) { throw 'nested virtualization read-back differs' }
  $dynamic = (Get-VMMemory -VM $vm).DynamicMemoryEnabled
  if ($dynamic -isnot [bool] -or $dynamic) { throw 'dynamic memory read-back differs' }
  if ($vm.AutomaticCheckpointsEnabled -isnot [bool] -or $vm.AutomaticCheckpointsEnabled) { throw 'automatic checkpoints read-back differs' }
  if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) { throw 'new VM has checkpoints' }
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
  $firstError = $_.Exception.Message
  if ($seedMounted) { try { Dismount-VHD -Path $seedPath } catch { <# cleanup goes on; the first error is rethrown #> } }
  try {
    if ($vm) { Remove-VM -Force -VM $vm }
    if ($seedCreated -and (Test-Present $seedPath)) { Remove-Item -LiteralPath $seedPath }
    if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }
    if ($folderCreated) { Remove-NewFolder }
  } catch { throw "$firstError$([char]10)hyperv-host:vm-cleanup-failed" }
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
