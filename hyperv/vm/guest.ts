import { z } from "npm:zod@4";
import { oneEnvelope, parseRow } from "../_lib/parse.ts";
import { RESOLVE_ONE_VM_FROM_DATA } from "../_lib/ps.ts";
import {
  FAILED_HEARTBEATS,
  READY_HEARTBEATS,
  VmNameArgs,
  VmReadyRecord,
  VmResultScript,
  writeProvisionVm,
} from "../_lib/records.ts";
import {
  AdminPassword,
  RemoteText,
  resourceId,
  SafeName,
  sameName,
  targetKey,
  USERLIKE,
} from "../_lib/text.ts";
import type { Ctx, StdinRequest } from "../_lib/transport.ts";
import {
  encodeCommand,
  GlobalArgsSchema,
  MAX_OUTPUT_BYTES,
  runPowerShell,
} from "../_lib/transport.ts";
import { encodeUnattendPassword } from "./shared.ts";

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

/** guestExec's reply, with the VM name supplied by the host. */
export const ExecReply = z.object({
  vmName: SafeName,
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
  return await writeProvisionVm(g, args.vmName, result, ctx, "vmReady");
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
$guestResult = Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $Data.script, $secure -ScriptBlock {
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
  [pscustomobject]@{ output = $output; exitStatus = $status; truncated = $truncated }
}
@{ vmName = $vm.Name; output = $guestResult.output; exitStatus = $guestResult.exitStatus; truncated = $guestResult.truncated } | ConvertTo-Json -Compress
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
  if (!sameName(reply.vmName, args.vmName)) {
    throw new Error("VM result target mismatch");
  }
  const record = ExecSchema.parse(reply);
  shapeExecRecord(record, args);
  return [
    await ctx.writeResource(
      "exec",
      await resourceId(
        targetKey(g),
        "exec",
        record.vmName,
        crypto.randomUUID(),
      ),
      record,
    ),
  ];
}

export const ThumbnailArgs = VmNameArgs.extend({
  width: z.number().int().min(80).max(1024).default(640),
  height: z.number().int().min(60).max(768).default(480),
});

const PNG_LIMIT = 2 * 1024 * 1024;
export const ThumbnailReply = z.object({
  width: z.number().int().min(80).max(1024),
  height: z.number().int().min(60).max(768),
  imageBytes: z.number().int().min(0).max(2147483647),
  pngBase64: z.string().max(4 * Math.ceil(PNG_LIMIT / 3)).refine((value) => {
    if (
      value.length > 4 * Math.ceil(PNG_LIMIT / 3) ||
      !z.base64().safeParse(value).success
    ) return false;
    const bytes = atob(value);
    return bytes.length <= PNG_LIMIT &&
      bytes.length >= 45 &&
      bytes.startsWith(
        String.fromCharCode(137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13) +
          "IHDR",
      ) &&
      bytes.endsWith(
        String.fromCharCode(0, 0, 0, 0) + "IEND" +
          String.fromCharCode(174, 66, 96, 130),
      );
  }),
}).strict();

const ThumbnailScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Running')) { throw 'VM must be running' }
$ns = 'root\virtualization\v2'
$service = @(Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService)
$system = @(Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$($vm.Id)'")
if ($system.Count -ne 1) { throw 'expected one service and one VM configuration' }
$settings = @(Get-CimAssociatedInstance -InputObject $system[0] -ResultClassName Msvm_VirtualSystemSettingData |
  Where-Object { Test-SameText $_.VirtualSystemType 'Microsoft:Hyper-V:System:Realized' })
if ($service.Count -ne 1 -or $settings.Count -ne 1) { throw 'expected one service and one VM configuration' }
$w = [int]$Data.width
$h = [int]$Data.height
$result = Invoke-CimMethod -InputObject $service[0] -MethodName GetVirtualSystemThumbnailImage -Arguments @{
  TargetSystem=$settings[0]; WidthPixels=[uint16]$w; HeightPixels=[uint16]$h
}
if ($null -eq $result.ReturnValue -or $result.ReturnValue -ne 0) { throw 'thumbnail failed' }
[byte[]]$rgb = $result.ImageData
$imageBytes = $rgb.Length
$expected = 2 * $w * $h
# Skip the four-byte header only when it precedes a full frame.
if ($imageBytes.Equals($expected + 4)) {
  $frame = [byte[]]::new($expected)
  [Array]::Copy($rgb, 4, $frame, 0, $expected)
  $rgb = $frame
}
if ($rgb.Length -ne (2 * $w * $h)) {
  [pscustomobject]@{ actualBytes=[int]$rgb.Length } | ConvertTo-Json -Compress
  return
}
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
    [pscustomobject]@{ vmName=$vm.Name; width=$w; height=$h; imageBytes=$imageBytes; pngBase64=[Convert]::ToBase64String($png.ToArray()) } | ConvertTo-Json -Compress
  } finally { $png.Dispose() }
} finally { $bitmap.Dispose() }
`;

export async function consoleThumbnail(input: unknown, ctx: Ctx) {
  const args = ThumbnailArgs.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, {
    script: ThumbnailScript,
    data: args,
  });
  const reply = parseRow(
    z.union([
      ThumbnailReply.extend({ vmName: SafeName, pngBase64: z.string() }),
      z.object({ actualBytes: z.number().int().min(0).max(2147483647) })
        .strict(),
    ]),
    oneEnvelope(raw, "consoleThumbnail"),
    "consoleThumbnail",
  );
  const expected = 2 * args.width * args.height;
  const actual = "actualBytes" in reply ? reply.actualBytes : reply.imageBytes;
  if (
    "actualBytes" in reply || (actual !== expected && actual !== expected + 4)
  ) {
    throw new Error(
      `consoleThumbnail: unexpected-thumbnail-length (expected ${expected} bytes, actual ${actual} bytes)`,
    );
  }
  if (!sameName(reply.vmName, args.vmName)) {
    throw new Error("VM result target mismatch");
  }
  if (!ThumbnailReply.shape.pngBase64.safeParse(reply.pngBase64).success) {
    throw new Error("consoleThumbnail: invalid-png");
  }
  if (reply.width !== args.width || reply.height !== args.height) {
    throw new Error("consoleThumbnail returned unexpected dimensions");
  }
  return [
    await ctx.writeResource(
      "consoleThumbnail",
      await resourceId(targetKey(g), "console-thumbnail", reply.vmName),
      { ...reply, takenAt: new Date().toISOString() },
    ),
  ];
}
