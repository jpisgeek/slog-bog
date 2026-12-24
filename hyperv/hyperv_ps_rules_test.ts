/**
 * Two classes of PowerShell defect, closed by construction:
 *
 * - STRINGS: -eq, -ne, -in, -contains, -like, -match, -replace, -split,
 *   switch, Group-Object, -Unique, hashtable keys and the culture string
 *   methods compare text linguistically (and their -c and -i forms too), so
 *   they can call two different strings equal. Text from the host or the
 *   caller is compared with Test-SameText, Test-SameName or Test-TextIn
 *   (PsText) instead.
 * - READS: SilentlyContinue, -ErrorAction Ignore and an empty catch turn a
 *   failed read into an empty or good answer.
 *
 * This test reads every line of hyperv.ts that is not a comment, which
 * covers the text of every generated script. A line that uses one of these
 * constructs must be covered by GENERIC (a pattern that is safe wherever it
 * appears) or ALLOW (one exact use, with the reason it is safe). An ALLOW
 * entry that no longer matches any line fails too, so the list stays exact.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import {
  createVmRequest,
  guestExecRequest,
  HostStateScript,
  InstallScript,
  provisionWindowsRequest,
  PsText,
  renderDeleteScript,
  renderInstallTaskScript,
  RestartPreflightScript,
  RestartScript,
  ScanScript,
} from "./hyperv.ts";

const RULES: [string, RegExp][] = [
  [
    "text operator",
    /(^|[\s(!])-(?:c|i)?(?:eq|ne|in|notin|contains|notcontains|like|notlike|match|notmatch|replace|split)(?=[\s(]|$)/,
  ],
  ["switch", /\bswitch\s*(\(|-)/],
  ["Group-Object", /\bGroup-Object\b/],
  ["-Unique", /\b(Sort|Select)-Object\b[^|]*-Unique\b/],
  ["hashtable or set key", /\.Contains\(|\.ContainsKey\(|\$\w+\[\$|@\{\s*\}/],
  [
    "culture string method",
    /\.(StartsWith|EndsWith|IndexOf|LastIndexOf|CompareTo)\((?![^)]*StringComparison)/,
  ],
  ["SilentlyContinue", /SilentlyContinue/],
  ["-ErrorAction Ignore", /-ErrorAction\s+Ignore\b/],
  ["empty catch", /catch\s*(\[[^\]]*\])?\s*\{\s*\}/],
];

/** Safe wherever they appear; removed from a line before the rules run. */
const GENERIC: [RegExp, string][] = [
  [/\$null -(eq|ne) /g, "a $null test, not a text compare"],
  [/ -(eq|ne) \$null\b/g, "a $null test, not a text compare"],
  [/\.Count -(eq|ne|gt|ge|lt|le) \d+/g, "a number, not text"],
  [/\$LASTEXITCODE -ne 0/g, "a number, not text"],
  [
    /\$(Progress|Warning)Preference\s*=\s*'SilentlyContinue'/g,
    "hides progress or warning output, not errors",
  ],
  [/-WarningAction SilentlyContinue/g, "hides warnings, not errors"],
  [/\[\$i( - 1)?\]/g, "an array index by number"],
];

/** One exact use each, with the reason it is safe. */
const ALLOW: [string, string][] = [
  // guest first-boot setup (runs inside a fresh guest)
  [
    "Get-Service -Name sshd -ErrorAction SilentlyContinue",
    "guest setup: an absent or unreadable service only installs OpenSSH",
  ],
  [
    "Get-NetFirewallRule -Name 'Swamp-OpenSSH-Server' -ErrorAction SilentlyContinue",
    "guest setup: an absent or unreadable rule only adds the rule",
  ],
  // the stdin launcher
  [
    "$parsed.ContainsKey('data')",
    "launcher: a fixed key name in a .NET Dictionary (ordinal)",
  ],
  [
    "$parsed['data'].ContainsKey($key)",
    "launcher: the fixed secret key names this model sends; ordinal Dictionary",
  ],
  [
    "$lifted[$key] = $parsed['data'][$key]",
    "launcher: the same fixed key names; ordinal Dictionary",
  ],
  [
    "[psnoteproperty]::new($key, $lifted[$key])",
    "launcher: the same fixed key names",
  ],
  // TypeScript lines (not PowerShell)
  ["${switches.length} switch(es)", "TypeScript log text"],
  ["switch (i.outcome) {", "TypeScript switch on a zod enum"],
  [
    'script: CreateVmScript + "\\n$additional = @{}\\n"',
    "an output hashtable, not a lookup",
  ],
  ["$additional = @{}", "an output hashtable, not a lookup"],
  // numbers, enums, booleans, GUIDs and SIDs
  [
    "$handle.ToInt64() -eq -1 -or $handle -eq [IntPtr]::Zero",
    "handle values (numbers)",
  ],
  [
    "[BitConverter]::ToString($buffer) -replace '-', ''",
    "hex text this code made; no host or caller text",
  ],
  ["(($flags -band 1) -ne 0)", "a number, not text"],
  ["@(1, 50, 87, 124) -contains $err", "Win32 error numbers"],
  [
    "$disk.VhdType -ne 'Differencing'",
    "an enum: PowerShell converts the text to the enum, an exact compare",
  ],
  ["$prior.isoLength -eq $iso.Length", "numbers, not text"],
  ["$prior.sizeGb -eq $Data.sizeGb", "numbers, not text"],
  [
    "(Get-VHD -Path $output).Size -eq ($Data.sizeGb * 1GB)",
    "numbers, not text",
  ],
  [
    "($state.value | Select-Object -Last 1) -eq $true",
    "a boolean the guest returned",
  ],
  [
    "Where-Object { $_.Id -ne $vm.Id }",
    "GUID values, compared exactly",
  ],
  ["$order.firmwareType -ne 2", "a number, not text"],
  ["@($types.Types) -contains [uint32]0x24000002", "numbers, not text"],
  ["[int]$search.ResultCode -ne 2", "a number, not text"],
  [
    "$item.offeredRevision -ne $item.revision",
    "numbers, not text",
  ],
  [
    "switch ($item.resultCode) { 2 { 'installed' }",
    "a switch on a number",
  ],
  [
    "$owner -eq $admins -or $owner -eq $system",
    "SecurityIdentifier values, compared by value",
  ],
  [
    "[string]$_.AccessControlType -ne 'Allow'",
    "an enum's fixed name (Allow or Deny)",
  ],
  [
    "Sort-Object -Unique)",
    "SID text (S-1-5-...: ASCII digits and dashes); the result is compared with Test-SameText",
  ],
  // regular expressions with fixed patterns
  [
    "$efi.DriveLetter -notmatch '^[A-Z]$')",
    "a drive letter Windows assigns (two lines); ignoring case can only add a-z, and a wrong letter fails the next path use",
  ],
  [
    "$name -match '[\\\\/:<>|\"?*]'",
    "a class of ASCII punctuation; case and culture cannot change it",
  ],
  [
    "$text -match '(?i)credential|password|logon failure|user name'",
    "classifies an error message only; a miss counts as a failed attempt, so the attempt cap still holds",
  ],
  [
    "$_.SID.Value -match '^S-1-5-21-.+-500$'",
    "SID text is ASCII digits and dashes",
  ],
  [
    "$_ -match '^\\d{1,3}(\\.\\d{1,3}){3}$' -and $_ -notmatch '^(169\\.254|127\\.|0\\.)'",
    "IPv4 text is ASCII digits and dots",
  ],
  [
    "$why -match '^hyperv-delete:([a-z-]+)$'",
    "this script's own fixed message; classifyRemote checks the code against a fixed list",
  ],
  [
    "[string]$_ -match 'hyperv-updates:([a-z-]+)'",
    "this script's own fixed message; the reply schema checks the code",
  ],
  [
    "$_.TaskName -cmatch $ownName",
    "a case-sensitive regex with an ASCII class matches code points exactly",
  ],
  [
    "$_.Name -cmatch $ownName",
    "a case-sensitive regex with an ASCII class matches code points exactly",
  ],
  [
    "$Data.taskName -cnotmatch '^swamp-hyperv-updates-[0-9a-f]{32}$'",
    "a case-sensitive regex with an ASCII class; also checked in TypeScript",
  ],
  [
    "$Data.taskCommand -cnotmatch '^[A-Za-z0-9+/=]+$'",
    "a case-sensitive regex with an ASCII class; also checked in TypeScript",
  ],
  // ordinal collections
  [
    "$othersDisks.Contains((Get-DiskIdentity $_))",
    "a HashSet with the Ordinal comparer, of hex identities",
  ],
  [
    "$current.Contains($diskIds[$i])",
    "a HashSet with the Ordinal comparer, of hex identities",
  ],
  [
    "$items[$a.id] = [ordered]@{",
    "an OrderedDictionary with the Ordinal comparer",
  ],
  [
    "-not $items.Contains($id)",
    "an OrderedDictionary with the Ordinal comparer",
  ],
  ["$item = $items[$id]", "an OrderedDictionary with the Ordinal comparer"],
  [
    "$d = $disks[$i]",
    "an array index by number",
  ],
];

// Empty catches are allowed only where the line before says why.
const EMPTY_CATCH_REASONS: [string, string][] = [
  [
    "$props = ([xml]$item).INSTANCE.PROPERTY",
    "a KVP item that does not parse is not the setup signal; the wait goes on",
  ],
  [
    "try { Stop-VM -VM $vm -TurnOff -Force -ErrorAction Stop; $cleanup = 'turned-off' } catch { }",
    "cleanup after a failure: a failed power-off leaves cleanup at left-running, which is reported",
  ],
  [
    "Remove-VM -Force -VM $vm -ErrorAction Stop",
    "cleanup after a failure: a failed step leaves cleanup at its last stage, which is reported",
  ],
  [
    "try { $lock.ReleaseMutex() } catch { }",
    "releasing the lock: Windows frees it when the session ends",
  ],
  [
    "try { $hklm.DeleteSubKey($restartMarker, $false) } catch { }",
    "best effort: the key is volatile and Windows removes it at the next boot",
  ],
  [
    "Remove-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue",
    "best effort just before a throw that refuses the install",
  ],
];

const src = await Deno.readTextFile(new URL("./hyperv.ts", import.meta.url));
const lines = src.split("\n");
const isComment = (t: string) => /^(\/\/|\*|\/\*\*|#)/.test(t);

Deno.test("no text compare or swallowed failure outside the allowlist", () => {
  const allow = ALLOW;
  const used = new Set<string>();
  const usedCatch = new Set<string>();
  const failures: string[] = [];
  lines.forEach((line, i) => {
    if (isComment(line.trim())) return;
    let rest = line;
    for (const [k] of allow) {
      if (rest.includes(k)) {
        used.add(k);
        rest = rest.split(k).join(" ");
      }
    }
    for (const [re] of GENERIC) rest = rest.replace(re, " ");
    // An empty catch is allowed when its own line, or the try block it
    // closes (up to 15 lines back), carries a listed reason.
    if (/catch\s*\{\s*\}/.test(rest)) {
      // The nearest reason going back from the catch.
      let hit: [string, string] | undefined;
      for (let j = i; j >= Math.max(0, i - 15) && !hit; j--) {
        hit = EMPTY_CATCH_REASONS.find(([k]) => lines[j].includes(k));
      }
      if (hit) {
        usedCatch.add(hit[0]);
        rest = rest.replace(/catch\s*\{\s*\}/g, " ");
      }
    }
    for (const [k] of EMPTY_CATCH_REASONS) {
      if (rest.includes(k) && /SilentlyContinue/.test(k)) {
        usedCatch.add(k);
        rest = rest.split(k).join(" ");
      }
    }
    for (const [name, re] of RULES) {
      if (re.test(rest)) failures.push(`${i + 1} [${name}] ${line.trim()}`);
    }
  });
  assertEquals(failures, [], "use Test-SameText, Test-SameName or Test-TextIn");
  // Every entry is still needed, and has a reason.
  for (const [k, why] of [...allow, ...EMPTY_CATCH_REASONS]) {
    assert(why.length > 8, `no reason for ${k}`);
  }
  assertEquals(allow.filter(([k]) => !used.has(k)).map(([k]) => k), []);
  assertEquals(
    EMPTY_CATCH_REASONS.filter(([k]) => !usedCatch.has(k)).map(([k]) => k),
    [],
  );
});

Deno.test("the text helpers are ordinal, and null is never equal", () => {
  assertStringIncludes(
    PsText,
    "[string]::Equals([string]$a, [string]$b, [StringComparison]::Ordinal)",
  );
  assertStringIncludes(
    PsText,
    "[string]::Equals([string]$a, [string]$b, [StringComparison]::OrdinalIgnoreCase)",
  );
  assertEquals(
    PsText.split("if ($null -eq $a -or $null -eq $b) { return $false }")
      .length,
    3,
  );
});

Deno.test("every generated script defines each helper it calls", () => {
  const VM = {
    vmName: "fixture-win01",
    baseImage: "C:\\vm\\base.vhdx",
    switchName: "lan",
  };
  const scripts: [string, string][] = [
    ["scan", ScanScript],
    ["install", InstallScript],
    ["preflight", RestartPreflightScript],
    ["restart", RestartScript],
    ["hostState", HostStateScript],
    [
      "task",
      renderInstallTaskScript(
        "swamp-hyperv-updates-0123456789abcdef0123456789abcdef",
        [{ updateId: "0b8b1e4c-1d2e-4f3a-9b8c-7d6e5f4a3b2c", revision: 1 }],
      ),
    ],
    [
      "delete",
      renderDeleteScript({
        vmName: "a",
        confirmName: "a",
        deleteDisks: true,
        confirmForcePowerOff: true,
      }),
    ],
    [
      "deleteVmOnly",
      renderDeleteScript({
        vmName: "a",
        confirmName: "a",
        deleteDisks: false,
        confirmForcePowerOff: true,
      }),
    ],
    ["createVm", createVmRequest(VM).script],
    [
      "provision",
      provisionWindowsRequest(
        {
          ...VM,
          guest: {
            os: "windows",
            computerName: "FIXTURE01",
            adminPassword: "Fixture-Password-123!",
            authorizedKeys: [],
          },
        },
        "Kq7-Vt2_Mx9.Rb4!Hn6#Pz3%Wc8+Ld5=",
        "0123456789abcdef0123456789abcdef",
      ).script,
    ],
    [
      "guestExec",
      guestExecRequest({
        vmName: "a",
        user: "Administrator",
        password: "Fixture-Password-123!",
        script: "hostname",
      }).script,
    ],
  ];
  const helpers = [
    "Test-SameText",
    "Test-SameName",
    "Test-TextIn",
    "Test-Present",
    "Assert-CaseInsensitivePath",
    "Get-FolderCaseSensitive",
    "Get-FileIdentity",
    "Get-NativeFile",
    "Open-ForAttributes",
    "Get-DiskChain",
    "Get-VmDrivePaths",
  ];
  for (const [name, script] of scripts) {
    for (const h of helpers) {
      const calls = script.split("\n").some((l) =>
        !isComment(l.trim()) && l.includes(h) &&
        !l.includes(`function ${h}`)
      );
      if (calls) {
        assertStringIncludes(script, `function ${h}`, `${name} calls ${h}`);
      }
    }
  }
});
