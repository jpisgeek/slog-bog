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
 * This test reads every line of the extension source (hyperv.ts, the area
 * files and _lib/, see test_source.ts) that is not a comment, which
 * covers the text of every generated script. A line that uses one of these
 * constructs must be covered by GENERIC (a pattern that is safe wherever it
 * appears) or ALLOW (one exact use, with the reason it is safe). An ALLOW
 * entry that no longer matches any line fails too, so the list stays exact.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { PsText } from "./hyperv.ts";
import { readHypervSource } from "./test_source.ts";

const RULES: [string, RegExp][] = [
  // PowerShell operators and keywords are case-insensitive: -EQ is -eq.
  [
    "text operator",
    /(^|[\s(!])-(?:c|i)?(?:eq|ne|in|notin|contains|notcontains|like|notlike|match|notmatch|replace|split)(?=[\s(]|$)/i,
  ],
  ["switch", /\bswitch\s*(\(|-)/i],
  ["Group-Object", /\bGroup-Object\b/i],
  ["-Unique", /\b(Sort|Select)-Object\b[^|]*-Unique\b/i],
  ["hashtable or set key", /\.Contains\(|\.ContainsKey\(|\$\w+\[\$|@\{\s*\}/i],
  [
    "culture string method",
    /\.(StartsWith|EndsWith|IndexOf|LastIndexOf|CompareTo)\((?!.*StringComparison)/,
  ],
  ["SilentlyContinue", /SilentlyContinue/i],
  ["-ErrorAction Ignore", /-ErrorAction\s+Ignore\b/i],
  // An empty catch. A catch that only holds a <# reason #> comment is the
  // way to give the reason at the exact site, and is not matched.
  ["empty catch", /catch\s*(\[[^\]]*\])?\s*\{\s*\}/i],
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
  ["$result.ReturnValue -ne 0", "CIM returns a numeric status code"],
  ["$rgb.Length -ne (2 * $w * $h)", "RGB565 has two bytes per pixel"],
  [
    "Remove-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue",
    "best effort just before a throw that refuses the install; the finally block removes the folder again",
  ],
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
    'CreateVmScript + "\\n$additional = @{}\\n" + VmResultScript,',
    "an output hashtable, not a lookup",
  ],
  ["$additional = @{}", "an output hashtable, not a lookup"],
  // numbers, enums, booleans, GUIDs and SIDs
  ["$vm.Generation -eq 2", "Hyper-V generation is a number"],
  ["$cpu.Count -ne $Data.cpuCount", "processor counts are integers"],
  ["$memory.Startup -ne $bytes", "startup memory in bytes, both integers"],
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
    "classifies an error message only. A miss counts as a failed attempt, so the attempt cap still holds; the OTP-rejection proof also needs this match (an unmatched rejection fails the stage, so the run stops, never passes)",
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
  [
    "if ($output.Contains($f)) { $output = ''; break }",
    "String.Contains(string) is an ordinal compare",
  ],
  // ordinal collections
  [
    "$othersDisks.Contains((Get-DiskIdentity $_))",
    "a HashSet with the Ordinal comparer, of hex identities",
  ],
  [
    "$current.Contains($now)",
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

const src = await readHypervSource();
const lines = src.split("\n");
const isComment = (t: string) => /^(\/\/|\*|\/\*\*|#)/.test(t);

Deno.test("no text compare or swallowed failure outside the allowlist", () => {
  const allow = ALLOW;
  const used = new Set<string>();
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
    for (const [name, re] of RULES) {
      if (re.test(rest)) failures.push(`${i + 1} [${name}] ${line.trim()}`);
    }
  });
  assertEquals(failures, [], "use Test-SameText, Test-SameName or Test-TextIn");
  // Every entry is still needed, and has a reason.
  for (const [k, why] of allow) {
    assert(why.length > 8, `no reason for ${k}`);
  }
  assertEquals(allow.filter(([k]) => !used.has(k)).map(([k]) => k), []);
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

// That every script a method sends defines each helper it calls is tested
// over every method's real scripts in hyperv_boundary_test.ts.
