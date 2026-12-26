/**
 * The stdin launcher keeps every password away from cmdlet parameter
 * bindings, which is what PowerShell module logging (event 4103) records.
 *
 * Two halves: the launcher itself runs only two cmdlets, and the only one
 * that sees request values gets the request with SECRET_DATA_KEYS removed;
 * and SECRET_DATA_KEYS covers every field any request builder fills with a
 * secret, in any form it carries one.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import {
  createVmRequest,
  encodeUnattendPassword,
  guestExecRequest,
  provisionWindowsRequest,
  SECRET_DATA_KEYS,
  STDIN_LAUNCHER,
  stdinRequest,
} from "./hyperv.ts";
import { readHypervSource } from "./test_source.ts";

const ADMIN_FIXTURE = "Fixture-Admin-Value-42!";
const OTP = "Kq7-Vt2_Mx9.Rb4!Hn6#Pz3%Wc8+Ld5=";
const NONCE = "0123456789abcdef0123456789abcdef";
const VM = {
  vmName: "vm1",
  baseImage: "C:\\images\\ws.vhdx",
  switchName: "lan",
};
const GUEST = {
  os: "windows" as const,
  computerName: "VM1",
  adminPassword: ADMIN_FIXTURE,
  authorizedKeys: [],
};

/** Every form a password takes in request data: plain, and as unattend encodes it. */
function forms(secret: string): string[] {
  return [
    secret,
    encodeUnattendPassword(secret, "AdministratorPassword"),
    encodeUnattendPassword(secret, "Password"),
  ];
}

function withoutSecrets(data: unknown): string {
  const copy = { ...(data as Record<string, unknown>) };
  for (const key of SECRET_DATA_KEYS) delete copy[key];
  return JSON.stringify(copy);
}

const lines = STDIN_LAUNCHER.split("\n");
const lineOf = (needle: string) => {
  const i = lines.findIndex((l) => l.includes(needle));
  assert(i >= 0, `launcher lacks ${needle}`);
  return i;
};

Deno.test("the launcher runs only Add-Type and ConvertFrom-Json", () => {
  const cmdlets = new Set(
    STDIN_LAUNCHER.match(/\b[A-Z][A-Za-z]+-[A-Z][A-Za-z]+\b/g),
  );
  assertEquals(cmdlets, new Set(["Add-Type", "ConvertFrom-Json"]));
  // Add-Type is bound only to a fixed assembly name.
  assertStringIncludes(
    STDIN_LAUNCHER,
    "Add-Type -AssemblyName System.Web.Extensions\n",
  );
  assertFalse(
    /Add-Member|Write-|Out-|Invoke-Expression|iex\b/.test(STDIN_LAUNCHER),
  );
});

Deno.test("ConvertFrom-Json sees only the request with the secrets removed", () => {
  assertStringIncludes(
    STDIN_LAUNCHER,
    "$request = ConvertFrom-Json -InputObject ($json.Serialize($parsed))",
  );
  // Parsed by .NET first, and the raw text never reaches a cmdlet.
  assert(lineOf("$json.DeserializeObject($raw)") < lineOf("ConvertFrom-Json"));
  assertEquals(
    STDIN_LAUNCHER.match(/\$raw\b/g)?.length,
    2,
    "$raw is read once",
  );
  // Removed, not blanked, and before ConvertFrom-Json runs.
  const remove = lineOf("[void]$parsed['data'].Remove($key)");
  assert(remove < lineOf("ConvertFrom-Json"));
  assertFalse(
    /\$parsed\['data'\]\[\$key\]\s*=/.test(STDIN_LAUNCHER),
    "blanked",
  );
  // Re-attached through .NET only, after $Data exists.
  const add = lineOf(
    "$Data.PSObject.Properties.Add([psnoteproperty]::new($key, $lifted[$key]))",
  );
  assert(add > lineOf("$Data = $request.data"));
  assert(add < lineOf("[scriptblock]::Create($request.script)"));
});

Deno.test("the launcher lifts exactly SECRET_DATA_KEYS", () => {
  const list = STDIN_LAUNCHER.match(/foreach \(\$key in @\(([^)]*)\)\)/);
  assert(list, "no key list");
  assertEquals(
    list[1].split(",").map((k) => k.trim().replace(/^'|'$/g, "")),
    [...SECRET_DATA_KEYS],
  );
});

Deno.test("the launcher stays within the pinned acceptance constraints", () => {
  assertMatch(STDIN_LAUNCHER, /^[\x00-\x7f]*$/);
  assertStringIncludes(STDIN_LAUNCHER, "[Console]::In.ReadLine()");
  assertFalse(STDIN_LAUNCHER.includes("ReadToEnd"));
  assertStringIncludes(STDIN_LAUNCHER, "ConvertFrom-Json");
  for (const f of [...forms(ADMIN_FIXTURE), ...forms(OTP)]) {
    assertFalse(STDIN_LAUNCHER.includes(f));
  }
});

Deno.test("no secret survives in request data once SECRET_DATA_KEYS are removed", () => {
  const provision = provisionWindowsRequest(
    { ...VM, guest: GUEST },
    OTP,
    NONCE,
  );
  const exec = guestExecRequest({
    vmName: "vm1",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  });
  const create = createVmRequest(VM);
  for (
    const [name, req] of [
      ["provisionWindows", provision],
      ["guestExec", exec],
      ["createVm", create],
    ] as const
  ) {
    const rest = withoutSecrets(req.data);
    for (const f of [...forms(ADMIN_FIXTURE), ...forms(OTP)]) {
      assertFalse(
        rest.includes(f),
        `${name} leaks a secret outside SECRET_DATA_KEYS`,
      );
    }
  }
  // And the secrets really are there before removal, so the check is not empty.
  const all = JSON.stringify(provision.data) + JSON.stringify(exec.data);
  for (
    const f of [
      ADMIN_FIXTURE,
      OTP,
      encodeUnattendPassword(OTP, "AdministratorPassword"),
    ]
  ) {
    assertStringIncludes(all, f);
  }
});

Deno.test("every SECRET_DATA_KEYS entry is a field some request actually sends", () => {
  const provision = provisionWindowsRequest(
    { ...VM, guest: GUEST },
    OTP,
    NONCE,
  );
  const exec = guestExecRequest({
    vmName: "vm1",
    user: "Administrator",
    password: ADMIN_FIXTURE,
    script: "hostname",
  });
  const sent = new Set([
    ...Object.keys(provision.data as object),
    ...Object.keys(exec.data as object),
  ]);
  for (const key of SECRET_DATA_KEYS) assert(sent.has(key), key);
});

Deno.test("scripts read the lifted fields only through .NET, and never pass $Data whole", async () => {
  const src = await readHypervSource();
  const code = src.split("\n").filter((l) => !/^\s*(#|\/\/|\*)/.test(l));
  for (const key of SECRET_DATA_KEYS) {
    const use = new RegExp(`\\$Data\\.${key}\\b`, "g");
    for (const line of code.filter((l) => use.test(l))) {
      use.lastIndex = 0;
      // Strip each permitted .NET use; nothing that names the secret may remain.
      let rest = line
        .replaceAll(
          `[Net.NetworkCredential]::new('', [string]$Data.${key})`,
          "",
        )
        .replaceAll(`$null -ne $Data.${key}`, "");
      if (rest.includes("[IO.File]::WriteAllText(")) {
        rest = rest.replace(`, $Data.${key}, $utf8)`, ")");
      }
      assertFalse(use.test(rest), `secret used outside .NET: ${line.trim()}`);
      use.lastIndex = 0;
    }
  }
  // $Data as a whole would carry the re-attached secrets into whatever takes
  // it (PSObject.ToString, a cmdlet argument). Only the launcher assigns it,
  // and every other use reads a single field.
  const whole = code.filter((l) => /\$Data(?![.\w])/.test(l));
  assertEquals(whole.map((l) => l.trim()), ["$Data = $request.data"]);
});

// Found on the host run, 2026-12-06: Windows OpenSSH did not always pass the
// end of stdin to PowerShell for requests of about 6 KB and up, so a launcher
// that read to the end waited forever. The launcher reads one line, so every
// request must be exactly one line that ends in a newline.
Deno.test("every stdin request is exactly one line", () => {
  const tricky = "a\nb\r\nc\rd\u2028e\u2029f\u0085g";
  const requests = [
    stdinRequest(tricky, { s: tricky, n: [tricky] }),
    stdinRequest("x".repeat(60_000), {}),
  ];
  const provision = provisionWindowsRequest(
    { ...VM, guest: GUEST },
    OTP,
    NONCE,
  );
  requests.push(stdinRequest(provision.script, provision.data));
  for (const r of requests) {
    assert(r.endsWith("\n"), "request must end in a newline");
    const body = r.slice(0, -1);
    // .NET TextReader.ReadLine ends a line at CR, LF or CRLF only.
    assertFalse(/[\r\n]/.test(body), "a line break inside the request");
    assertEquals(JSON.parse(body), JSON.parse(r));
  }
  assertEquals(JSON.parse(requests[0]).script, tricky);
});
