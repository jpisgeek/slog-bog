/**
 * Tests for the pure surface of the Hyper-V model.
 *
 * Everything here runs without a host. That is the point: the logic worth
 * testing is the logic that is dangerous to prove any other way -- a delete
 * guard is not something to verify by deleting a machine, and a quoting bug is
 * not something to discover by watching a VM name become code on a Windows
 * box. The parts that need the host (runPowerShell, discover, the lifecycle
 * methods) stay unexported and are proven against the live host instead.
 */
import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { z } from "npm:zod@4";
import {
  asArray,
  assertDeleteConfirmed,
  assertRestoreConfirmed,
  assertUniqueIdentities,
  CheckpointArgsSchema,
  classifyRemote,
  createVmRequest,
  DELETE_REFUSALS,
  DeleteArgsSchema,
  DiscoverEnvelope,
  DiskChain,
  DiskDeleteEnvelope,
  dotNetDate,
  encodeCommand,
  FileIdentity,
  FolderCase,
  foldWindowsPath,
  frameParts,
  GlobalArgsSchema,
  GuestExecArgsSchema,
  hostAnswersCheck,
  matchCheckpoints,
  MAX_OUTPUT_BYTES,
  model,
  num,
  oneEnvelope,
  parseRow,
  PART_SEP,
  PathPresence,
  PsCheckpointRow,
  psQuote,
  PsStateRow,
  PsSwitchRow,
  PsVmHostRow,
  PsVmRow,
  RemoteText,
  RemoveCheckpointArgsSchema,
  renderDeleteScript,
  resourceId,
  RestoreArgsSchema,
  safeState,
  sameName,
  sha256Hex,
  slugPart,
  sshArgs,
  StopArgsSchema,
  SWITCH_TYPES,
  targetKey,
  VmDrivePaths,
  VmNameArgs,
} from "./hyperv.ts";
import { readHypervSource } from "./test_source.ts";
import { unwrapHostWork } from "./_lib/host_state.ts";

/** Decode what -EncodedCommand would receive, so the test reads the wire. */
function decodeEncoded(b64: string): string {
  const bin = atob(b64);
  let out = "";
  for (let i = 0; i < bin.length; i += 2) {
    out += String.fromCharCode(
      bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8),
    );
  }
  return out;
}

Deno.test("encodeCommand produces UTF-16LE base64 that round-trips", () => {
  for (
    const s of [
      "Get-VM",
      "",
      "a",
      "Get-VM -Name 'x' | ConvertTo-Json -Compress",
      "$ErrorActionPreference='Stop'\n$x = 1",
    ]
  ) {
    assertEquals(decodeEncoded(encodeCommand(s)), s, `round-trip: ${s}`);
  }
});

Deno.test("encodeCommand emits little-endian pairs, not UTF-8", () => {
  // 'A' is 0x41. UTF-16LE is 0x41 0x00; UTF-8 would be a single 0x41. Getting
  // this backwards yields a command PowerShell decodes as mojibake rather than
  // one it rejects, so the failure would be silent.
  assertEquals(encodeCommand("A"), btoa("\x41\x00"));
  assertEquals(atob(encodeCommand("AB")).length, 4);
});

Deno.test("encodeCommand carries characters above ASCII intact", () => {
  // A VM name or comment can legitimately hold these, and cmd.exe is exactly
  // where they would otherwise be mangled.
  for (const s of ["café", "—dash", "日本語", "emoji 😀"]) {
    assertEquals(decodeEncoded(encodeCommand(s)), s);
  }
});

Deno.test("asArray normalises ConvertTo-Json's one-versus-many shapes", () => {
  // The whole reason this function exists: one item is an object, many are an
  // array, and code that assumes either breaks when the count changes.
  assertEquals(asArray('{"a":1}'), [{ a: 1 }]);
  assertEquals(asArray('[{"a":1},{"a":2}]'), [{ a: 1 }, { a: 2 }]);
  assertEquals(asArray("[]"), []);
});

Deno.test("asArray treats empty and null as no rows, not as failure", () => {
  // A host with no VMs answers with nothing. That is data, not an error.
  assertEquals(asArray(""), []);
  assertEquals(asArray("null"), []);
});

Deno.test("asArray refuses non-JSON and truncates what it quotes back", () => {
  // PowerShell printing a banner or an error over the answer is the common
  // case. The message must not paste an unbounded remote string into a log.
  const err = assertThrows(
    () => asArray("At line:1 char:1 + Get-VM : The term is not recognized"),
    Error,
  );
  assertStringIncludes(err.message, "expected JSON from PowerShell");

  const long = assertThrows(() => asArray("x".repeat(500)), Error);
  assertEquals(
    long.message.length < 200,
    true,
    "must not quote back 500 chars",
  );
});

Deno.test("num accepts only finite numbers", () => {
  assertEquals(num(0), 0);
  assertEquals(num(-1.5), -1.5);
  assertEquals(num(NaN), null);
  assertEquals(num(Infinity), null);
  assertEquals(num("7"), null, "a numeric string is not a number");
  assertEquals(num(null), null);
  assertEquals(num(undefined), null);
  assertEquals(num(true), null);
});

Deno.test("dotNetDate decodes /Date(ms)/ to ISO", () => {
  assertEquals(dotNetDate("/Date(0)/"), "1970-01-01T00:00:00.000Z");
  assertEquals(
    dotNetDate("/Date(1787883964960)/"),
    new Date(1787883964960).toISOString(),
  );
  assertEquals(
    dotNetDate("/Date(-86400000)/"),
    "1969-12-31T00:00:00.000Z",
    "pre-epoch dates are representable and must not be dropped",
  );
});

Deno.test("dotNetDate normalises ISO input and rejects everything else", () => {
  // An already-ISO value is accepted and normalised.
  assertEquals(dotNetDate("2026-08-29T00:00:00Z"), "2026-08-29T00:00:00.000Z");
  // It used to `return v` for anything unrecognised, so a cmdlet answering
  // "Unknown" was stored in a field documented as ISO-8601 and every consumer
  // downstream inherited that as a date. Not a timestamp is now null.
  assertEquals(dotNetDate("not a date"), null);
  assertEquals(dotNetDate("Unknown"), null);
  assertEquals(dotNetDate(""), null);
});

Deno.test("dotNetDate returns null for non-strings", () => {
  assertEquals(dotNetDate(null), null);
  assertEquals(dotNetDate(1787883964960), null);
  assertEquals(dotNetDate(undefined), null);
});

Deno.test("psQuote makes interpolation impossible", () => {
  // Single-quoted PowerShell strings do not interpolate, so the only escape
  // that matters is the quote itself. These are the shapes that would become
  // code inside a double-quoted string.
  assertEquals(psQuote("web01"), "'web01'");
  assertEquals(psQuote("it's"), "'it''s'");
  assertEquals(psQuote("$(Get-Process)"), "'$(Get-Process)'");
  assertEquals(psQuote("`n"), "'`n'");
  assertEquals(psQuote("a; Remove-VM -Name b"), "'a; Remove-VM -Name b'");
  assertEquals(psQuote("$env:USERNAME"), "'$env:USERNAME'");
});

Deno.test("psQuote closes the quote it opens even for adversarial input", () => {
  // A value ending in a quote is the classic break-out. Doubling keeps the
  // literal balanced.
  for (const v of ["'", "''", "x'", "'; Remove-VM -Name x #"]) {
    const q = psQuote(v);
    assertEquals(q.startsWith("'"), true);
    assertEquals(q.endsWith("'"), true);
    const inner = q.slice(1, -1);
    // Every quote inside the literal must be part of a doubled pair.
    assertEquals(
      inner.replace(/''/g, "").includes("'"),
      false,
      `unbalanced quote for input ${JSON.stringify(v)}`,
    );
  }
});

/**
 * PowerShell's rule for a single-quoted string, as its tokenizer applies it:
 * any of the five quote characters ends the string unless the next character
 * is also one, and then the second is kept. Returns the value and the rest.
 */
function psSingleQuoted(text: string): { value: string; rest: string } {
  const q = (c: string | undefined) =>
    c !== undefined && /['\u2018\u2019\u201a\u201b]/.test(c);
  if (!q(text[0])) throw new Error("not a single-quoted string");
  let value = "";
  for (let i = 1; i < text.length; i++) {
    if (q(text[i])) {
      if (!q(text[i + 1])) return { value, rest: text.slice(i + 1) };
      i++;
    }
    value += text[i];
  }
  throw new Error("unterminated string");
}

Deno.test("psQuote escapes every quote character PowerShell recognises", () => {
  for (const quote of ["'", "\u2018", "\u2019", "\u201a", "\u201b"]) {
    for (
      const v of [
        `x${quote}`,
        `${quote}; Remove-VM -Name x #`,
        `a${quote}${quote}b`,
        `web${quote}); Stop-Computer -Force; (${quote}`,
      ]
    ) {
      const q = psQuote(v);
      // One literal, the whole text, with the same value.
      assertEquals(
        psSingleQuoted(q),
        { value: v, rest: "" },
        JSON.stringify(v),
      );
    }
  }
  // Before the fix a curly quote ended the literal and the rest was code.
  const broken = "'" + "web\u2019; Stop-Computer; \u2019x" + "'";
  assert(psSingleQuoted(broken).rest.length > 0);
});

Deno.test("assertRestoreConfirmed permits an exact acknowledgement", () => {
  assertRestoreConfirmed("nightly", "nightly");
});

Deno.test("assertRestoreConfirmed refuses anything less than exact", () => {
  // Case and whitespace are not forgiven on purpose: a caller who cannot
  // reproduce the name has not shown they know what is being discarded.
  for (
    const [name, confirm] of [
      ["nightly", "Nightly"],
      ["nightly", " nightly"],
      ["nightly", "nightly "],
      ["nightly", "other"],
      ["nightly", ""],
    ]
  ) {
    const err = assertThrows(
      () => assertRestoreConfirmed(name, confirm),
      Error,
      undefined,
      `should refuse ${JSON.stringify(confirm)}`,
    );
    assertStringIncludes(err.message, "refusing to restore");
  }
});

Deno.test("assertDeleteConfirmed permits an exact confirmation", () => {
  assertDeleteConfirmed("build-01", "build-01");
});

Deno.test("assertDeleteConfirmed refuses a mismatch", () => {
  for (
    const [vm, confirm] of [
      ["build-01", "build-02"],
      ["build-01", "Build-01"],
      ["build-01", ""],
      ["build-01", "build-01 "],
    ]
  ) {
    const err = assertThrows(
      () => assertDeleteConfirmed(vm, confirm),
      Error,
      undefined,
      `should refuse ${JSON.stringify(confirm)}`,
    );
    assertStringIncludes(err.message, "refusing to delete");
  }
});

Deno.test("destructive schemas require their confirmation field", () => {
  // The guard above is only reachable if the schema admits the call at all.
  assertThrows(() => DeleteArgsSchema.parse({ vmName: "a" }));
  assertThrows(() => RestoreArgsSchema.parse({ vmName: "a", name: "n" }));
  assertThrows(
    () => DeleteArgsSchema.parse({ vmName: "a", confirmName: "" }),
    Error,
    undefined,
    "an empty confirmation is not a confirmation",
  );
});

Deno.test("destructive defaults are the conservative ones", () => {
  // Defaults decide what happens when a workflow omits the field, which is
  // where a harsh default does its damage.
  assertEquals(
    DeleteArgsSchema.parse({ vmName: "a", confirmName: "a" }).deleteDisks,
    false,
    "disks must survive a delete that did not ask to remove them",
  );
  assertEquals(
    StopArgsSchema.parse({ vmName: "a" }).force,
    false,
    "a stop must ask the guest before cutting power",
  );
});

Deno.test("schemas reject empty names rather than passing them to the host", () => {
  assertThrows(() => VmNameArgs.parse({ vmName: "" }));
  assertThrows(() => StopArgsSchema.parse({ vmName: "" }));
  assertThrows(() => CheckpointArgsSchema.parse({ vmName: "a", name: "" }));
});

Deno.test("global args default the transport but demand an identity", () => {
  const g = GlobalArgsSchema.parse({ host: "h", sshUser: "u" });
  assertEquals(g.port, 22);
  assertEquals(g.sshTimeoutSec, 30);
  // host and sshUser are vault-sourced and have no safe default.
  assertThrows(() => GlobalArgsSchema.parse({ sshUser: "u" }));
  assertThrows(() => GlobalArgsSchema.parse({ host: "h" }));
  assertThrows(() => GlobalArgsSchema.parse({ host: "", sshUser: "u" }));
});

Deno.test("switch types cover the enum Hyper-V actually returns", () => {
  assertEquals(SWITCH_TYPES[0], "Private");
  assertEquals(SWITCH_TYPES[1], "Internal");
  assertEquals(SWITCH_TYPES[2], "External");
  assertEquals(
    SWITCH_TYPES[3],
    undefined,
    "unknown stays unknown, not guessed",
  );
});

// --- security review round 2 -----------------------------------------------

Deno.test("resource ids cannot collide once names are slugged", async () => {
  // The whole point of the digest. These four VM names all slug to the same
  // string, and the old `vm-${name}` form would have written them all to one
  // record, each overwriting the last.
  const names = ["web server", "web-server", "web_server", "WEB  SERVER"];
  const ids = await Promise.all(
    names.map((n) => resourceId("hv1:22", "vm", n)),
  );
  assertEquals(new Set(ids).size, names.length);
  for (const id of ids) assertStringIncludes(id, "vm--hv1-22--web-server-");
});

Deno.test("resource ids are scoped by the configured target", async () => {
  // Same VM name on two targets is two machines, not one seen twice. Scoping
  // by the name the HOST reports was the first attempt and is unsound: two
  // machines can answer to one hostname, and then their VMs share IDs.
  const a = await resourceId("hv-a:22", "vm", "db");
  const b = await resourceId("hv-b:22", "vm", "db");
  assertEquals(a === b, false);
  // Same address, different port is still a different endpoint.
  const c = await resourceId("hv-a:2222", "vm", "db");
  assertEquals(a === c, false);
});

Deno.test("the part separator cannot occur inside a part", () => {
  // Two dashes is only unambiguous because slugPart collapses every run of
  // non-alphanumerics to exactly one dash. If that ever stops being true the
  // separator stops being a separator.
  for (const raw of ["a--b", "a  b", "a__b", "a...b", "-a-", "a/b\\c"]) {
    assertEquals(slugPart(raw).includes(PART_SEP), false);
  }
});

Deno.test("slugPart never returns an empty id fragment", () => {
  for (const raw of ["", "   ", "!!!", "---"]) {
    assertEquals(slugPart(raw), "unnamed");
  }
});

Deno.test("host records are rejected rather than zero-filled", () => {
  // The failure this guards: a cmdlet that returns nothing for MemoryCapacity
  // used to become 0, and a half-collected host was written down as a whole
  // one. A host with no memory is not a reading, it is a broken query.
  assertThrows(
    () =>
      parseRow(PsVmHostRow, {
        Name: "hv1",
        LogicalProcessorCount: 8,
        VirtualMachinePath: "C:\\VMs",
        FreeMemoryBytes: 8589934592,
        VmVolumeFreeBytes: 107374182400,
      }, "host record"),
    Error,
    "did not match the expected shape",
  );
});

Deno.test("parse failures name the field, never the value", () => {
  try {
    parseRow(PsVmRow, {
      Name: "SECRET-VM-NAME",
      State: "Running",
      Status: "OK",
      Generation: "two",
      ProcessorCount: 2,
      NestedVirtualization: false,
      Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
      Adapters: [],
      DiskPaths: [],
      SecureBoot: "On",
      MemoryAssigned: 1,
    }, "VM record");
    throw new Error("should have thrown");
  } catch (e) {
    const msg = String(e);
    assertStringIncludes(msg, "Generation");
    // The offending row must not be echoed back into a message that lands in
    // a log or a resource.
    assertEquals(msg.includes("SECRET-VM-NAME"), false);
  }
});

Deno.test("remote stderr is classified, never echoed", () => {
  const leaky =
    "ssh: connect to host hv-01.corp.example port 22: Connection refused";
  const verdict = classifyRemote(leaky);
  assertEquals(verdict, "connection-failed");
  assertEquals(verdict.includes("hv-01"), false);
});

Deno.test("an unrecognised failure yields a verdict, not a sample", () => {
  const v = classifyRemote("C:\\ClusterStorage\\Volume1\\vm.vhdx is haunted");
  assertEquals(v, "unclassified");
  assertEquals(v.includes("vhdx"), false);
});

Deno.test("host strings that would redirect the connection are refused", () => {
  // ssh honours the LAST userinfo section, so a host carrying `user@` quietly
  // sends the connection somewhere else. A leading dash is read as an option.
  for (
    const bad of [
      "attacker@elsewhere",
      "-oProxyCommand=curl evil",
      "host with space",
      "ssh://host",
      "host:22",
      "host\nnewline",
    ]
  ) {
    assertEquals(
      GlobalArgsSchema.safeParse({ host: bad, sshUser: "admin" }).success,
      false,
    );
  }
});

Deno.test("ordinary hosts still parse", () => {
  for (const ok of ["hv1", "hv-01.lan", "10.0.0.5", "[fe80::1]"]) {
    assertEquals(
      GlobalArgsSchema.safeParse({ host: ok, sshUser: "admin" }).success,
      true,
    );
  }
});

Deno.test("user strings that would smuggle an option are refused", () => {
  for (const bad of ["-oProxyCommand=x", "a b", "u@h", ""]) {
    assertEquals(
      GlobalArgsSchema.safeParse({ host: "hv1", sshUser: bad }).success,
      false,
    );
  }
});

Deno.test("create and remove no longer share one description", () => {
  // They shared a schema, so removeCheckpoint published the exact inverse of
  // the truth: that the checkpoint must NOT already exist.
  const create = z.toJSONSchema(CheckpointArgsSchema) as {
    properties: Record<string, { description: string }>;
  };
  const remove = z.toJSONSchema(RemoveCheckpointArgsSchema) as {
    properties: Record<string, { description: string }>;
  };
  assertStringIncludes(create.properties.name.description, "Must not already");
  assertStringIncludes(remove.properties.name.description, "Must already");
});

Deno.test("deleting a running VM needs the power-off acknowledged", () => {
  const args = z.toJSONSchema(DeleteArgsSchema) as {
    properties: Record<string, { description: string }>;
  };
  assertStringIncludes(
    args.properties.confirmForcePowerOff.description,
    "any state other than Off",
  );
  // Off by default: the acknowledgement has to be an act, not an inheritance.
  assertEquals(
    DeleteArgsSchema.parse({
      vmName: "a",
      confirmName: "a",
    }).confirmForcePowerOff,
    false,
  );
});

// --- security review round 3 -----------------------------------------------

Deno.test("wildcard names are refused everywhere a target is named", () => {
  // `Remove-VM -Name *` selects every machine on the host. Quoting does not
  // help: the string is well-formed, it just means "all of them".
  for (const bad of ["*", "?", "vm-[0-9]", "web*", "]"]) {
    assertEquals(VmNameArgs.safeParse({ vmName: bad }).success, false);
    assertEquals(
      CheckpointArgsSchema.safeParse({ vmName: "ok", name: bad }).success,
      false,
    );
    assertEquals(
      RemoveCheckpointArgsSchema.safeParse({ vmName: "ok", name: bad }).success,
      false,
    );
  }
});

Deno.test("a wildcard cannot be confirmed twice to satisfy a guard", () => {
  // This is why the wildcard check belongs in the schema and not in the
  // guard: confirmName === vmName is trivially true for "*", so the guard
  // would have confirmed the caller's intent to destroy the whole host.
  assertEquals(
    DeleteArgsSchema.safeParse({ vmName: "*", confirmName: "*" }).success,
    false,
  );
  assertEquals(
    RestoreArgsSchema.safeParse({
      vmName: "vm",
      name: "*",
      confirmDiscardSince: "*",
    }).success,
    false,
  );
});

Deno.test("control characters are refused in names", () => {
  // NUL matters specifically: resource IDs digest their parts joined by NUL,
  // so a name allowed to contain one could move the boundary and make two
  // different names produce a single ID.
  for (const bad of ["a\u0000b", "a\nb", "a\tb", "a\u007fb"]) {
    assertEquals(VmNameArgs.safeParse({ vmName: bad }).success, false);
  }
});

Deno.test("ordinary names still pass", () => {
  for (const ok of ["web01", "Web Server 01", "db_primary", "vm.test"]) {
    assertEquals(VmNameArgs.safeParse({ vmName: ok }).success, true);
  }
});

Deno.test("a missing collection is an error, not zero found", () => {
  // `top.vms ?? []` turned a truncated response into "this host runs no VMs".
  assertThrows(
    () =>
      parseRow(DiscoverEnvelope, {
        host: {
          Name: "hv1",
          LogicalProcessorCount: 8,
          MemoryCapacity: 1,
          VirtualMachinePath: "C:\\VMs",
          FreeMemoryBytes: 8589934592,
          VmVolumeFreeBytes: 107374182400,
        },
        switches: [],
      }, "discover envelope"),
    Error,
    "did not match the expected shape",
  );
});

Deno.test("an empty collection is still fine", () => {
  const ok = parseRow(DiscoverEnvelope, {
    host: {
      Name: "hv1",
      LogicalProcessorCount: 8,
      MemoryCapacity: 1,
      VirtualMachinePath: "C:\\VMs",
      FreeMemoryBytes: 8589934592,
      VmVolumeFreeBytes: 107374182400,
    },
    vms: [],
    switches: [],
  }, "discover envelope");
  assertEquals(ok.vms.length, 0);
});

Deno.test("a malformed state probe is not read as 'no such VM'", () => {
  // delete verifies itself by asking this question, so a broken probe that
  // answered "absent" would confirm a deletion that never happened.
  assertThrows(
    () => parseRow(PsStateRow, {}, "VM state probe"),
    Error,
    "did not match the expected shape",
  );
  // An explicit null still means absent.
  assertEquals(parseRow(PsStateRow, { state: null }, "probe").state, null);
});

Deno.test("disk deletion proof must account for every disk", () => {
  assertThrows(
    () =>
      parseRow(
        DiskDeleteEnvelope,
        { folder: "absent", diskCount: 2 },
        "disk envelope",
      ),
    Error,
    "did not match the expected shape",
  );
});

// --- security review round 5 ---------------------------------------------

Deno.test("id framing cannot be forged by part contents", () => {
  // The NUL join was unambiguous only while every part was NUL-free, which
  // held for caller-supplied names and never held for names discovered on
  // the host. Length prefixes read the boundary before the content.
  assertEquals(frameParts(["ab", "c"]) === frameParts(["a", "bc"]), false);
  assertEquals(frameParts(["a-b"]) === frameParts(["a", "b"]), false);
  assertEquals(frameParts(["1:x"]) === frameParts(["1", "x"]), false);
});

Deno.test("framing introduces no control characters", () => {
  const framed = frameParts(["host", "vm name", "cp"]);
  for (const ch of framed) {
    const code = ch.charCodeAt(0);
    assertEquals(code >= 0x20 && code !== 0x7f, true);
  }
});

Deno.test("remote names are held to the same rule as caller names", () => {
  // These feed resource IDs, so a host reporting a control character or a
  // wildcard must not have it reach an identifier.
  const bads = ["a" + String.fromCharCode(0) + "b", "*", "vm\nname"];
  for (const bad of bads) {
    assertEquals(
      PsVmRow.safeParse({
        Name: bad,
        State: "Running",
        Status: "OK",
        Generation: 2,
        ProcessorCount: 1,
        NestedVirtualization: false,
        Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
        Adapters: [],
        DiskPaths: [],
        SecureBoot: "On",
        MemoryAssigned: 1,
      }).success,
      false,
    );
  }
});

Deno.test("state text in messages comes from a closed set", () => {
  assertEquals(safeState("Running"), "Running");
  assertEquals(safeState(null), "absent");
  // A host cannot choose the words that end up in a log line.
  assertEquals(
    safeState("Running\n\nATTACKER CONTROLLED"),
    "unrecognised-state",
  );
  assertEquals(safeState("../../etc/passwd"), "unrecognised-state");
});

Deno.test("the output cap is a byte limit, not a time limit", () => {
  // A host that never stops talking should hit a byte cap, not a heap
  // limit. The timeout bounds how LONG it runs, not how much it can send.
  assertEquals(MAX_OUTPUT_BYTES, 4 * 1024 * 1024);
});

Deno.test("checkpoint names match the way PowerShell matches them", () => {
  // -Name is case-insensitive on the host, so a case-sensitive === here
  // asked a different question: a VM holding "Nightly" passed a uniqueness
  // precheck for "nightly", and the cmdlet then acted on whichever it found.
  const rows = [{ Name: "Nightly" }, { Name: "weekly" }];
  assertEquals(matchCheckpoints(rows, "nightly").length, 1);
  assertEquals(matchCheckpoints(rows, "NIGHTLY").length, 1);
  assertEquals(matchCheckpoints(rows, "missing").length, 0);
});

Deno.test("an ambiguous checkpoint name is detectable, not guessed", () => {
  const rows = [{ Name: "Nightly" }, { Name: "nightly" }];
  // Two matches means the caller confirmed a name, not a choice.
  assertEquals(matchCheckpoints(rows, "NightLy").length, 2);
});

Deno.test("invisible characters cannot enter a name", () => {
  const bads = [
    "a" + String.fromCharCode(0x85) + "b",
    "a" + String.fromCharCode(0x2028) + "b",
    "a" + String.fromCharCode(0x202e) + "b",
    "a" + String.fromCharCode(0x200b) + "b",
    "a" + String.fromCharCode(0xfeff) + "b",
  ];
  for (const bad of bads) {
    assertEquals(VmNameArgs.safeParse({ vmName: bad }).success, false);
  }
});

// --- security review round 7 ---------------------------------------------

Deno.test("disk proof requires coverage, not just a matching count", () => {
  // Three results for three disks can still be indices 0, 0, 1 -- the
  // totals agree while disk 2 is unaccounted for.
  const dup = DiskDeleteEnvelope.parse({
    folder: "absent",
    diskCount: 3,
    results: [
      { index: 0, removed: true },
      { index: 0, removed: true },
      { index: 1, removed: true },
    ],
  });
  const seen = new Set(dup.results.map((r) => r.index));
  assertEquals(seen.size === dup.diskCount, false);
});

Deno.test("uptime and parent are required, not optional", () => {
  // optional() let a response that omitted the field read as "unknown"
  // rather than "incomplete" -- the same lie as a zeroed capacity.
  assertThrows(
    () =>
      parseRow(PsVmRow, {
        Name: "vm1",
        State: "Running",
        Status: "OK",
        Generation: 2,
        ProcessorCount: 1,
        NestedVirtualization: false,
        Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
        Adapters: [],
        DiskPaths: [],
        SecureBoot: "On",
        MemoryAssigned: 1,
      }, "VM record"),
    Error,
    "did not match the expected shape",
  );
  // A null uptime is legitimate for a stopped machine.
  const ok = parseRow(PsVmRow, {
    Name: "vm1",
    State: "Off",
    Status: "OK",
    Generation: 2,
    ProcessorCount: 1,
    NestedVirtualization: false,
    Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    Adapters: [],
    DiskPaths: [],
    SecureBoot: "On",
    MemoryAssigned: 1,
    Uptime: null,
  }, "VM record");
  assertEquals(ok.Uptime, null);
});

Deno.test("a root checkpoint has no parent, a broken row has no field", () => {
  const root = parseRow(PsCheckpointRow, {
    VMName: "vm1",
    Name: "base",
    CheckpointType: "Standard",
    CreationTime: "2026-01-01T00:00:00Z",
    ParentSnapshotName: null,
  }, "checkpoint record");
  assertEquals(root.ParentSnapshotName, null);
  assertThrows(
    () =>
      parseRow(PsCheckpointRow, {
        VMName: "vm1",
        Name: "base",
        CheckpointType: "Standard",
        CreationTime: "2026-01-01T00:00:00Z",
      }, "checkpoint record"),
    Error,
  );
});

Deno.test("no remote state reaches a message unscreened", async () => {
  // Three of these were fixed one round and a fourth was missed because it
  // was worded differently. Assert the property over the source instead of
  // trusting that every site was found by eye.
  const src = await readHypervSource();
  const bare = src.match(/\$\{(?:before|after)\}/g) ?? [];
  assertEquals(bare.length, 0);
});

// --- security review round 9 ---------------------------------------------

Deno.test("a timestamp is one of two forms or it is rejected", () => {
  const base = {
    VMName: "vm1",
    Name: "cp",
    CheckpointType: "Standard",
    ParentSnapshotName: null,
  };
  // Both real forms pass.
  for (
    const t of [
      "2028-02-29T00:00:00Z",
      "/Date(1234567890000)/",
      "2026-01-01T00:00:00Z",
    ]
  ) {
    assertEquals(
      PsCheckpointRow.safeParse({ ...base, CreationTime: t }).success,
      true,
    );
  }
  // Anything else is a broken response, not a missing date. Accepting it
  // and letting dotNetDate return null stored "no creation time" for a
  // value that was never a time at all.
  for (const t of ["Unknown", "", "2026", "later"]) {
    assertEquals(
      PsCheckpointRow.safeParse({ ...base, CreationTime: t }).success,
      false,
    );
  }
});

Deno.test("the destination cannot be rewritten by ambient ssh config", () => {
  // A Host block in ssh_config can rewrite HostName, and canonicalisation
  // can rewrite it again -- so a validated host could still resolve to a
  // different machine, which for a model carrying delete is the whole
  // ballgame. Both are pinned on the command line.
  const args = sshArgs(
    { host: "hv1", sshUser: "admin", port: 22, sshTimeoutSec: 30 },
    "BASE64",
  ).join(" ");
  assertStringIncludes(args, "HostName=hv1");
  assertStringIncludes(args, "CanonicalizeHostname=no");
});

Deno.test("the transport refuses everything it should, by property", () => {
  const args = sshArgs(
    { host: "hv1", sshUser: "admin", port: 2222, sshTimeoutSec: 30 },
    "BASE64",
  );
  const opt = (name: string) => {
    const i = args.indexOf("-o");
    let at = i;
    while (at !== -1) {
      if (args[at + 1]?.startsWith(name + "=")) return args[at + 1];
      at = args.indexOf("-o", at + 1);
    }
    return undefined;
  };
  // Asserted by option name, not argv position, so reordering cannot make
  // this pass while the guarantee is gone.
  assertEquals(opt("StrictHostKeyChecking"), "StrictHostKeyChecking=yes");
  assertEquals(opt("ControlMaster"), "ControlMaster=no");
  assertEquals(opt("ControlPath"), "ControlPath=none");
  assertEquals(opt("ProxyCommand"), "ProxyCommand=none");
  assertEquals(opt("PermitLocalCommand"), "PermitLocalCommand=no");
  assertEquals(opt("ForwardAgent"), "ForwardAgent=no");
  assertEquals(opt("ClearAllForwardings"), "ClearAllForwardings=yes");
  assertEquals(
    opt("PreferredAuthentications"),
    "PreferredAuthentications=publickey",
  );
  assertEquals(opt("PasswordAuthentication"), "PasswordAuthentication=no");
  // The destination is last and preceded by `--`, so it can never be read as
  // an option however it was spelled.
  assertEquals(args[args.length - 3], "--");
  assertEquals(args[args.length - 2], "admin@hv1");
});

// --- security review round 10 --------------------------------------------

Deno.test("a pattern-shaped non-date is rejected, not stored as null", () => {
  const base = {
    VMName: "vm1",
    Name: "cp",
    CheckpointType: "Standard",
    ParentSnapshotName: null,
  };
  // Matches ISO_DATE and names no real instant. Shape is not enough.
  for (
    const t of [
      "2026-02-30T00:00:00Z",
      "2026-02-29T00:00:00Z",
      "2026-13-45T99:99:99Z",
      "0000-00-00T00:00:00Z",
    ]
  ) {
    assertEquals(
      PsCheckpointRow.safeParse({ ...base, CreationTime: t }).success,
      false,
    );
  }
  // Real ones still pass.
  for (const t of ["/Date(1234567890000)/", "2026-01-01T00:00:00Z"]) {
    assertEquals(
      PsCheckpointRow.safeParse({ ...base, CreationTime: t }).success,
      true,
    );
  }
});

Deno.test("the embedded PowerShell carries no backtick", async () => {
  // A backtick inside the PowerShell terminates the JS template literal it
  // lives in. That has broken this file twice, both times in a comment,
  // and both times the failure looked like a TypeScript syntax error
  // hundreds of lines away from the cause.
  const src = await readHypervSource();
  for (const line of src.split("\n")) {
    const t = line.trim();
    if (t.startsWith("#")) assertEquals(t.includes("`"), false);
  }
});

// --- security review round 11 --------------------------------------------

Deno.test("identity includes the account, not just host and port", async () => {
  // Hyper-V shows an unprivileged account a subset, so two configurations
  // differing only by user expose different inventories and must not
  // overwrite each other.
  const a = targetKey({ host: "hv1", sshUser: "admin", port: 22 });
  // Values from 8d7a6ba, before the SSH argument rename.
  assertEquals(a, "admin@hv1:22");
  assertEquals(
    await resourceId(a, "vm", "vm1"),
    "vm--admin-hv1-22--vm1-7b0345e7db07f055acd91404991d307baab2a5ee34361b637307535ad279d332",
  );
  const b = targetKey({ host: "hv1", sshUser: "readonly", port: 22 });
  assertEquals(a === b, false);
});

Deno.test("unpaired surrogates cannot collapse two names into one id", () => {
  // TextEncoder maps every lone surrogate to the same replacement char
  // before hashing, and slugPart drops them all -- so two different
  // malformed names would have produced one identical ID.
  const lone1 = "vm" + String.fromCharCode(0xd800);
  const lone2 = "vm" + String.fromCharCode(0xd801);
  assertEquals(VmNameArgs.safeParse({ vmName: lone1 }).success, false);
  assertEquals(VmNameArgs.safeParse({ vmName: lone2 }).success, false);
  // A well-formed pair is a real character and stays allowed.
  assertEquals(VmNameArgs.safeParse({ vmName: "vm-load" }).success, true);
});

Deno.test("stored remote text is bounded and screened", () => {
  const ok = RemoteText(16);
  assertEquals(ok.safeParse("Operating normally").success, false);
  assertEquals(ok.safeParse("Running").success, true);
  // Control and line-separator characters cannot reach a stored field,
  // and one of these fields is a datastore TAG -- a queryable index,
  // not an opaque blob.
  assertEquals(
    ok.safeParse("a" + String.fromCharCode(0x2028) + "b").success,
    false,
  );
  assertEquals(
    ok.safeParse("a" + String.fromCharCode(0x1b) + "b").success,
    false,
  );
});

// --- security review round 13 --------------------------------------------

Deno.test("stored remote text refuses the same families names do", () => {
  // These were added to SafeName and not to RemoteText, leaving the gap
  // open on the class of strings that is actually remote-controlled --
  // including the queryable state tag.
  const t = RemoteText(64);
  assertEquals(
    t.safeParse("a" + String.fromCharCode(0x202e) + "b").success,
    false,
  );
  assertEquals(
    t.safeParse("a" + String.fromCharCode(0x200b) + "b").success,
    false,
  );
  assertEquals(t.safeParse("a" + String.fromCharCode(0xd800)).success, false);
  assertEquals(t.safeParse("Operating normally").success, true);
});

Deno.test("impossible hardware values are rejected, not stored", () => {
  // The comment claimed a zero-memory host is not a plausible reading of
  // reality while the schema accepted it -- the gap between saying a thing
  // and enforcing it.
  const base = {
    Name: "hv1",
    LogicalProcessorCount: 8,
    MemoryCapacity: 1,
    VirtualMachinePath: "C:\\VMs",
    FreeMemoryBytes: 8589934592,
    VmVolumeFreeBytes: 107374182400,
  };
  assertEquals(PsVmHostRow.safeParse(base).success, true);
  assertEquals(
    PsVmHostRow.safeParse({ ...base, MemoryCapacity: 0 }).success,
    false,
  );
  assertEquals(
    PsVmHostRow.safeParse({ ...base, LogicalProcessorCount: 0 }).success,
    false,
  );
});

Deno.test("Hyper-V has two generations and no others", () => {
  const vm = {
    Name: "vm1",
    State: "Running",
    Status: "OK",
    ProcessorCount: 2,
    NestedVirtualization: false,
    Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    Adapters: [],
    DiskPaths: [],
    SecureBoot: "On",
    MemoryAssigned: 1,
    Uptime: null,
  };
  assertEquals(PsVmRow.safeParse({ ...vm, Generation: 2 }).success, true);
  assertEquals(PsVmRow.safeParse({ ...vm, Generation: 7 }).success, false);
  assertEquals(PsVmRow.safeParse({ ...vm, ProcessorCount: 0 }).success, false);
});

Deno.test("every mutating verb resolves exactly one VM first", async () => {
  // delete learned this and the others did not, so start, stop and the
  // checkpoint verbs acted on whichever match the host picked. Assert the
  // property over the source: any cmdlet that mutates must be handed the
  // resolved object, never a name for the host to resolve a second time.
  const src = await readHypervSource();
  for (
    const bad of [
      "Start-VM -Name",
      "Stop-VM -Name ${",
      "Restore-VMSnapshot -VMName",
      "Remove-VMSnapshot -VMName",
    ]
  ) {
    assertEquals(src.includes(bad), false);
  }
  // And the guard itself appears once per mutating verb plus its definition.
  const uses = src.split("resolveOneVm(").length - 1;
  assertEquals(uses >= 6, true);
});

// --- security review round 15 --------------------------------------------

Deno.test("one envelope means exactly one", () => {
  // asArray(raw)[0] took the first of any number and discarded the rest
  // unseen, so a stray Write-Output made a response look valid.
  assertEquals(oneEnvelope('{"a":1}', "x").a, 1);
  assertThrows(() => oneEnvelope("[]", "x"), Error, "got 0");
  assertThrows(
    () => oneEnvelope('[{"a":1},{"b":2}]', "x"),
    Error,
    "got 2",
  );
});

Deno.test("a JSON array of non-objects is an error, not empty records", () => {
  // A cast would have let these through and every field read downstream
  // would be undefined rather than a failure.
  assertThrows(() => asArray("[1,2,3]"), Error, "expected a JSON object");
  assertThrows(() => asArray('["a"]'), Error, "expected a JSON object");
  assertEquals(asArray('{"a":1}').length, 1);
});

Deno.test("an unknown switch type is rejected, not relabelled", () => {
  // Inventing Type7 for an unrecognised enum stored malformed data under
  // a plausible-looking label.
  assertEquals(
    PsSwitchRow.safeParse({ Name: "lan", SwitchType: 2 }).success,
    true,
  );
  assertEquals(
    PsSwitchRow.safeParse({ Name: "lan", SwitchType: 7 }).success,
    false,
  );
  assertEquals(
    PsSwitchRow.safeParse({ Name: "lan", SwitchType: -1 }).success,
    false,
  );
});

Deno.test("disk ownership fails closed, in the script that decides it", async () => {
  const src = await readHypervSource();
  // An unreadable chain or an over-long one must refuse, never fall back
  // to treating an unreadable parent as "no parent".
  assertStringIncludes(src, 'throw "hyperv-delete:disk-chain-unreadable"');
  assertStringIncludes(src, 'throw "hyperv-delete:disk-chain-too-deep"');
  assertEquals(src.includes("catch { $next = $null }"), false);
});

// --- security review round 16 --------------------------------------------

Deno.test("a self-duplicate disk is refused before anything is removed", async () => {
  // The README promised "the same file added twice" was refused and only
  // other-VM sharing was ever implemented. Undetected, the first pass
  // deletes the file and the second reports a failure for a disk already
  // gone -- after Remove-VM, with nothing left to abort into.
  const src = await readHypervSource();
  assertStringIncludes(src, "hyperv-delete:disk-attached-twice");
  // Both refusals must precede the removal, not follow it.
  const guard = src.indexOf("hyperv-delete:disk-attached-twice");
  const removal = src.indexOf("Remove-VM -VM $vm -Force");
  assertEquals(guard < removal && guard !== -1, true);
});

Deno.test("a genuine read failure is not swallowed as an overflow", async () => {
  // Catching every stream error meant a broken transport ended the read
  // quietly and handed back a partial response, which the caller then
  // treated as complete. For a method that proves a deletion by reading a
  // response, that is the worst available outcome.
  const src = await readHypervSource();
  assertStringIncludes(src, "reading the remote response failed");
  assertEquals(src.includes("} catch {\n    // The stream dies"), false);
});

// --- adversarial pass: concurrency and partial failure --------------------

Deno.test("nothing past the point of no return may throw", async () => {
  // Get-OtherDiskSet fails CLOSED by design, which is right before
  // Remove-VM and catastrophic after it: a transient Get-VHD failure on an
  // unrelated VM would abort the script with the VM already gone and disks
  // already deleted, returning only a generic transport error. The caller
  // would never learn the VM was destroyed.
  const src = await readHypervSource();
  const removal = src.indexOf("Remove-VM -VM $vm -Force");
  // Up to the method that sends it: the delete script ends before deleteVm.
  const after = src.slice(
    removal,
    src.indexOf("async function deleteVm", removal),
  );
  const loop = after.indexOf("for ($i = 0; $i -lt $disks.Count");
  assertEquals(loop > 0, true);
  // The ownership re-check inside the loop must be wrapped.
  const body = after.slice(loop, loop + 2400);
  assertStringIncludes(body, "try {");
  assertStringIncludes(body, "$blocked = $true");
});

Deno.test("a finished command is never reported as cancelled", async () => {
  // Promise.all resolves only once child.status has, so the process has
  // already exited by then -- possibly cleanly, with a valid response in
  // hand. A cancellation firing in that window says nothing about the
  // remote work, and for a mutation would discard the proof it succeeded.
  const src = await readHypervSource();
  // Target the THROW, not the comment that explains it.
  const at = src.indexOf(
    'throw new Error("cancelled before the remote command completed")',
  );
  assertEquals(at > 0, true);
  // The abort classification must sit inside a non-zero-exit branch, so a
  // clean exit with a valid response is never relabelled as a cancellation.
  const before = src.slice(Math.max(0, at - 400), at);
  assertStringIncludes(before, "status.code !== 0");
});

Deno.test("an irreversible success is never reported as a bare failure", async () => {
  const src = await readHypervSource();
  // If the confirming read fails, the message must still say the VM was
  // deleted -- the envelope already proved it one line earlier.
  assertStringIncludes(src, "WAS deleted and its disks were accounted for");
});

// --- adversarial pass: the compromised host --------------------------------

Deno.test("measurements must be finite and physically possible", () => {
  const vm = {
    Name: "vm1",
    State: "Running",
    Status: "OK",
    Generation: 2,
    ProcessorCount: 1,
    NestedVirtualization: false,
    Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    Adapters: [],
    DiskPaths: [],
    SecureBoot: "On",
    MemoryAssigned: 1,
  };
  // A VM running for a negative amount of time, or 1e308 seconds.
  assertEquals(
    PsVmRow.safeParse({ ...vm, Uptime: { TotalSeconds: -99999999 } }).success,
    false,
  );
  assertEquals(
    PsVmRow.safeParse({ ...vm, Uptime: { TotalSeconds: 1e308 } }).success,
    false,
  );
  assertEquals(
    PsVmRow.safeParse({ ...vm, Uptime: { TotalSeconds: 3600 } }).success,
    true,
  );
  // A hypervisor with 9007199254740991 processors is a broken response.
  const host = {
    Name: "hv1",
    LogicalProcessorCount: 8,
    MemoryCapacity: 1,
    VirtualMachinePath: "C:\\VMs",
    FreeMemoryBytes: 8589934592,
    VmVolumeFreeBytes: 107374182400,
  };
  assertEquals(
    PsVmHostRow.safeParse({ ...host, LogicalProcessorCount: 9007199254740991 })
      .success,
    false,
  );
  assertEquals(
    PsVmHostRow.safeParse({ ...host, MemoryCapacity: 1e308 }).success,
    false,
  );
});

Deno.test("a timestamp without a zone is refused, not localised", () => {
  // new Date("2026-01-01T23:30:00") parses as the PROCESS LOCAL time, so a
  // zone-less value made createdAt depend on where the sweep ran and
  // whether it was daylight saving -- while reading as authoritative UTC.
  assertEquals(dotNetDate("2026-01-01T23:30:00"), null);
  assertEquals(
    dotNetDate("2026-01-01T23:30:00Z"),
    "2026-01-01T23:30:00.000Z",
  );
  assertEquals(
    dotNetDate("2026-01-01T23:30:00+05:00"),
    "2026-01-01T18:30:00.000Z",
  );
});

Deno.test("a real instant still has to be a plausible one", () => {
  const base = {
    VMName: "vm1",
    Name: "cp",
    CheckpointType: "Standard",
    ParentSnapshotName: null,
  };
  // The maximum instant JS can represent decodes to the year 275760.
  assertEquals(
    PsCheckpointRow.safeParse({
      ...base,
      CreationTime: "/Date(8640000000000000)/",
    }).success,
    false,
  );
  assertEquals(
    PsCheckpointRow.safeParse({
      ...base,
      CreationTime: "/Date(1767225600000)/",
    }).success,
    true,
  );
});

Deno.test("one response cannot flood the datastore", () => {
  // Every record individually clean, the aggregate a flood: the only
  // previous limit was a 4 MiB transcript cap and a minimal VM object is
  // about 100 bytes.
  const vm = {
    Name: "vm1",
    State: "Running",
    Status: "OK",
    Generation: 2,
    ProcessorCount: 1,
    NestedVirtualization: false,
    Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    Adapters: [],
    DiskPaths: [],
    SecureBoot: "On",
    MemoryAssigned: 1,
    Uptime: null,
  };
  const many = Array.from({ length: 2049 }, (_, i) => ({
    ...vm,
    Name: `vm${i}`,
  }));
  assertEquals(
    DiscoverEnvelope.safeParse({
      host: {
        Name: "hv1",
        LogicalProcessorCount: 8,
        MemoryCapacity: 1,
        VirtualMachinePath: "C:\\VMs",
        FreeMemoryBytes: 8589934592,
        VmVolumeFreeBytes: 107374182400,
      },
      vms: many,
      switches: [],
    }).success,
    false,
  );
});

Deno.test("two normalization forms read the same but get two IDs", async () => {
  // NFC vs NFD render identically, and Windows keeps them as two different
  // files or VM names. The slug reads the same; the digest keeps them apart,
  // so one record never overwrites the other.
  const nfc: string = "C:\\vm\\caf\u00e9.vhdx";
  const nfd: string = "C:\\vm\\cafe\u0301.vhdx";
  assertEquals(nfc.length === nfd.length, false);
  assertEquals(slugPart(nfc), slugPart(nfd));
  assert(frameParts([nfc]) !== frameParts([nfd]));
  const t = "admin@hv.example:22";
  const a = await resourceId(t, "diskdelete", nfc);
  const b = await resourceId(t, "diskdelete", nfd);
  assert(a !== b);
  // Same readable part, different digest.
  assertEquals(a.slice(0, a.lastIndexOf("-")), b.slice(0, b.lastIndexOf("-")));
  // An NFC name keeps the ID it had before (unchanged framing).
  assertEquals(frameParts(["web01"]), "5:web01");
  // A lone surrogate would merge with U+FFFD in UTF-8: refused.
  assertThrows(() => frameParts(["a\ud800"]), Error, "well-formed");
});

// --- adversarial pass: Windows and PowerShell semantics -------------------

Deno.test("checkpoint probes list and filter, never -Name a new name", async () => {
  // Get-VMSnapshot -Name follows Get-VM -Name: it FAILS when nothing
  // matches rather than returning empty. With -ErrorAction Stop that made
  // the normal case -- a genuinely new checkpoint name -- a terminating
  // error, so every legitimate checkpoint would have failed and only a
  // real collision would have proceeded. Exactly backwards.
  const src = await readHypervSource();
  assertEquals(src.includes("Get-VMSnapshot -VM $vm -Name"), false);
  assertStringIncludes(
    src,
    "$all = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)",
  );
});

Deno.test("disk deletion collects the chain, not just the attached leaf", async () => {
  // A checkpointed VM has its drive repointed at an .avhdx; the base .vhdx
  // holding the data becomes a read-only parent. Collecting only the
  // attached path meant deleting the wrong file and orphaning the right
  // one, while still reporting success.
  const src = await readHypervSource();
  const at = src.indexOf("foreach ($attached in");
  assertEquals(at > 0, true);
  const body = src.slice(at, at + 900);
  // The whole chain (disk and parents) from the shared walk.
  assertStringIncludes(body, "Get-DeleteChain $attached");
  assertStringIncludes(DiskChain, "ParentPath");
  // And the whole collection must precede the removal.
  assertEquals(at < src.indexOf("Remove-VM -VM $vm -Force"), true);
  // No collapse: the self-duplicate guard (by identity) refuses any file
  // seen twice, so there is nothing to deduplicate.
  assertEquals(src.indexOf("$disks = @($disks | Select-Object -Unique)"), -1);
  assert(src.indexOf("$selfDup += $n") > 0);
});

Deno.test("a pass-through disk is skipped, not treated as a broken chain", async () => {
  // Physical disks are addressed by number and have no Path. Feeding null
  // to Get-VHD is a binding failure that the fail-closed catch would turn
  // into a host-wide refusal to delete ANY VM\u0027s disks.
  const src = await readHypervSource();
  assertStringIncludes(src, "if (-not $p) { continue }");
});

// --- security review round 19 --------------------------------------------

Deno.test("a graceful stop passes no force flag at all", async () => {
  // The default branch used to emit -Force anyway. Microsoft documents
  // Stop-VM -Force as forcing shutdown after five minutes, or immediately
  // when the guest is locked -- so the documented "graceful by default"
  // was quietly the dangerous option.
  const src = await readHypervSource();
  assertStringIncludes(
    src,
    'Stop-VM -VM $vm${args.force ? " -TurnOff -Force" : ""}',
  );
  // The forced form must remain reachable only behind the flag.
  assertStringIncludes(src, "-TurnOff -Force");
});

Deno.test("no bare Test-Path survives after the point of no return", async () => {
  // Test-Path THROWS under $ErrorActionPreference=Stop on an unreadable or
  // disconnected path. Both calls run after Remove-VM, so an uncaught one
  // aborts with the VM destroyed and no envelope returned.
  const src = await readHypervSource();
  const removal = src.indexOf("Remove-VM -VM $vm -Force");
  assertEquals(removal > 0, true);
  // Up to the method that sends it: the delete script ends before deleteVm.
  const after = src.slice(
    removal,
    src.indexOf("async function deleteVm", removal),
  );
  // Every Test-Path after the removal must sit inside a try. Comment lines
  // are skipped -- the point is what executes, not what is described.
  for (const line of after.split("\n")) {
    if (!line.includes("Test-Path")) continue;
    if (line.trim().startsWith("#")) continue;
    assertStringIncludes(line, "try");
  }
});

Deno.test("VM-only delete has no disk ownership or duplicate checks", () => {
  const script = renderDeleteScript({
    vmName: "fixture-win01",
    confirmName: "fixture-win01",
    deleteDisks: false,
    confirmForcePowerOff: true,
  });
  for (
    const diskGuard of [
      "Normalise-Path",
      "Get-OtherDiskSet",
      "$disks",
      "$shared",
      "$selfDup",
    ]
  ) {
    assertEquals(script.includes(diskGuard), false, diskGuard);
  }
  assertStringIncludes(script, "Remove-VM -VM $vm -Force");
  assertStringIncludes(script, "diskCount = 0");
});

Deno.test("delete protects every other VM's checkpoint disks, chosen by VM ID", () => {
  const script = renderDeleteScript({
    vmName: "fixture-win01",
    confirmName: "fixture-win01",
    deleteDisks: true,
    confirmForcePowerOff: true,
  });
  const other = script.split("function Get-OtherDiskSet {")[1].split(
    "return ,$set",
  )[0];
  // The same rule Find-AttachedDisk uses, defined in the script itself.
  assertStringIncludes(script, VmDrivePaths.trim());
  assertStringIncludes(
    other,
    "foreach ($other in @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -ne $vm.Id }))",
  );
  assertStringIncludes(other, "Get-VmDrivePaths $other");
  // Not by name: a second VM with the same name would be skipped.
  assertFalse(other.includes("$_.Name -ne"));
  assertFalse(script.includes("$name = $vm.Name"));
  // Both ownership checks use it: before Remove-VM and per disk after.
  assertEquals(script.split("= Get-OtherDiskSet").length - 1, 2);
});

Deno.test("disk deletion script is pinned (base-disk guard, classified refusals)", async () => {
  const script = renderDeleteScript({
    vmName: "fixture-win01",
    confirmName: "fixture-win01",
    deleteDisks: true,
    confirmForcePowerOff: true,
  });
  // It runs as host work (hyperv-split wave 2), and since wave 3 it ends by
  // removing the VM's own folder when that holds no file.
  assertEquals(
    await sha256Hex(unwrapHostWork(script)),
    "4999f388cb8142ae76a859428af3e7bd4e62beb5b0df6c9a26ce94140f83a116",
  );
});

Deno.test("provisioning disk ownership checks walk current and checkpoint chains", async () => {
  const source = await readHypervSource();
  const walk = source.split("function Find-AttachedDisk(")[1].split(
    "async function deleteDisk(",
  )[0];
  assertStringIncludes(walk, "Get-VM -ErrorAction Stop");
  // The drive rule is the shared Get-VmDrivePaths: current and checkpoint.
  assertStringIncludes(walk, "foreach ($drivePath in @(Get-VmDrivePaths $vm))");
  assertStringIncludes(
    VmDrivePaths,
    "Get-VMHardDiskDrive -VM $vm -ErrorAction Stop",
  );
  assertStringIncludes(
    VmDrivePaths,
    "foreach ($snapshot in @(Get-VMSnapshot -VM $vm -ErrorAction Stop))",
  );
  assertStringIncludes(
    VmDrivePaths,
    "Get-VMHardDiskDrive -VMSnapshot $snapshot -ErrorAction Stop",
  );
  // The chain walk is the shared Get-DiskChain.
  assertStringIncludes(walk, "foreach ($link in (Get-DiskChain $drivePath))");
  assertStringIncludes(
    DiskChain,
    "if ($chain.Count -gt 32) { throw 'disk chain too deep' }",
  );
  assertStringIncludes(DiskChain, "Get-VHD -Path $cur -ErrorAction Stop");
  assertStringIncludes(
    source,
    "script: withHostWork(\n      " + String.fromCharCode(96) + "$" +
      "{FindAttachedDisk}",
  );
  assertStringIncludes(
    source,
    "script: withHostWork(\n      FindAttachedDisk + String.raw",
  );
});

Deno.test("failed VM creation removes only the empty directory it created", () => {
  const { script } = createVmRequest({
    vmName: "fixture-win01",
    baseImage: "C:\\images\\golden.vhdx",
    switchName: "fixture",
  });
  assertStringIncludes(script, "$folderCreated = $false");
  assertStringIncludes(
    script,
    "New-Item -Path $folder -ItemType Directory | Out-Null\n  $folderCreated = $true",
  );
  assert(
    script.indexOf("$created = $true") > 0 &&
      script.indexOf("$created = $true") <
        script.indexOf("New-VHD -Path $diskPath") &&
      script.indexOf("$created = $true") <
        script.indexOf("Copy-Item -LiteralPath $Data.baseImage"),
  );
  assertStringIncludes(
    script,
    "try {\n      $mounted = Mount-VHD -Path $diskPath",
  );
  assertStringIncludes(script, "hyperv-host:vm-cleanup-failed");
  assertStringIncludes(
    script,
    "(Test-Present $diskPath) -or (Test-Present $folder)",
  );
  const rollback = unwrapHostWork(script).split("} catch {")[1];
  assertStringIncludes(
    rollback,
    "if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }\n    if ($folderCreated",
  );
  assertStringIncludes(
    script,
    'throw "$firstError$([char]10)hyperv-host:vm-cleanup-failed"',
  );
  assertStringIncludes(script, "Sort-Object -Property Length -Descending");
  assertStringIncludes(script, "[IO.Directory]::Delete($d, $false)");
  assertStringIncludes(script, "[IO.Directory]::Delete($folder, $false)");
  assertStringIncludes(script, "-not $_.PSIsContainer");
  assertStringIncludes(script, "[IO.FileAttributes]::ReparsePoint");
  assertEquals(
    classifyRemote("disk chain unreadable\nhyperv-host:vm-cleanup-failed"),
    "disk-chain-unreadable; host-vm-cleanup-failed",
  );
});

Deno.test({
  name:
    "PowerShell: rollback after New-VM clears empty folders and reports leftovers",
  ignore: Deno.build.os !== "windows" && Deno.env.get("TEST_PWSH") !== "1",
  fn: async () => {
    const body = unwrapHostWork(
      createVmRequest({
        vmName: "fixture-win01",
        baseImage: "C:\\images\\golden.vhdx",
        switchName: "fixture",
      }).script,
    );
    const helper = body.slice(
      body.indexOf("function Remove-NewFolder"),
      body.indexOf(
        "$ProgressPreference",
        body.indexOf("function Remove-NewFolder"),
      ),
    );
    const rollback = body.slice(
      body.indexOf("} catch {\n  $firstError"),
      body.indexOf("\n$additional ="),
    );
    const script = `
$ErrorActionPreference = 'Stop'
${helper}
function Test-Present($p) { Test-Path -LiteralPath $p }
function New-VM {
  [void][IO.Directory]::CreateDirectory((Join-Path $folder 'Virtual Machines/nested'))
  return 1
}
function Remove-VM([switch]$Force,$VM) { }
$folderCreated = $created = $true
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$diskPath = Join-Path $folder 'system.vhdx'
foreach ($left in @($false,$true)) {
  try {
    try {
    $vm = New-VM
    [IO.File]::WriteAllText($diskPath,'')
    if ($left) { [IO.File]::WriteAllText((Join-Path $folder 'keep'),'') }
    throw 'disk chain unreadable'
  ${rollback}
  } catch {
    $expected = 'disk chain unreadable'
    if ($left) { $expected += [string][char]10 + 'hyperv-host:vm-cleanup-failed' }
    if ($_.Exception.Message -ne $expected) { throw }
  }
  if ((Test-Present $folder) -ne $left) { throw 'wrong folder state' }
}
Remove-Item -LiteralPath $folder -Recurse
`;
    const result = await new Deno.Command(
      Deno.build.os === "windows" ? "powershell.exe" : "pwsh",
      {
        args: ["-NoProfile", "-NonInteractive", "-Command", script],
      },
    ).output();
    assert(result.success, new TextDecoder().decode(result.stderr));
  },
});

Deno.test("the global timeout is bounded so every SSH call has a finite deadline", () => {
  assertEquals(
    GlobalArgsSchema.parse({ host: "h", sshUser: "u", sshTimeoutSec: 3600 })
      .sshTimeoutSec,
    3600,
  );
  for (const bad of [0, -1, 3601, 1e9, Number.MAX_SAFE_INTEGER, 1.5]) {
    assertThrows(() =>
      GlobalArgsSchema.parse({ host: "h", sshUser: "u", sshTimeoutSec: bad })
    );
  }
  // The largest per-call override any method passes (provisionWindows: its
  // own 1800 maximum plus 300) also stays within the global bound.
  const max = GlobalArgsSchema.shape.sshTimeoutSec.unwrap().maxValue;
  assertEquals(max, 3600);
  assert(1800 + 300 <= max!);
});

Deno.test("guestExec's user is sensitive, like the host login", () => {
  assertEquals(GuestExecArgsSchema.shape.user.meta()?.sensitive, true);
  assertEquals(GlobalArgsSchema.shape.sshUser.meta()?.sensitive, true);
});

Deno.test("image identity folds case as Windows does, without merging different files", async () => {
  const t = "admin@hv.example:22";
  // Ordinary paths fold as the old toLowerCase did: their IDs do not change.
  for (const p of ["C:\\VM\\Golden.vhdx", "D:\\Images\\WS2025-Std.VHDX"]) {
    assertEquals(foldWindowsPath(p), p.toLowerCase());
  }
  // One file in two cases is one image.
  assertEquals(
    await resourceId(t, "image", foldWindowsPath("C:\\VM\\Golden.vhdx")),
    await resourceId(t, "image", foldWindowsPath("c:\\vm\\golden.VHDX")),
  );
  // U+0130 and i + U+0307 are different files: different IDs.
  const dotted = "C:\\vm\\\u0130mage.vhdx";
  const combining = "C:\\vm\\i\u0307mage.vhdx";
  assert(
    await resourceId(t, "image", foldWindowsPath(dotted)) !==
      await resourceId(t, "image", foldWindowsPath(combining)),
  );
  // The Kelvin sign lowercases to k but uppercases to itself: kept apart.
  assert(foldWindowsPath("\u212a.vhdx") !== foldWindowsPath("k.vhdx"));
});

Deno.test("objects that would share a resource ID are refused before any write", () => {
  assertUniqueIdentities("VM", [["web"], ["db"], ["Web"]]);
  assertUniqueIdentities("checkpoint", [["vm1", "a"], ["vm2", "a"]]);
  const err = assertThrows(
    () => assertUniqueIdentities("VM", [["web"], ["db"], ["web"], ["web"]]),
    Error,
    "3 VM(s) share a name",
  );
  assertStringIncludes(err.message, "Rename one");
  assertFalse(err.message.includes("web"));
  assertThrows(
    () => assertUniqueIdentities("checkpoint", [["vm1", "a"], ["vm1", "a"]]),
    Error,
    "checkpoint(s) share a name",
  );
});

Deno.test("discover writes nothing when two VMs share a name", async () => {
  const real = Deno.Command;
  const reply = {
    host: {
      Name: "HV",
      LogicalProcessorCount: 4,
      MemoryCapacity: 1024,
      VirtualMachinePath: "C:\\vm",
      FreeMemoryBytes: 8589934592,
      VmVolumeFreeBytes: 107374182400,
    },
    vms: [1, 2].map(() => ({
      Name: "same",
      Status: "Operating normally",
      Generation: 2,
      ProcessorCount: 2,
      NestedVirtualization: false,
      Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
      Adapters: [],
      DiskPaths: [],
      SecureBoot: "On",
      MemoryAssigned: 0,
      Uptime: null,
      State: "Off",
    })),
    switches: [],
  };
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      return {
        stdout: new Blob([JSON.stringify(reply)]).stream(),
        stderr: new Blob([]).stream(),
        status: Promise.resolve({ code: 0, success: true, signal: null }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  const written: unknown[] = [];
  try {
    await assertRejects(
      () =>
        // deno-lint-ignore no-explicit-any
        (model.methods.discover.execute as any)({}, {
          globalArgs: {
            host: "hv.example",
            sshUser: "admin",
            port: 22,
            sshTimeoutSec: 30,
          },
          signal: new AbortController().signal,
          logger: { info() {}, warning() {} },
          writeResource: (_s: string, _i: string, d: unknown) => {
            written.push(d);
            return Promise.resolve({});
          },
        }),
      Error,
      "2 VM(s) share a name",
    );
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
  assertEquals(written.length, 0);
});

Deno.test("Find-AttachedDisk compares file identities", async () => {
  const source = await readHypervSource();
  const walk = source.split("function Find-AttachedDisk(")[1].split(
    "async function deleteDisk(",
  )[0];
  assertStringIncludes(walk, "$target = Get-FileIdentity $path");
  assertStringIncludes(
    walk,
    "if (Test-SameText $link.id $target) {",
  );
  assertStringIncludes(
    walk,
    "if (-not $vm.Name) { throw 'disk chain unreadable' }",
  );
  assertStringIncludes(walk, "return $vm.Name");
  assertFalse(walk.includes("GetFullPath($cur) -eq $target"));
  assertEquals(
    classifyRemote("file identity unreadable"),
    "disk-identity-unreadable",
  );
});

Deno.test("buildWindowsImage refuses a case-sensitive output folder before anything else", async () => {
  const source = await readHypervSource();
  const script = source.split(
    "script: withHostWork(\n      FindAttachedDisk + String.raw",
  )[1];
  const check = script.indexOf(
    "Assert-CaseInsensitivePath $output\nAssert-CaseInsensitivePath $Data.isoPath",
  );
  assert(check > 0);
  assert(check < script.indexOf("$exists = Test-Present $output"));
  assert(check < script.indexOf("New-VHD"));
  // The three answers: a read uses the flag, "not supported" errors mean
  // not case-sensitive, any other error refuses.
  assertStringIncludes(
    FolderCase,
    "if ($ok) { return (($flags -band 1) -ne 0) }",
  );
  assertStringIncludes(
    FolderCase,
    "if (@(1, 50, 87, 124) -contains $err) { return $false }",
  );
  assertStringIncludes(FolderCase, "throw 'case sensitivity unreadable'");
  assertStringIncludes(
    FolderCase,
    "GetFileInformationByHandleEx($handle, 23, $buffer, 4)",
  );
  // The Win32 error is readable: SetLastError is on.
  assertStringIncludes(FileIdentity, "$import.GetField('SetLastError')");
  assertStringIncludes(
    FolderCase,
    "[Runtime.InteropServices.Marshal]::GetLastWin32Error()",
  );
  assertEquals(
    classifyRemote("path is under a case-sensitive folder"),
    "path-case-sensitive",
  );
  assertEquals(
    classifyRemote("case sensitivity unreadable"),
    "case-sensitivity-unreadable",
  );
});

Deno.test("the README names every delete refusal", async () => {
  const readme = await Deno.readTextFile(
    new URL("./README.md", import.meta.url),
  );
  const list = readme.split("**Every refusal is named.**")[1].split("**")[0];
  for (const code of DELETE_REFUSALS) {
    if (code === "remove-vm-failed") continue; // described in the next sentence
    assertStringIncludes(list, "`" + code + "`");
  }
});

Deno.test("approving an update is said to accept its license", async () => {
  // On the updates type's page, where updatesInstall is documented.
  const readme = await Deno.readTextFile(
    new URL("./README-updates.md", import.meta.url),
  );
  assertStringIncludes(
    readme,
    "**Approving an update accepts its license terms:**",
  );
  assertStringIncludes(
    String(model.methods.updatesInstall.description),
    "Approving an update accepts its license terms",
  );
});

Deno.test("the host-answers check forwards a cancel signal when it has one", async () => {
  const c = new AbortController();
  c.abort();
  const r = await hostAnswersCheck(
    { host: "hv.example", sshUser: "admin", port: 22, sshTimeoutSec: 30 },
    c.signal,
  );
  assertEquals(r.pass, false);
  const src = await readHypervSource();
  assertStringIncludes(
    src,
    "hostAnswersCheck(context.globalArgs, context.signal)",
  );
  assertStringIncludes(src, "signal ?? new AbortController().signal,");
});

Deno.test("no check reads a failed Test-Path as absent where absent is the good answer", async () => {
  const src = await readHypervSource();
  assertStringIncludes(
    PathPresence,
    "catch [System.Management.Automation.ItemNotFoundException] { return $false }",
  );
  for (
    const needle of [
      "if (Test-Present $path) { throw 'disk remains present' }",
      "$exists = Test-Present $output",
      "Assert-CaseInsensitivePath $output",
      "if (Test-Present $folder) { throw 'VM folder already exists' }",
      "if (-not (Test-Present $d)) {",
      "try { if (Test-Present $d) { $ok = $false } } catch { $ok = $false }",
      "try { return (Test-Present $path) } catch { return $null }",
      "componentServicing = (Read-RestartKey 'HKLM:",
      "windowsUpdate = (Read-RestartKey 'HKLM:",
      "restartRequested = (Read-RestartKey ('HKLM:",
      'if (Test-Present $folder) { throw "hyperv-updates:work-folder-exists" }',
      "catch [System.Management.Automation.ItemNotFoundException] { $gone = $true }",
    ]
  ) assertStringIncludes(src, needle);
  for (
    const old of [
      "if (Test-Path -LiteralPath $path) { throw 'disk remains present' }",
      "[bool](Test-Path -LiteralPath 'HKLM:",
      "if (Test-Path -LiteralPath ('HKLM:\\' + $restartMarker))",
      "-not (Test-Path -LiteralPath (Join-Path $scripts 'SetupComplete.ps1'))",
    ]
  ) assertFalse(src.includes(old), old);
});

Deno.test("names, extensions and IDs compare ordinal where a match acts", async () => {
  const src = await readHypervSource();
  // A linguistic -eq matches spellings Windows keeps apart (and ignores a
  // soft hyphen); these matches now pick or protect a target ordinally.
  const code = src.split("\n").filter((l) => !/^\s*(#|\/\/|\*)/.test(l));
  for (const l of code) {
    assertFalse(
      /\$_\.Name -eq /.test(l) && !l.includes("VM already exists"),
      l,
    );
  }
  assertStringIncludes(
    src,
    "Test-SameName ([System.IO.Path]::GetExtension($child)) '.avhdx'",
  );
});

Deno.test("TypeScript names compare by the host's rule, not toLowerCase", () => {
  // Same as .NET OrdinalIgnoreCase: case folds one code unit at a time.
  assert(sameName("WEB01", "web01"));
  // U+0130 and i + U+0307: toLowerCase merges them, the host does not.
  assertEquals("\u0130".toLowerCase(), "i\u0307");
  assertFalse(sameName("\u0130mage", "i\u0307mage"));
  // U+00DF has a two-unit uppercase: kept, as .NET keeps it.
  assertFalse(sameName("stra\u00dfe", "strasse"));
  // The Kelvin sign uppercases to itself; k uppercases to K.
  assertFalse(sameName("\u212a", "k"));
  // Every TypeScript name check uses it.
  assertEquals(matchCheckpoints([{ Name: "Nightly" }], "nightly").length, 1);
  assertEquals(
    matchCheckpoints([{ Name: "\u0130x" }], "i\u0307x").length,
    0,
  );
});

Deno.test("claims: discover is read-only, and deleteDisks is off by default", async () => {
  const src = await readHypervSource();
  const discover = src.split("async function discover(")[1].split(
    "const raw = await runPowerShell(g, ps, ctx.signal);",
  )[0];
  for (
    const verb of [
      "New-",
      "Set-",
      "Remove-",
      "Start-",
      "Stop-",
      "Checkpoint-",
      "Restore-",
      "Add-",
      "Enable-",
      "Disable-",
    ]
  ) assertFalse(discover.includes(verb), verb);
  assertEquals(
    DeleteArgsSchema.parse({ vmName: "a", confirmName: "a" }).deleteDisks,
    false,
  );
});

Deno.test("discover stores a state Hyper-V does not define as unrecognised-state", async () => {
  const real = Deno.Command;
  const vm = (Name: string, State: string) => ({
    Name,
    State,
    Status: "Operating normally",
    Generation: 2,
    ProcessorCount: 2,
    NestedVirtualization: false,
    Id: "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    Adapters: [],
    DiskPaths: [],
    SecureBoot: "On",
    MemoryAssigned: 0,
    Uptime: null,
  });
  const reply = {
    host: {
      Name: "HV",
      LogicalProcessorCount: 4,
      MemoryCapacity: 1024,
      VirtualMachinePath: "C:\\vm",
      FreeMemoryBytes: 8589934592,
      VmVolumeFreeBytes: 107374182400,
    },
    vms: [vm("a", "Healthy"), vm("b", "Running")],
    switches: [],
  };
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      return {
        stdout: new Blob([JSON.stringify(reply)]).stream(),
        stderr: new Blob([]).stream(),
        status: Promise.resolve({ code: 0, success: true, signal: null }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  const states: unknown[] = [];
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods.discover.execute as any)({}, {
      globalArgs: {
        host: "hv.example",
        sshUser: "admin",
        port: 22,
        sshTimeoutSec: 30,
      },
      signal: new AbortController().signal,
      logger: { info() {}, warning() {} },
      writeResource: (
        spec: string,
        _id: string,
        data: { state?: string },
        opts?: { tags?: { state?: string } },
      ) => {
        if (spec === "vm") states.push([data.state, opts?.tags?.state]);
        return Promise.resolve({});
      },
    });
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
  assertEquals(states, [
    ["unrecognised-state", "unrecognised-state"],
    ["Running", "Running"],
  ]);
});
