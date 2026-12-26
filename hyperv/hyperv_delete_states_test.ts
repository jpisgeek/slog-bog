/**
 * delete with deleteDisks, state by state. DISK_STATES is each branch of the
 * per-disk loop (after Remove-VM): the script line that makes it and whether
 * the disk is then removed. RUN_STATES is what the whole reply and the
 * confirming read lead to: the error or success the operator sees. The test
 * reads both tables; the same tables are in the r25 review request.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { model, renderDeleteScript } from "./hyperv.ts";

const script = renderDeleteScript({
  vmName: "vm1",
  confirmName: "vm1",
  deleteDisks: true,
  confirmForcePowerOff: true,
});
const loop = script.split("for ($i = 0; $i -lt $disks.Count; $i++) {")[1]
  .split("$results += [pscustomobject]")[0];

type DiskRow = {
  state: string;
  marker: string;
  /** removed: the disk is deleted (true) or kept and reported (false). */
  removed: boolean;
  /** How the marker sets that result. */
  via: "gone" | "blocked" | "ok-false" | "ok-true" | "catch-blocked";
};

export const DISK_STATES: DiskRow[] = [
  {
    state: "already absent (Hyper-V removed it with the VM)",
    marker: "if (-not (Test-Present $d)) {",
    removed: true,
    via: "gone",
  },
  {
    state: "presence cannot be read",
    marker: "if (-not (Test-Present $d)) {",
    removed: false,
    via: "catch-blocked",
  },
  {
    state: "identity cannot be read now",
    marker: "$now = Get-DiskIdentity $d",
    removed: false,
    via: "catch-blocked",
  },
  {
    state: "the path now leads to another file",
    marker: "if (-not (Test-SameText $now $diskIds[$i])) { $blocked = $true }",
    removed: false,
    via: "blocked",
  },
  {
    state: "other VMs' disks cannot be listed",
    marker: "$current = Get-OtherDiskSet",
    removed: false,
    via: "catch-blocked",
  },
  {
    state: "another VM uses the file now",
    marker: "if ($current.Contains($now)) { $blocked = $true }",
    removed: false,
    via: "blocked",
  },
  {
    state: "Remove-Item fails",
    marker:
      "try { Remove-Item -LiteralPath $d -Force -ErrorAction Stop; $ok = $true } catch { $ok = $false }",
    removed: false,
    via: "ok-false",
  },
  {
    state: "still present after removal, or that cannot be read",
    marker:
      "try { if (Test-Present $d) { $ok = $false } } catch { $ok = $false }",
    removed: false,
    via: "ok-false",
  },
  {
    state: "removed and verified absent",
    marker:
      "try { Remove-Item -LiteralPath $d -Force -ErrorAction Stop; $ok = $true }",
    removed: true,
    via: "ok-true",
  },
];

Deno.test("delete: every disk state sets the result the table says", () => {
  const tryAt = loop.indexOf("try {");
  const catchAt = loop.indexOf("} catch {");
  const catchBody = loop.slice(catchAt, loop.indexOf("if ($blocked) {"));
  assertStringIncludes(catchBody, "$blocked = $true");
  for (const row of DISK_STATES) {
    const at = loop.indexOf(row.marker);
    assert(at >= 0, `${row.state}: no line ${row.marker}`);
    const line = loop.slice(at, loop.indexOf("\n", at));
    if (row.via === "gone") {
      assertStringIncludes(loop.slice(at, at + 80), "$gone = $true");
    }
    if (row.via === "blocked") assertStringIncludes(line, "$blocked = $true");
    if (row.via === "ok-false") assertStringIncludes(line, "$ok = $false");
    if (row.via === "ok-true") assertStringIncludes(line, "$ok = $true");
    if (row.via === "catch-blocked") {
      // Inside the try whose catch blocks the disk.
      assert(at > tryAt && at < catchAt, `${row.state}: not in the try`);
    }
  }
  // Only the branch that is neither blocked nor gone removes a file.
  const branch = loop.slice(loop.indexOf("if ($blocked) {"));
  assert(branch.indexOf("$ok = $false") < branch.indexOf("} elseif ($gone) {"));
  assert(branch.indexOf("} elseif ($gone) {") < branch.indexOf("Remove-Item"));
});

type RunRow = {
  state: string;
  /** The delete reply, then the confirming read (STATE reply or a failure). */
  envelope: unknown;
  confirm: { state: string | null } | { fail: string };
  throws: boolean;
  text: string;
};

const RUN_STATES: RunRow[] = [
  {
    state: "every disk removed, the VM gone",
    envelope: {
      folder: "absent",
      diskCount: 2,
      results: [{ index: 0, removed: true }, { index: 1, removed: true }],
    },
    confirm: { state: null },
    throws: false,
    text: "2 disk(s) removed and verified absent",
  },
  {
    state: "a disk kept (any false result above)",
    envelope: {
      folder: "absent",
      diskCount: 2,
      results: [{ index: 0, removed: true }, { index: 1, removed: false }],
    },
    confirm: { state: null },
    throws: true,
    text: "could not be removed and are still on disk (positions: 1)",
  },
  {
    state: "results do not cover every disk",
    envelope: {
      folder: "absent",
      diskCount: 2,
      results: [{ index: 0, removed: true }],
    },
    confirm: { state: null },
    throws: true,
    text: "disk removal is unaccounted for",
  },
  {
    state: "the VM is still there",
    envelope: { folder: "absent", diskCount: 0, results: [] },
    confirm: { state: "Off" },
    throws: true,
    text: "delete did not take",
  },
  {
    state: "the confirming read fails, results complete",
    envelope: {
      folder: "absent",
      diskCount: 1,
      results: [{ index: 0, removed: true }],
    },
    confirm: { fail: "Connection closed by remote host" },
    throws: true,
    text: "WAS deleted and its disks were accounted for",
  },
  {
    state: "the confirming read fails, results incomplete",
    envelope: { folder: "absent", diskCount: 2, results: [] },
    confirm: { fail: "Connection closed by remote host" },
    throws: true,
    text: "disk removal is unaccounted for",
  },
];

async function runDelete(row: RunRow) {
  const real = Deno.Command;
  const queue: ({ out: string } | { err: string })[] = [
    { out: JSON.stringify({ state: "Off" }) },
    { out: JSON.stringify(row.envelope) },
    "fail" in row.confirm
      ? { err: row.confirm.fail }
      : { out: JSON.stringify({ state: row.confirm.state }) },
  ];
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = class {
    spawn() {
      const r = queue.shift()!;
      const failing = "err" in r;
      return {
        stdout: new Blob([failing ? "" : r.out]).stream(),
        stderr: new Blob([failing ? r.err : ""]).stream(),
        status: Promise.resolve({
          code: failing ? 255 : 0,
          success: !failing,
          signal: null,
        }),
        stdin: new WritableStream<Uint8Array>(),
        kill() {},
      };
    }
  };
  const logs: string[] = [];
  let error: Error | null = null;
  try {
    // deno-lint-ignore no-explicit-any
    await (model.methods.delete.execute as any)(
      {
        vmName: "vm1",
        confirmName: "vm1",
        deleteDisks: true,
        confirmForcePowerOff: true,
      },
      {
        globalArgs: {
          host: "hv.example",
          sshUser: "admin",
          port: 22,
          sshTimeoutSec: 30,
        },
        signal: new AbortController().signal,
        logger: {
          info(m: string) {
            logs.push(m);
          },
          warning(m: string) {
            logs.push(m);
          },
        },
        writeResource: () => Promise.resolve({}),
        deleteResource: () => Promise.resolve(),
      },
    );
  } catch (e) {
    error = e as Error;
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
  return { error, logs };
}

Deno.test("delete: every run state gives the result the table says", async () => {
  for (const row of RUN_STATES) {
    const { error, logs } = await runDelete(row);
    assertEquals(error !== null, row.throws, row.state);
    assertStringIncludes(
      [error?.message ?? "", ...logs].join(" | "),
      row.text,
      row.state,
    );
  }
});
