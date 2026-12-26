/**
 * Fixes found at the Swamp publish gate for 2026.12.04.1.
 *
 * 1. 2026.12.04.1 caps the timeoutSec global argument at 3600. Stored
 *    instances from 2026.11.25.1 accepted any positive integer, so the
 *    upgrade clamps a larger number and leaves everything else alone.
 * 2. Every record a method writes to a resource must parse under that
 *    resource's schema.
 * 3. Every method logs its start, its end and a failure.
 * 4. A labelled live check confirms the host answers before a change.
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import {
  GlobalArgsSchema,
  hostAnswersCheck,
  logged,
  model,
  MUTATING_METHODS,
  VmResultRecord,
} from "./hyperv.ts";

const HYPERV_UPGRADES = model.upgrades;

const run = (old: Record<string, unknown>) =>
  HYPERV_UPGRADES.reduce((args, u) => u.upgradeAttributes(args), old);

Deno.test("the last upgrade targets the behavior's version", () => {
  assertEquals(HYPERV_UPGRADES.at(-1)!.toVersion, model.version);
});

Deno.test("a stored timeoutSec over 3600 is clamped and then parses", () => {
  const old = { host: "hv.example", user: "admin", port: 22, timeoutSec: 7200 };
  const next = run(old);
  assertEquals(next, {
    host: old.host,
    sshUser: old.user,
    port: old.port,
    sshTimeoutSec: 3600,
  });
  assertEquals(GlobalArgsSchema.parse(next).sshTimeoutSec, 3600);
  assertEquals(old.timeoutSec, 7200, "the input is not mutated");
});

Deno.test("a current definition passes through unchanged", () => {
  for (
    const old of [
      { host: "hv.example", sshUser: "admin" },
      { host: "hv.example", sshUser: "admin", sshTimeoutSec: 30 },
      { host: "hv.example", sshUser: "admin", sshTimeoutSec: 3600 },
      {
        host: "hv.example",
        sshUser: "admin",
        sshTimeoutSec: "${{ inputs.t }}",
      },
    ]
  ) {
    assertEquals(run(old), old);
  }
});

// Found by the Swamp adversarial review's schema-write check: every record a
// method writes to `vm` must parse under the `vm` resource schema.

Deno.test("every VmResultRecord, null disk included, fits the vm resource schema", () => {
  const record = VmResultRecord.parse({
    name: "vm1",
    state: "Running",
    status: "Operating normally",
    generation: 2,
    cpuCount: 2,
    memoryAssignedBytes: 4294967296,
    uptimeSeconds: 60,
    diskPath: null,
    parentPath: null,
  });
  const vm = model.resources.vm.schema;
  assertEquals(vm.safeParse(record).success, true);
  assertEquals(
    vm.safeParse({ ...record, diskPath: "C:\\vms\\vm1\\system.vhdx" }).success,
    true,
  );
});

// 3. Every method logs its start, its end and a failure, with the method
//    name and a record count only.

type Line = { level: string; msg: string; props?: Record<string, unknown> };
function ctxWith(lines: Line[]) {
  return {
    signal: new AbortController().signal,
    globalArgs: {},
    modelType: "@jpisgeek/hyperv",
    modelId: "m",
    logger: {
      info: (msg: string, props?: Record<string, unknown>) =>
        lines.push({ level: "info", msg, props }),
      warning: (msg: string, props?: Record<string, unknown>) =>
        lines.push({ level: "warning", msg, props }),
    },
    writeResource: () => Promise.resolve({}),
  };
}

Deno.test("logged reports start and finish with only the method and a count", async () => {
  const lines: Line[] = [];
  const secret = "Secret-Value-123456!";
  const fn = logged(
    "guestExec",
    (_input: { password: string }) => Promise.resolve([{}, {}]),
  );
  await fn({ password: secret }, ctxWith(lines));
  assertEquals(lines, [
    {
      level: "info",
      msg: "{method}: starting",
      props: { method: "guestExec" },
    },
    {
      level: "info",
      msg: "{method}: finished, {records} record(s) written",
      props: { method: "guestExec", records: 2 },
    },
  ]);
  assertEquals(JSON.stringify(lines).includes(secret), false);
});

Deno.test("logged reports a failure without its message, and rethrows", async () => {
  const lines: Line[] = [];
  const fn = logged(
    "delete",
    () => Promise.reject(new Error("hyperv-delete:base-disk-in-chain C:\\x")),
  );
  await assertRejects(
    () => fn({}, ctxWith(lines)),
    Error,
    "base-disk-in-chain",
  );
  assertEquals(lines.map((l) => [l.level, l.msg, l.props]), [
    ["info", "{method}: starting", { method: "delete" }],
    ["warning", "{method}: failed", { method: "delete" }],
  ]);
});

Deno.test("every method is wrapped, so every method logs", async () => {
  for (const [name, def] of Object.entries(model.methods)) {
    const lines: Line[] = [];
    // An argument the schema refuses fails at once, before any ssh call.
    await assertRejects(() =>
      (def.execute as (a: unknown, c: unknown) => Promise<unknown>)(
        { vmName: "*" },
        ctxWith(lines),
      )
    );
    assertEquals(lines[0]?.msg, "{method}: starting", name);
    assertEquals(lines.at(-1)?.msg, "{method}: failed", name);
  }
});

// 4. A labelled live check confirms the host answers before a method that
//    changes it, and its errors never carry the host or user.
class FakeSsh {
  static reply = { stdout: "1\r\n", stderr: "", code: 0 };
  static spawned = 0;
  constructor(_cmd: string, _opts: unknown) {}
  spawn() {
    FakeSsh.spawned++;
    const r = FakeSsh.reply;
    return {
      stdout: new Blob([new TextEncoder().encode(r.stdout)]).stream(),
      stderr: new Blob([new TextEncoder().encode(r.stderr)]).stream(),
      status: Promise.resolve({
        code: r.code,
        success: r.code === 0,
        signal: null,
      }),
      stdin: new WritableStream<Uint8Array>(),
      kill() {},
    };
  }
}

async function withFakeSsh<T>(fn: () => Promise<T>): Promise<T> {
  const real = Deno.Command;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = FakeSsh;
  try {
    return await fn();
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = real;
  }
}

const HOST = { host: "secret-host.example", sshUser: "secret-user" };

Deno.test("the host-answers check is live, and runs only before changing methods", () => {
  const check = model.checks["host-answers"];
  assertEquals(check.labels, ["live"]);
  assertEquals([...check.appliesTo].sort(), [...MUTATING_METHODS].sort());
  for (const name of ["discover", "waitReady"]) {
    assertEquals((check.appliesTo as readonly string[]).includes(name), false);
  }
  for (const name of check.appliesTo) {
    assertEquals(name in model.methods || name === "delete", true, name);
  }
});

Deno.test("the host-answers check passes on one host and names no host on failure", async () => {
  FakeSsh.reply = { stdout: "1\r\n", stderr: "", code: 0 };
  assertEquals(await withFakeSsh(() => hostAnswersCheck(HOST)), {
    pass: true,
  });
  FakeSsh.reply = { stdout: "0\r\n", stderr: "", code: 0 };
  assertEquals((await withFakeSsh(() => hostAnswersCheck(HOST))).pass, false);
  FakeSsh.reply = {
    stdout: "",
    stderr: "ssh: connect to host secret-host.example port 22: refused",
    code: 255,
  };
  const down = await withFakeSsh(() => hostAnswersCheck(HOST));
  assertEquals(down.pass, false);
  const text = JSON.stringify(down);
  assertEquals(text.includes("secret-host"), false);
  assertEquals(text.includes("secret-user"), false);
  FakeSsh.spawned = 0;
  assertEquals(
    (await withFakeSsh(() => hostAnswersCheck({ host: "a b" }))).pass,
    false,
  );
  assertEquals(FakeSsh.spawned, 0, "invalid arguments never reach ssh");
});
