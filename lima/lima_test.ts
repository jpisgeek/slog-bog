/**
 * Tests for @jpisgeek/lima.
 *
 * Exported surface only, and not in the manifest, so this file does not move
 * the content hash a review is bound to.
 *
 * Two properties carry the weight. First, refusal: a name collision, a drift,
 * a wrong hash, a held lock, or a running instance at the destroy door must
 * stop the model, never be repaired around. Second, honesty: a missing
 * limactl, an unreadable answer, and an empty home are three different
 * facts and must be recorded as three different facts.
 *
 * limactl is faked with a shell script in a temp dir that answers from
 * canned files and logs its argv, so every flow runs without a VM.
 * Requires --allow-run --allow-write --allow-read --allow-env.
 */
// deno-lint-ignore-file no-explicit-any -- test doubles stand in for the host context
import {
  assert,
  assertEquals,
  assertMatch,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.14";
import os from "node:os";
import {
  acquireLock,
  acquireUserLock,
  canonical,
  childEnv,
  compareConfig,
  configChecks,
  configTooLarge,
  GlobalArgsSchema,
  guestMountsCheck,
  InstanceSchema,
  limactlArgs,
  markerPath,
  model as behavior,
  mountIsDenied,
  observe,
  ownership,
  parseInfo,
  parseList,
  PlanSchema,
  readDirIdentity,
  renderTemplate,
  requireNoForeignContent,
  runLimactl,
  safeText,
  sha256Hex,
  validateHome,
  validatePaths,
  VerificationSchema,
} from "./lima.ts";

const DIGEST = "sha256:" + "7d".repeat(32);
const CREATE_ID = "11111111-2222-4333-8444-555555555555";
// The account in the cleaned fixtures. The model compares with the host user,
// so the tests answer for it (and need no --allow-sys).
const LOCK_HOME = new URL(".", import.meta.url).pathname;
os.userInfo = (() => ({
  username: "operator",
  uid: 501,
  // The user lock of the tests must not wait for a real create on this Mac.
  homedir: LOCK_HOME,
})) as unknown as typeof os.userInfo;
const HOME = Deno.env.get("HOME") ?? "/Users/nobody";

function args(over: Record<string, unknown> = {}) {
  return {
    name: "assistant-vm",
    limaHome: "/opt/lima-homes/assistant",
    limaVersion: "2.2.0",
    image: {
      location: "https://images.example.com/ubuntu-24.04-arm64.img",
      arch: "aarch64",
      digest: DIGEST,
    },
    cpus: 4,
    memory: "8GiB",
    disk: "40GiB",
    ...over,
  };
}

const id = {
  modelType: "@jpisgeek/lima",
  modelId: "model-1",
  definitionId: "def-1",
};

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

Deno.test("a minimal definition parses with the documented defaults", () => {
  const g = GlobalArgsSchema.parse(args());
  assertEquals(g.vmType, "vz");
  assertEquals(g.arch, "aarch64");
  assertEquals(g.limactlPath, "limactl");
  assertEquals(g.mounts, []);
  assertEquals(g.portForwards, []);
  assertEquals(g.sshLocalPort, 0);
});

Deno.test("instance name is tight: lowercase, letter first, no path or shell characters", () => {
  for (const bad of ["Vm", "-vm", "vm_1", "vm/1", "vm 1", "a".repeat(33), ""]) {
    assert(!GlobalArgsSchema.safeParse(args({ name: bad })).success, bad);
  }
});

Deno.test("limaHome must be a normalized safe absolute path", () => {
  for (const bad of ["relative", "/", "/x/", "/x;rm", "/x y", "/x/$HOME"]) {
    assert(!GlobalArgsSchema.safeParse(args({ limaHome: bad })).success, bad);
  }
});

Deno.test("limactlPath must name limactl and nothing else", () => {
  assert(
    GlobalArgsSchema.safeParse(
      args({ limactlPath: "/opt/homebrew/bin/limactl" }),
    ).success,
  );
  for (const bad of ["/bin/sh", "limactl.sh", "-limactl", "lima"]) {
    assert(
      !GlobalArgsSchema.safeParse(args({ limactlPath: bad })).success,
      bad,
    );
  }
});

Deno.test("image needs https and a full sha256 digest, and its arch must match", () => {
  const img = args().image as Record<string, string>;
  assert(
    !GlobalArgsSchema.safeParse(
      args({ image: { ...img, location: "http://x/y.img" } }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(
      args({ image: { ...img, digest: "sha256:abc" } }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(args({ image: { ...img, arch: "x86_64" } }))
      .success,
  );
});

Deno.test("mounts under the home, system, volumes, or temp trees are refused", () => {
  for (
    const bad of [
      "/",
      HOME,
      `${HOME}/git`,
      "/Volumes/nas",
      "/private/tmp/x",
      "/tmp/x",
      "/etc",
      "/var/run",
      "/srv/.ssh",
      "/srv/x/.swamp/y",
    ]
  ) {
    assert(mountIsDenied(bad, HOME), bad);
    assert(
      !GlobalArgsSchema.safeParse(args({ mounts: [{ location: bad }] }))
        .success,
      bad,
    );
  }
  assert(!mountIsDenied("/srv/share", HOME));
  // A home with unusual characters, or a trailing slash, is protected too.
  for (const home of ["/Users/Example User", "/Users/example/"]) {
    assert(mountIsDenied("/Users", home), home);
    assert(mountIsDenied(home.replace(/\/$/, ""), home), home);
  }
  assert(
    GlobalArgsSchema.safeParse(
      args({ mounts: [{ location: "/srv/share", writable: true }] }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(args({ mounts: [{ location: "/srv/a/../b" }] }))
      .success,
  );
});

Deno.test("port forwards bind loopback only, above 1024, and never twice", () => {
  assert(
    GlobalArgsSchema.safeParse(
      args({ portForwards: [{ guestPort: 7830, hostPort: 17830 }] }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(
      args({
        portForwards: [{ guestPort: 7830, hostPort: 17830, hostIP: "0.0.0.0" }],
      }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(
      args({ portForwards: [{ guestPort: 7830, hostPort: 80 }] }),
    ).success,
  );
  assert(
    !GlobalArgsSchema.safeParse(
      args({
        portForwards: [{ guestPort: 1, hostPort: 17830 }, {
          guestPort: 2,
          hostPort: 17830,
        }],
      }),
    ).success,
  );
});

Deno.test("unknown keys are refused rather than ignored", () => {
  assert(!GlobalArgsSchema.safeParse(args({ mountHome: true })).success);
});

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

Deno.test("the rendered template states every isolation setting explicitly", () => {
  const g = GlobalArgsSchema.parse(
    args({ portForwards: [{ guestPort: 7830, hostPort: 17830 }] }),
  );
  const t = renderTemplate(g, []) as Record<string, any>;
  assertEquals(t.mounts, []);
  assertEquals(t.ssh.forwardAgent, false);
  assertEquals(t.ssh.forwardX11, false);
  assertEquals(t.ssh.loadDotSSHPubKeys, false);
  assertEquals(t.propagateProxyEnv, false);
  assertEquals(t.containerd, { system: false, user: false });
  assertEquals(t.rosetta, { enabled: false, binfmt: false });
  assertEquals(t.images.length, 1, "no fallback image without a digest");
  assertEquals(t.images[0].digest, DIGEST);
  const pf = t.portForwards;
  assertEquals(pf[0].hostIP, "127.0.0.1");
  assertEquals(pf[0].hostPort, 17830);
  // guestIP 127.0.0.1, Lima's default, would let 0.0.0.0 and [::] through.
  assertEquals(pf[pf.length - 1], {
    guestIP: "0.0.0.0",
    guestIPMustBeZero: false,
    guestPortRange: [1, 65535],
    proto: "any",
    ignore: true,
  });
  assert(!("mountType" in t), "no mount type without mounts");
});

Deno.test("render is deterministic and the hash moves with any input", async () => {
  const a = renderTemplate(GlobalArgsSchema.parse(args()), []);
  const b = renderTemplate(GlobalArgsSchema.parse(args()), []);
  assertEquals(canonical(a), canonical(b));
  const ha = await sha256Hex(canonical(a));
  const hc = await sha256Hex(
    canonical(renderTemplate(GlobalArgsSchema.parse(args({ cpus: 5 })), [])),
  );
  assert(ha !== hc);
  assertMatch(ha, /^[0-9a-f]{64}$/);
});

Deno.test("canonical JSON sorts keys at every level", () => {
  assertEquals(
    canonical({ b: 1, a: { d: [2, { z: 1, y: 2 }], c: 3 } }),
    '{"a":{"c":3,"d":[2,{"y":2,"z":1}]},"b":1}',
  );
});

Deno.test("provision scripts are embedded one per entry", () => {
  const g = GlobalArgsSchema.parse(
    args({
      provision: [{
        mode: "system",
        file: "/srv/p.sh",
        sha256: "0".repeat(64),
      }],
    }),
  );
  const t = renderTemplate(g, ["echo hi"]) as Record<string, any>;
  assertEquals(t.provision, [{ mode: "system", script: "echo hi" }]);
  let threw = false;
  try {
    renderTemplate(g, []);
  } catch {
    threw = true;
  }
  assert(threw);
});

// ---------------------------------------------------------------------------
// Process boundary
// ---------------------------------------------------------------------------

Deno.test("child environment is LIMA_HOME, HOME, PATH, LANG and nothing else", () => {
  const env = childEnv(GlobalArgsSchema.parse(args()));
  assertEquals(Object.keys(env).sort(), ["HOME", "LANG", "LIMA_HOME", "PATH"]);
  assertEquals(env.LIMA_HOME, "/opt/lima-homes/assistant");
});

Deno.test("every invocation turns the TUI off first", () => {
  assertEquals(limactlArgs(["list", "--json"]), [
    "--tty=false",
    "list",
    "--json",
  ]);
});

Deno.test("safeText escapes control and format characters and bounds length", () => {
  assertEquals(safeText("a\x1b[31mb‮c"), "a\\u001b[31mb\\u202ec");
  assertEquals(safeText("x".repeat(300)).length, 201);
});

Deno.test("parseList accepts an array, newline objects, and empty; names what it cannot read", () => {
  const one = { name: "a", status: "Stopped", dir: "/h/a" };
  const line = JSON.stringify(one);
  assertEquals(parseList("", "a"), { count: 0, instance: null });
  assertEquals((parseList(`[${line}]`, "a") as any).instance.dir, "/h/a");
  // Another VM is only counted, so a strange one cannot block ours.
  const other = JSON.stringify({ name: "b", status: 7 });
  const both = parseList(`${line}\n${other}`, "a") as any;
  assertEquals(both.count, 2);
  assertEquals(both.instance.name, "a");
  for (
    const [text, field] of [
      ["not json", "not JSON"],
      [JSON.stringify({ status: "Stopped" }), "field name: expected string"],
      [JSON.stringify({ name: "a", status: "x" }), "field dir: expected"],
      [JSON.stringify({ ...one, cpus: "SECRET" }), "field cpus: expected"],
      [JSON.stringify([one, one]), "two instances"],
    ]
  ) {
    const problem = (parseList(text, "a") as any).problem;
    assertStringIncludes(problem, field);
    assert(!problem.includes("SECRET"));
  }
});

Deno.test("limactl info: one leading v is accepted, another version is not hidden", () => {
  const facts = { limaHome: "/h", vmTypes: ["vz"], templates: [] };
  for (
    const [version, read] of [
      ["2.3.1", "2.3.1"],
      ["v2.3.1", "2.3.1"],
      ["vv2.3.1", "vv2.3.1"],
      ["v2.3.1-5-gabc", "2.3.1-5-gabc"],
    ]
  ) {
    assertEquals(parseInfo(JSON.stringify({ ...facts, version })), {
      info: { version: read, limaHome: "/h", vmTypes: ["vz"] },
    });
  }
  assertStringIncludes(
    (parseInfo(
      JSON.stringify({ ...facts, version: "2", vmTypes: "vz" }),
    ) as any)
      .problem,
    "field vmTypes: expected array",
  );
});

Deno.test("ownership needs the marker to match model, name, home, and instance dir", () => {
  const g = GlobalArgsSchema.parse(args());
  const inst = {
    name: g.name,
    status: "Stopped",
    dir: "/opt/lima-homes/assistant/assistant-vm",
  };
  const marker = {
    modelType: id.modelType,
    modelId: id.modelId,
    definitionId: id.definitionId,
    name: g.name,
    limaHome: g.limaHome,
    instanceDir: inst.dir,
    createId: CREATE_ID,
    instanceInode: 7,
    configHash: "0".repeat(64),
    imageDigest: DIGEST,
    createdAt: "2026-09-19T00:00:00Z",
  };
  const vm = { createId: CREATE_ID, inode: 7 };
  const state = (m: any, i: any, d: any) => ownership(m, i, d, g, id);
  assertEquals(state(marker, inst, vm), "owned");
  assertEquals(state(null, inst, vm), "unmanaged");
  assertEquals(state("malformed", inst, vm), "unmanaged");
  assertEquals(state({ ...marker, modelId: "other" }, inst, vm), "unmanaged");
  assertEquals(
    state({ ...marker, instanceDir: "/elsewhere" }, inst, vm),
    "unmanaged",
  );
  assertEquals(
    state(marker, { ...inst, dir: "/elsewhere" }, vm),
    "unmanaged",
  );
  assertEquals(state(marker, inst, null), "unmanaged", "no create ID there");
  assertEquals(
    state(marker, inst, { ...vm, createId: crypto.randomUUID() }),
    "unmanaged",
    "a new VM with the old name",
  );
  assertEquals(
    state(marker, inst, { ...vm, inode: 8 }),
    "unmanaged",
    "a clone",
  );
  assertEquals(
    state({ ...marker, instanceInode: null }, inst, vm),
    "unmanaged",
    "create never settled",
  );
  assertEquals(state(null, null, null), "missing");
  assertEquals(state(marker, null, null), "orphan-marker");
});

// ---------------------------------------------------------------------------
// Flows against a fake limactl
// ---------------------------------------------------------------------------

// Fake VM flows need a supported host even when the test runner is on Linux.
// Restore it at the end of each test; refusal cases set their own OS and arch.
function fakeHost(os: typeof Deno.build.os, arch: typeof Deno.build.arch) {
  const build = Deno.build;
  Object.defineProperty(Deno, "build", { value: { ...build, os, arch } });
  return {
    [Symbol.dispose]() {
      Object.defineProperty(Deno, "build", { value: build });
    },
  };
}

type Fake = {
  dir: string;
  bin: string;
  home: string;
  calls: () => Promise<string[]>;
  set: (name: string, text: string) => Promise<void>;
};

async function fakeLimactl(): Promise<Fake> {
  const dir = await Deno.realPath(
    await Deno.makeTempDir({ prefix: "lima-fake-" }),
  );
  const home = `${dir}/home`;
  await Deno.mkdir(home);
  const bin = `${dir}/limactl`;
  const script = `#!/bin/sh
printf '%s\\n' "$*" >> "${dir}/calls.log"
env > "${dir}/env.last"
shift # --tty=false
sub="$1"
[ -f "${dir}/exit.$sub" ] && { cat "${dir}/err.$sub" >&2; exit "$(cat "${dir}/exit.$sub")"; }
[ -f "${dir}/out.$sub" ] && cat "${dir}/out.$sub"
exit 0
`;
  await Deno.writeTextFile(bin, script, { mode: 0o755 });
  await Deno.writeTextFile(
    `${dir}/out.info`,
    JSON.stringify({
      version: "2.2.0",
      limaHome: home,
      vmTypes: ["vz", "qemu"],
    }),
  );
  await Deno.writeTextFile(`${dir}/out.list`, "");
  return {
    dir,
    bin,
    home,
    calls: async () =>
      (await Deno.readTextFile(`${dir}/calls.log`).catch(() => "")).trim()
        .split("\n").filter(Boolean),
    set: (name, text) => Deno.writeTextFile(`${dir}/${name}`, text),
  };
}

function fakeCtx(g: Record<string, unknown>) {
  const written: Record<string, unknown> = {};
  const files: Record<string, string> = {};
  const names: string[] = [];
  return {
    ctx: {
      globalArgs: g,
      signal: new AbortController().signal,
      modelType: id.modelType,
      modelId: id.modelId,
      definition: { id: id.definitionId, name: "assistant" },
      logger: { info: () => {}, warning: () => {} },
      writeResource: (
        _spec: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        names.push(name);
        // Without the hash of the home, so that the tests can name a record.
        written[name.replace(/-[0-9a-f]{32}$/, "")] = data;
        return Promise.resolve({ name });
      },
      createFileWriter: (_spec: string, name: string) => ({
        writeText: (t: string) => {
          files[name] = t;
          return Promise.resolve({ name });
        },
      }),
    },
    written,
    files,
    names,
  };
}

function withFake(f: Fake, over: Record<string, unknown> = {}) {
  return args({ limaHome: f.home, limactlPath: f.bin, ...over });
}

/** The directory limactl create would leave, with our create ID in it; its inode. */
async function vmDir(home: string, createId = CREATE_ID): Promise<number> {
  const dir = `${home}/assistant-vm`;
  await Deno.mkdir(dir, { recursive: true });
  await Deno.writeTextFile(
    `${dir}/lima.yaml`,
    `{}\n# swamp-create-id: ${createId}\n`,
  );
  return (await Deno.lstat(dir)).ino!;
}

/** A marker of this model for that directory. */
async function writeOwned(
  f: Fake,
  over: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  const marker = {
    ...id,
    name: "assistant-vm",
    limaHome: f.home,
    instanceDir: `${f.home}/assistant-vm`,
    createId: CREATE_ID,
    instanceInode: await vmDir(f.home),
    configHash: "0".repeat(64),
    imageDigest: DIGEST,
    createdAt: "2026-09-19T00:00:00Z",
    ...over,
  };
  await Deno.mkdir(`${f.home}/.swamp-owned`, { recursive: true });
  await Deno.writeTextFile(
    `${f.home}/.swamp-owned/assistant-vm.json`,
    JSON.stringify(marker),
  );
  return marker;
}

/** What Lima prints for the render of these arguments: its defaults filled in. */
function printed(g: Record<string, unknown>, scripts: string[] = []): any {
  const config = renderTemplate(GlobalArgsSchema.parse(g), scripts) as any;
  config.user = {
    name: "operator",
    comment: "Example Operator",
    home: "/home/operator.guest",
    shell: "/bin/bash",
    uid: 501,
    passwordlessSudo: true,
  };
  return config;
}

/** Make the fake limactl run a line of shell when it gets this subcommand. */
async function onCall(f: Fake, sub: string, shell: string) {
  await Deno.writeTextFile(
    f.bin,
    (await Deno.readTextFile(f.bin)).replace(
      'sub="$1"',
      () => `sub="$1"\nif [ "$sub" = ${sub} ]; then\n${shell}\nfi`,
    ),
  );
}

/** What limactl create does: keep the template, print the VM in the next list. */
function makesVm(f: Fake, inst: unknown): string {
  return `mkdir -p "${f.home}/assistant-vm"; cp "$4" "${f.home}/assistant-vm/lima.yaml"; printf '%s' '${
    JSON.stringify(inst)
  }' > "${f.dir}/out.list"`;
}

for (const mode of ["timeout", "cancel"] as const) {
  Deno.test(`start: ${mode} reaps a TERM-resistant child and releases the mutation lock`, async () => {
    const f = await fakeLimactl();
    const controller = new AbortController();
    const reason = new Error("test caller cancelled");
    let pending: Promise<unknown> | undefined;
    let watchdog: ReturnType<typeof setTimeout> | undefined;
    let pid: number | undefined;
    try {
      // Hang during the under-lock host observation. Cancellation also covers
      // a child that closes both output streams but keeps running.
      await Deno.writeTextFile(
        f.bin,
        `#!/bin/sh
trap 'printf term > "${f.dir}/term"' TERM
${mode === "cancel" ? "exec 1>&- 2>&-" : ""}
printf '%s' "$$" > "${f.dir}/pid"
while :; do :; done
`,
      );
      const g = GlobalArgsSchema.parse(withFake(f, { commandTimeoutSec: 5 }));
      const { ctx } = fakeCtx(g);
      ctx.signal = controller.signal;
      const started = performance.now();
      pending = behavior.methods.start.execute({}, ctx as any).then(
        () => ({ error: undefined }),
        (error: unknown) => ({ error }),
      );
      const limit = new Promise<"watchdog">((resolve) => {
        watchdog = setTimeout(() => resolve("watchdog"), 7000);
      });
      for (let attempt = 0; attempt < 150; attempt++) {
        const text = await Deno.readTextFile(`${f.dir}/pid`).catch(() => "");
        if (text) {
          pid = Number(text);
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      assert(pid, "fake child did not become ready");
      // The caller cannot acquire the instance while start is still waiting.
      await assertRejects(
        () => acquireLock(g, "contender", ctx.logger),
        Error,
        "holds the lock",
      );
      const abortedAt = performance.now();
      if (mode === "cancel") controller.abort(reason);
      const result = await Promise.race([pending, limit]);
      assert(result !== "watchdog", "method stayed pending after termination");
      const error = (result as { error: unknown }).error;
      if (mode === "cancel") {
        assert(error === reason, "caller cancellation reason was replaced");
        assert(
          performance.now() - abortedAt < 2000,
          "cancellation was delayed",
        );
      } else {
        assert(error instanceof Error);
        assertStringIncludes(error.message, "no answer within 5s");
        assert(performance.now() - started < 6500, "deadline was delayed");
      }
      assertEquals(await Deno.readTextFile(`${f.dir}/term`), "term");
      assertThrowsProcessGone(pid);
      const release = await acquireLock(g, "after-termination", ctx.logger);
      await release();
    } finally {
      clearTimeout(watchdog);
      if (pid) {
        try {
          Deno.kill(pid, "SIGKILL");
        } catch { /* already reaped */ }
      }
      await pending;
      await Deno.remove(f.dir, { recursive: true });
    }
  });
}

function assertThrowsProcessGone(pid: number) {
  let gone = false;
  try {
    Deno.kill(pid, 0);
  } catch (e) {
    if (!(e instanceof Deno.errors.NotFound)) throw e;
    gone = true;
  }
  assert(gone, "owned child is still alive after method completion");
}

Deno.test("cancellation stops reading pipes inherited by a descendant after limactl exits", async () => {
  const f = await fakeLimactl();
  const controller = new AbortController();
  const reason = new Error("cancel inherited pipes");
  let pending: Promise<unknown> | undefined;
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  let descendant: number | undefined;
  try {
    await Deno.writeTextFile(
      f.bin,
      `#!/bin/sh
/bin/sleep 30 &
printf '%s %s' "$$" "$!" > "${f.dir}/pids"
exit 0
`,
    );
    pending = runLimactl(
      GlobalArgsSchema.parse(withFake(f)),
      ["info"],
      controller.signal,
    ).then(() => undefined, (e: unknown) => e);
    let leader: number | undefined;
    for (let attempt = 0; attempt < 150; attempt++) {
      const text = await Deno.readTextFile(`${f.dir}/pids`).catch(() => "");
      if (text) {
        [leader, descendant] = text.split(" ").map(Number);
        try {
          Deno.kill(leader, 0);
        } catch (e) {
          if (!(e instanceof Deno.errors.NotFound)) throw e;
          break;
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert(leader && descendant, "fake processes did not become ready");
    assertThrowsProcessGone(leader);
    Deno.kill(descendant, 0); // The inherited pipes still have a live owner.
    controller.abort(reason);
    const result = await Promise.race([
      pending,
      new Promise<"watchdog">((resolve) => {
        watchdog = setTimeout(() => resolve("watchdog"), 2000);
      }),
    ]);
    assert(result === reason, "caller cancellation reason was replaced");
  } finally {
    clearTimeout(watchdog);
    if (descendant) {
      try {
        Deno.kill(descendant, "SIGKILL");
      } catch { /* already gone */ }
    }
    controller.abort(reason);
    await pending;
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("already-cancelled calls preserve the reason without spawning limactl", async () => {
  const f = await fakeLimactl();
  try {
    const controller = new AbortController();
    const reason = new Error("already cancelled");
    controller.abort(reason);
    let caught: unknown;
    try {
      await runLimactl(
        GlobalArgsSchema.parse(withFake(f)),
        ["info"],
        controller.signal,
      );
    } catch (e) {
      caught = e;
    }
    assert(caught === reason, "caller cancellation reason was replaced");
    assertEquals(await f.calls(), []);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("runtime partial schema works while methods still enforce cross-field isolation", async () => {
  assert(behavior.globalArguments.partial().safeParse({ cpus: 3 }).success);
  const f = await fakeLimactl();
  try {
    for (
      const invalid of [
        { limaHome: HOME },
        { image: { ...args().image, arch: "x86_64" } },
        {
          portForwards: [{ guestPort: 8000, hostPort: 18000 }, {
            guestPort: 9000,
            hostPort: 18000,
          }],
        },
        { mounts: [{ location: "/srv/share" }, { location: "/srv/share" }] },
      ]
    ) {
      const r = fakeCtx(withFake(f, invalid));
      await assertRejects(() =>
        behavior.methods.inspect.execute({}, r.ctx as any)
      );
    }
    assertEquals(
      await f.calls(),
      [],
      "invalid inputs must fail before running limactl",
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("inspect accepts runtime type objects without adopting another owner's VM", async () => {
  const f = await fakeLimactl();
  try {
    const g = GlobalArgsSchema.parse(withFake(f));
    const dir = `${f.home}/${g.name}`;
    await f.set(
      "out.list",
      JSON.stringify({ name: g.name, status: "Stopped", dir }),
    );
    for (
      const markerType of [id.modelType, {
        raw: id.modelType,
        normalized: id.modelType,
      }]
    ) {
      for (const definitionId of [id.definitionId, "another-definition"]) {
        await writeOwned(f, { modelType: markerType, definitionId });
        const r = fakeCtx(withFake(f));
        await behavior.methods.inspect.execute(
          {},
          {
            ...r.ctx,
            modelType: { raw: id.modelType, normalized: id.modelType },
          } as any,
        );
        assertEquals(
          (r.written[`instance-${g.name}`] as any).state,
          definitionId === id.definitionId ? "owned" : "unmanaged",
        );
      }
    }
    const r = fakeCtx(withFake(f));
    await assertRejects(() =>
      behavior.methods.inspect.execute({}, { ...r.ctx, modelType: {} } as any)
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("inspect: a missing limactl is recorded as missing, not as an empty home", async () => {
  const f = await fakeLimactl();
  try {
    const g = GlobalArgsSchema.parse(
      withFake(f, { limactlPath: `${f.dir}/nope/limactl` }),
    );
    const obs = await observe(g, id, new AbortController().signal, "inspect");
    assertEquals(obs.host.limactl, "missing");
    assertEquals(obs.host.instancesInHome, null);
    assertEquals(obs.instance.state, "unknown");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("inspect: wrong version, malformed info, and malformed list are three different facts", async () => {
  const f = await fakeLimactl();
  try {
    const g = GlobalArgsSchema.parse(withFake(f));
    const sig = new AbortController().signal;
    await f.set(
      "out.info",
      JSON.stringify({ version: "2.1.0", limaHome: f.home, vmTypes: ["vz"] }),
    );
    assertEquals(
      (await observe(g, id, sig, "inspect")).host.limactl,
      "unsupported-version",
    );
    await f.set("out.info", "time=... level=info msg=hello");
    assertEquals(
      (await observe(g, id, sig, "inspect")).host.limactl,
      "malformed",
    );
    await f.set(
      "out.info",
      JSON.stringify({ version: "2.2.0", limaHome: f.home, vmTypes: ["vz"] }),
    );
    await f.set("out.list", "{broken");
    const obs = await observe(g, id, sig, "inspect");
    assertEquals(obs.host.limactl, "malformed");
    assertEquals(obs.instance.state, "unknown");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("inspect: an instance with the right name but no marker is unmanaged; LIMA_HOME reaches the child", async () => {
  const f = await fakeLimactl();
  try {
    const g = GlobalArgsSchema.parse(withFake(f));
    await f.set(
      "out.list",
      JSON.stringify({
        name: g.name,
        status: "Stopped",
        dir: `${f.home}/${g.name}`,
        vmType: "vz",
        arch: "aarch64",
        cpus: 4,
      }),
    );
    const obs = await observe(g, id, new AbortController().signal, "inspect");
    assertEquals(obs.instance.state, "unmanaged");
    assertEquals(obs.instance.status, "Stopped");
    assertEquals(obs.host.instancesInHome, 1);
    const env = await Deno.readTextFile(`${f.dir}/env.last`);
    assertStringIncludes(env, `LIMA_HOME=${f.home}`);
    assert(
      !/TYPESAFE|SWAMP|TOKEN|KEY=/.test(env),
      "no parent environment leaked",
    );
    assertEquals(
      env.trim().split("\n").filter((l) =>
        !l.startsWith("_") && !l.startsWith("PWD") && !l.startsWith("SHLVL")
      ).length,
      4,
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

for (
  const { os, arch, action, prerequisites } of [
    { os: "darwin", arch: "aarch64", action: "create", prerequisites: [] },
    {
      os: "linux",
      arch: "aarch64",
      action: "blocked-prerequisites",
      prerequisites: ["host os is linux; Lima vz needs macOS"],
    },
    {
      os: "darwin",
      arch: "x86_64",
      action: "blocked-prerequisites",
      prerequisites: ["host arch x86_64 does not match requested aarch64"],
    },
    {
      os: "linux",
      arch: "x86_64",
      action: "blocked-prerequisites",
      prerequisites: [
        "host os is linux; Lima vz needs macOS",
        "host arch x86_64 does not match requested aarch64",
      ],
    },
  ] as const
) {
  Deno.test(`plan: missing instance on ${os}/${arch}; validate is called with the rendered file; config is stored`, async () => {
    using _host = fakeHost(os, arch);
    const f = await fakeLimactl();
    try {
      const g = withFake(f);
      const { ctx, written, files } = fakeCtx(g);
      await behavior.methods.plan.execute({}, ctx as any);
      const plan = written["plan-assistant-vm"] as Record<string, any>;
      assertEquals(plan.action, action);
      assertEquals(plan.prerequisites, prerequisites);
      if (action === "blocked-prerequisites") {
        for (const method of ["create", "start", "stop", "destroy"] as const) {
          const error = await assertRejects(
            () =>
              behavior.methods[method].execute({
                configHash: "0".repeat(64),
                confirmName: "assistant-vm",
                preservation: "no-unique-data",
              } as never, fakeCtx(g).ctx as any),
            Error,
            "host is not ready",
          );
          for (const prerequisite of prerequisites) {
            assertStringIncludes(error.message, prerequisite);
          }
        }
        assert(
          !(await f.calls()).some((c) =>
            / (create|start|stop|delete) /.test(c)
          ),
        );
      }
      assertEquals(plan.validated, true);
      assertMatch(plan.configHash, /^[0-9a-f]{64}$/);
      const calls = await f.calls();
      assert(
        calls.some((c) => c.startsWith("--tty=false validate ")),
        calls.join("|"),
      );
      assertEquals(Object.keys(files).length, 1);
      const stored = JSON.parse(Object.values(files)[0]);
      assertEquals(stored.mounts, []);
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  });
}

Deno.test("plan: prerequisites block; an unmanaged instance blocks; drift says replacement-required", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    await f.set(
      "out.info",
      JSON.stringify({ version: "2.1.0", limaHome: f.home, vmTypes: ["vz"] }),
    );
    let r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    assertEquals(
      (r.written["plan-assistant-vm"] as any).action,
      "blocked-prerequisites",
    );

    await f.set(
      "out.info",
      JSON.stringify({ version: "2.2.0", limaHome: f.home, vmTypes: ["vz"] }),
    );
    const dir = `${f.home}/assistant-vm`;
    await f.set(
      "out.list",
      JSON.stringify({ name: "assistant-vm", status: "Stopped", dir }),
    );
    r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    assertEquals(
      (r.written["plan-assistant-vm"] as any).action,
      "blocked-unmanaged",
    );

    const marker = await writeOwned(f);
    r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    const plan = r.written["plan-assistant-vm"] as any;
    assertEquals(plan.action, "replacement-required");
    assertEquals(plan.diff, [
      "(observed configuration unavailable)",
      "(the definition changed after create)",
    ]);

    marker.configHash = plan.configHash;
    await Deno.writeTextFile(
      markerPath(GlobalArgsSchema.parse(g)),
      JSON.stringify(marker),
    );
    r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    assertEquals(
      (r.written["plan-assistant-vm"] as any).action,
      "replacement-required",
      "missing observed config must not become noop",
    );
    await f.set(
      "out.list",
      JSON.stringify({
        name: "assistant-vm",
        status: "Stopped",
        dir,
        config: { ...printed(g), futureOption: { enabled: false } },
      }),
    );
    r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    assertEquals((r.written["plan-assistant-vm"] as any).action, "noop");
    assertEquals((r.written["plan-assistant-vm"] as any).unknownFields, [
      "futureOption (unknown field, not checked)",
    ]);
    const drifted = printed(g);
    drifted.portForwards = [{ guestPortRange: [1, 10], ignore: true }];
    await f.set(
      "out.list",
      JSON.stringify({
        name: "assistant-vm",
        status: "Stopped",
        dir,
        config: drifted,
      }),
    );
    r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    assertEquals(
      (r.written["plan-assistant-vm"] as any).action,
      "replacement-required",
    );
    assertEquals((r.written["plan-assistant-vm"] as any).diff, [
      "portForwards[0].guestIP (missing)",
      "portForwards[0].guestIPMustBeZero (missing)",
      "portForwards[0].guestPortRange[1] (differs)",
      "portForwards[0].proto (missing)",
    ]);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("create: refuses a wrong hash and a name collision; on success writes the marker and releases the lock", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    const dir = `${f.home}/assistant-vm`;
    await f.set(
      "out.list",
      JSON.stringify({ name: "assistant-vm", status: "Stopped", dir }),
    );
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash: "0".repeat(64) },
          fakeCtx(g).ctx as any,
        ),
      Error,
      "already exists",
    );

    await f.set("out.list", "");
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash: "0".repeat(64) },
          fakeCtx(g).ctx as any,
        ),
      Error,
      "does not match",
    );

    const planned = fakeCtx(g);
    await behavior.methods.plan.execute({}, planned.ctx as any);
    const hash = (planned.written["plan-assistant-vm"] as any)
      .configHash as string;

    // Leftovers of our own earlier create, without a VM, do not block.
    await writeOwned(f, { instanceInode: null });
    await Deno.remove(dir, { recursive: true });
    await onCall(
      f,
      "create",
      makesVm(f, {
        name: "assistant-vm",
        status: "Stopped",
        dir,
        config: printed(g),
      }),
    );
    const before = (await f.calls()).length;
    const r = fakeCtx(g);
    await behavior.methods.create.execute({ configHash: hash }, r.ctx as any);
    const inst = r.written["instance-assistant-vm"] as any;
    assertEquals(inst.state, "owned");
    assertEquals(inst.changed, true);
    assertEquals(inst.createdConfigHash, hash);
    assertEquals(Object.keys(r.files), [`config-assistant-vm-${hash}`]);
    const calls = await f.calls();
    assert(
      calls.some((c) =>
        /^--tty=false create --name assistant-vm \S+\.yaml$/.test(c)
      ),
      calls.join("|"),
    );
    // Two checks in this create: before the lock and again under it.
    assertEquals(
      calls.slice(before).map((c) => c.split(" ")[1])
        .filter((c) => c === "validate" || c === "create"),
      ["validate", "validate", "create"],
    );
    const marker = JSON.parse(
      await Deno.readTextFile(markerPath(GlobalArgsSchema.parse(g))),
    );
    assertEquals(marker.instanceDir, dir);
    assertEquals(marker.modelId, id.modelId);
    assertEquals(await readDirIdentity(GlobalArgsSchema.parse(g)), {
      createId: marker.createId,
      inode: marker.instanceInode,
    });
    const release = await acquireLock(
      GlobalArgsSchema.parse(g),
      "post-create-test",
      { info: () => {}, warning: () => {} },
    );
    await release(); // Persistent inode remains, but the OS lock was released.
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("create: a failed limactl create is reported and nothing is deleted", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    const planned = fakeCtx(g);
    await behavior.methods.plan.execute({}, planned.ctx as any);
    const hash = (planned.written["plan-assistant-vm"] as any)
      .configHash as string;
    await f.set("exit.create", "1");
    await f.set("err.create", "FATA[0000] disk image download failed");
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash: hash },
          fakeCtx(g).ctx as any,
        ),
      Error,
      "Nothing was deleted",
    );
    const calls = await f.calls();
    assert(
      !calls.some((c) => c.includes(" delete ")),
      "no delete on the failure path",
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("OS lock refuses even an old live owner, releases on close, and refuses legacy files", async () => {
  const f = await fakeLimactl();
  try {
    const g = GlobalArgsSchema.parse(withFake(f, { lockStaleSec: 60 }));
    const log = { info: () => {}, warning: () => {} };
    const release = await acquireLock(g, "test", log);
    const path = `${f.home}/.swamp-owned/assistant-vm.lock`;
    const old = new Date(Date.now() - 120_000);
    await Deno.utime(path, old, old);
    await assertRejects(
      () => acquireLock(g, "test", log),
      Error,
      "holds the lock",
    );
    await release();
    const release2 = await acquireLock(g, "after-close", log);
    await release2();
    await Deno.writeTextFile(path, "{}");
    await Deno.utime(path, old, old);
    await assertRejects(
      () => acquireLock(g, "legacy", log),
      Error,
      "legacy or unreadable",
    );
    assertEquals(
      await Deno.readTextFile(path),
      "{}",
      "legacy evidence is preserved",
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("start/stop/destroy refuse an unmanaged instance; destroy refuses a running one, a wrong name, and a bare backup claim", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    const dir = `${f.home}/assistant-vm`;
    await f.set(
      "out.list",
      JSON.stringify({ name: "assistant-vm", status: "Running", dir }),
    );
    await assertRejects(
      () => behavior.methods.start.execute({}, fakeCtx(g).ctx as any),
      Error,
      "not owned",
    );
    await assertRejects(
      () => behavior.methods.stop.execute({}, fakeCtx(g).ctx as any),
      Error,
      "not owned",
    );
    await assertRejects(
      () =>
        behavior.methods.destroy.execute({
          confirmName: "assistant-vm",
          preservation: "no-unique-data",
        }, fakeCtx(g).ctx as any),
      Error,
      "not owned",
    );
    await writeOwned(f);
    await assertRejects(
      () =>
        behavior.methods.destroy.execute({
          confirmName: "other",
          preservation: "no-unique-data",
        }, fakeCtx(g).ctx as any),
      Error,
      "confirmName",
    );
    await assertRejects(
      () =>
        behavior.methods.destroy.execute({
          confirmName: "assistant-vm",
          preservation: "backup-verified",
        }, fakeCtx(g).ctx as any),
      Error,
      "backupRef",
    );
    await assertRejects(
      () =>
        behavior.methods.destroy.execute({
          confirmName: "assistant-vm",
          preservation: "no-unique-data",
        }, fakeCtx(g).ctx as any),
      Error,
      "stopped",
    );
    // A no-op still verifies the creation identity and observed config.
    const approved = renderTemplate(GlobalArgsSchema.parse(g), []);
    await f.set(
      "out.list",
      JSON.stringify({
        name: "assistant-vm",
        status: "Running",
        dir,
        config: printed(g),
      }),
    );
    const mp = markerPath(GlobalArgsSchema.parse(g));
    const marker = JSON.parse(await Deno.readTextFile(mp));
    marker.configHash = await sha256Hex(canonical(approved));
    await Deno.writeTextFile(mp, JSON.stringify(marker));
    // Running already: start is a no-op and calls nothing.
    const before = (await f.calls()).length;
    const r = fakeCtx(g);
    await behavior.methods.start.execute({}, r.ctx as any);
    assertEquals((r.written["instance-assistant-vm"] as any).changed, false);
    assert(!(await f.calls()).slice(before).some((c) => c.includes(" start ")));
    // Stop path: no --force ever.
    await Deno.writeTextFile(
      f.bin,
      (await Deno.readTextFile(f.bin)).replace(
        'sub="$1"',
        `sub="$1"\n[ "$sub" = stop ] && printf '%s' '${
          JSON.stringify({ name: "assistant-vm", status: "Stopped", dir })
        }' > "${f.dir}/out.list"`,
      ),
    );
    const s = fakeCtx(g);
    await behavior.methods.stop.execute({}, s.ctx as any);
    assertEquals((s.written["instance-assistant-vm"] as any).status, "Stopped");
    assert(
      (await f.calls()).some((c) => c === "--tty=false stop assistant-vm"),
    );
    assert(!(await f.calls()).some((c) => c.includes("--force")));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

// Security regression cases from the independent review; all process fixtures are offline.
Deno.test("image URLs reject userinfo, all queries and fragments before persistence", () => {
  for (
    const location of [
      "https://user:FAKE_PASSWORD@example.com/i",
      "https://example.com/i?token=FAKE_TOKEN",
      "https://example.com/i?",
      "https://example.com/i#secret",
      "http://example.com/i",
    ]
  ) {
    assert(
      !GlobalArgsSchema.safeParse(
        args({ image: { location, arch: "aarch64", digest: DIGEST } }),
      ).success,
    );
  }
});

Deno.test("mounts and homes reject noncanonical lexical components", () => {
  for (
    const location of [
      "/./etc",
      "//etc",
      "/srv/../etc",
      "/srv/./data",
      "/srv//data",
    ]
  ) {
    assert(
      !GlobalArgsSchema.safeParse(args({ mounts: [{ location }] })).success,
    );
    assert(!GlobalArgsSchema.safeParse(args({ limaHome: location })).success);
  }
  for (const limaHome of [HOME, `${HOME}/.lima`, `${HOME}/.lima/child`]) {
    assert(!GlobalArgsSchema.safeParse(args({ limaHome })).success);
  }
});

Deno.test("filesystem boundaries reject symlink mounts and aliases to default homes", async () => {
  const f = await fakeLimactl();
  try {
    await Deno.symlink(HOME, `${f.dir}/alias`);
    // A real path under another name, outside every denied root, so only the
    // look at the filesystem can refuse it: by case on macOS, a link on Linux.
    const aliased = Deno.build.os === "darwin" ? "/users/shared" : "/bin";
    assert(!mountIsDenied(aliased, HOME));
    assert(!mountIsDenied(await Deno.realPath(aliased), HOME));
    await assertRejects(
      async () =>
        await validatePaths(
          GlobalArgsSchema.parse(withFake(f, { limaHome: `${f.dir}/alias` })),
        ),
      Error,
      "dedicated",
    );
    await assertRejects(
      async () =>
        await validatePaths(
          GlobalArgsSchema.parse(
            withFake(f, { mounts: [{ location: aliased }] }),
          ),
        ),
      Error,
      "mount target is denied or aliased",
    );
    await assertRejects(
      async () =>
        await validatePaths(
          GlobalArgsSchema.parse(
            withFake(f, { limaHome: `${f.dir}/alias/.lima/new` }),
          ),
        ),
      Error,
      "dedicated",
    );
    const invalid = withFake(f, { limaHome: `${f.dir}/alias` });
    for (
      const method of [
        "inspect",
        "plan",
        "create",
        "start",
        "verify",
        "stop",
        "destroy",
      ] as const
    ) {
      await assertRejects(() =>
        behavior.methods[method].execute(
          {
            confirmName: "assistant-vm",
            preservation: "no-unique-data",
            configHash: "0".repeat(64),
          } as never,
          fakeCtx(invalid).ctx as any,
        )
      );
    }
    assertEquals(
      (await f.calls()).length,
      0,
      "no child runs before the mandatory boundary",
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

// ---------------------------------------------------------------------------
// Real Lima output, and what must not get through
// ---------------------------------------------------------------------------

// Printed by the official limactl for one real VM, stopped and running. Only
// the user, the paths, the time zone, the host port and the PIDs are replaced.
const REAL = ["2.2.0", "2.3.0", "2.3.1"].flatMap((v) =>
  ["stopped", "running"].map((s) => ({ version: v, state: s }))
);
const SCRIPT = "#!/bin/sh\necho ok > /etc/lt-provisioned\n";
const realArgs = () =>
  GlobalArgsSchema.parse(args({
    image: {
      location:
        "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img",
      arch: "aarch64",
      digest:
        "sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e",
    },
    cpus: 2,
    memory: "2GiB",
    disk: "10GiB",
    mounts: [{ location: "/srv/share" }],
    portForwards: [{ guestPort: 7830, hostPort: 17830 }],
    provision: [{ mode: "system", file: "/srv/p.sh", sha256: "0".repeat(64) }],
  }));
const realText = (r: { version: string; state: string }) =>
  Deno.readTextFile(
    new URL(
      `./tests/fixtures/lima-${r.version}-${r.state}.json`,
      import.meta.url,
    ),
  );

for (const r of REAL) {
  Deno.test(`real output of Lima ${r.version}, ${r.state}: read, and equal to the render`, async () => {
    const read = parseList(await realText(r), "assistant-vm") as any;
    assertEquals(read.problem, undefined);
    assertEquals(read.instance.status.toLowerCase(), r.state);
    assertEquals("hostname" in read.instance, false, "unrelated facts dropped");
    assertEquals(
      compareConfig(realArgs(), [SCRIPT], read.instance.config),
      { blocking: [], unknown: [], shortened: false },
    );
  });
}

Deno.test("each field that can weaken the isolation blocks, and is named without its value", async () => {
  const text = await realText({ version: "2.3.1", state: "stopped" });
  const cases: [string, (c: any) => void][] = [
    ["mounts (differs)", (c) => c.mounts.push({ location: "/SECRET" })],
    ["mounts[0].writable (differs)", (c) => c.mounts[0].writable = true],
    [
      "mounts[0].mountPoint (differs)",
      (c) => c.mounts[0].mountPoint = "/SECRET",
    ],
    ["mountType (differs)", (c) => c.mountType = "reverse-sshfs"],
    [
      "portForwards (differs)",
      (c) => c.portForwards.unshift({ hostIP: "0.0.0.0" }),
    ],
    ["portForwards[0].guestIP (differs)", (c) => c.portForwards.reverse()],
    [
      "portForwards[0].hostPortRange[1] (differs)",
      (c) => c.portForwards[0].hostPortRange = [17830, 17831],
    ],
    [
      "portForwards[0].hostSocket (unknown field)",
      (c) => c.portForwards[0].hostSocket = "/SECRET.sock",
    ],
    [
      "portForwards[0].guestSocket (unknown field)",
      (c) => c.portForwards[0].guestSocket = "/SECRET.sock",
    ],
    [
      "portForwards[0].reverse (unknown field)",
      (c) => c.portForwards[0].reverse = true,
    ],
    [
      "portForwards[0].static (unknown field)",
      (c) => c.portForwards[0].static = true,
    ],
    [
      "portForwards[1].guestIP (differs)",
      (c) => c.portForwards[1].guestIP = "127.0.0.1",
    ],
    [
      "portForwards[1].guestIPMustBeZero (differs)",
      (c) => c.portForwards[1].guestIPMustBeZero = true,
    ],
    ["ssh.forwardAgent (differs)", (c) => c.ssh.forwardAgent = true],
    ["ssh.forwardAgent (missing)", (c) => delete c.ssh.forwardAgent],
    ["ssh.overVsock (unknown field)", (c) => c.ssh.overVsock = true],
    ["ssh (not an object)", (c) => c.ssh = "SECRET"],
    ["propagateProxyEnv (missing)", (c) => delete c.propagateProxyEnv],
    [
      "networkOpts.hostLoopback (differs)",
      (c) => c.networkOpts.hostLoopback = "SECRET",
    ],
    ["networks (unknown field)", (c) => c.networks = [{ vzNAT: true }]],
    [
      "additionalDisks (unknown field)",
      (c) => c.additionalDisks = [{ name: "SECRET" }],
    ],
    ["blockDevices (unknown field)", (c) => c.blockDevices = ["/dev/SECRET"]],
    ["copyToHost (unknown field)", (c) => c.copyToHost = [{ host: "/SECRET" }]],
    ["env (unknown field)", (c) => c.env = { PATH: "" }],
    ["param (unknown field)", (c) => c.param = { A: "SECRET" }],
    ["dns (unknown field)", (c) => c.dns = ["192.0.2.1"]],
    ["probes (unknown field)", (c) => c.probes = [{ script: "SECRET" }]],
    ["base (unknown field)", (c) => c.base = [{ url: "SECRET" }]],
    ["message (unknown field)", (c) => c.message = "SECRET"],
    [
      "vmOpts (unknown field)",
      (c) => c.vmOpts = { vz: { rosetta: { enabled: true } } },
    ],
    [
      "hostResolver.hosts (unknown field)",
      (c) => c.hostResolver.hosts = { a: "SECRET" },
    ],
    ["caCerts.files (unknown field)", (c) => c.caCerts.files = ["/SECRET"]],
    [
      "firmware.images (unknown field)",
      (c) => c.firmware.images = [{ location: "/SECRET" }],
    ],
    ["audio.microphone (differs)", (c) => c.audio.microphone = true],
    ["video.display (differs)", (c) => c.video.display = "default"],
    ["containerd.user (differs)", (c) => c.containerd.user = true],
    [
      "images[0].kernel (unknown field)",
      (c) => c.images[0].kernel = { location: "/SECRET" },
    ],
    ["provision (differs)", (c) => c.provision.unshift({ script: "SECRET" })],
    ["provision[0].script (differs)", (c) => c.provision[0].script = "SECRET"],
    ["user.uid (differs)", (c) => c.user.uid = 0],
    ["user.name (differs)", (c) => c.user.name = "SECRET"],
    ["user.home (differs)", (c) => c.user.home = "/SECRET"],
    ["user (missing)", (c) => delete c.user],
    ["timezone (differs)", (c) => c.timezone = "UTC\nruncmd: [SECRET]"],
    ["timezone (differs)", (c) => c.timezone = "-"],
    ["timezone (differs)", (c) => c.timezone = "SECRET/Zone"],
    ["tpm (differs)", (c) => c.tpm = true],
    ["future (unknown field)", (c) => c.future = 0],
    ["future (unknown field)", (c) => c.future = [false]],
    ["future (unknown field)", (c) => c.future = { deep: { on: false } }],
    ["__proto__ (unknown field)", (c) =>
      Object.defineProperty(c, "__proto__", {
        value: { a: 1 },
        enumerable: true,
      })],
    ["x\\u001b (unknown field)", (c) => c["x\x1b"] = 1],
  ];
  for (const [path, change] of cases) {
    const inst = JSON.parse(text);
    change(inst.config);
    // Through the parser as well, so nothing is lost on the way.
    const read = parseList(JSON.stringify(inst), "assistant-vm") as any;
    const found = compareConfig(realArgs(), [SCRIPT], read.instance.config);
    assert(found.blocking.includes(path), `${path}: ${found.blocking}`);
    const checks = configChecks(realArgs(), [SCRIPT], read.instance.config);
    assertEquals(checks[0].pass, false, path);
    assertStringIncludes(checks[0].detail, path);
    assert(!JSON.stringify([found, checks]).includes("SECRET"), path);
  }
});

Deno.test("an unknown field that is off is named as not checked, and does not block", async () => {
  const inst = JSON.parse(
    await realText({ version: "2.3.1", state: "running" }),
  );
  Object.assign(inst.config, {
    a: false,
    b: "",
    c: null,
    d: [],
    e: {},
    f: { on: false, list: [] },
  });
  inst.config.portForwards[1].strict = false;
  const found = compareConfig(realArgs(), [SCRIPT], inst.config);
  assertEquals(found.blocking, []);
  assertEquals(
    found.unknown.sort(),
    ["a", "b", "c", "d", "e", "f", "portForwards[1].strict"],
  );
  const check = configChecks(realArgs(), [SCRIPT], inst.config).at(-1)!;
  assertEquals(check.pass, true);
  assertStringIncludes(check.detail, "unknown field, not checked: ");
});

Deno.test("a configuration that is not there or not an object fails each check", () => {
  for (const config of [undefined, null, "x", []]) {
    const checks = configChecks(GlobalArgsSchema.parse(args()), [], config);
    assert(checks.slice(0, 4).every((c) => !c.pass), String(config));
    // No check may say that the fields are equal when there are none.
    assert(!JSON.stringify(checks).includes("equals the approved render"));
  }
});

for (
  const { end, exit, makes, says, state } of [
    {
      end: "leaves a VM",
      exit: "1",
      makes: true,
      says: "recorded as ours",
      state: "owned",
    },
    {
      end: "leaves nothing",
      exit: "1",
      makes: false,
      says: "No VM is left",
      state: "missing",
    },
  ]
) {
  Deno.test(`create: a limactl create that fails and ${end} can be cleaned up`, async () => {
    using _host = fakeHost("darwin", "aarch64");
    const f = await fakeLimactl();
    try {
      const g = withFake(f);
      const inst = {
        name: "assistant-vm",
        status: "Stopped",
        dir: `${f.home}/assistant-vm`,
      };
      await onCall(
        f,
        "create",
        `${
          makes ? makesVm(f, inst) : ":"
        }\nprintf 'time="t" level=info msg="progress"\\ntime="t" level=fatal msg="SECRET: unexpected HTTP status Not Found"\\n' >&2; exit ${exit}`,
      );
      const configHash = await sha256Hex(
        canonical(renderTemplate(GlobalArgsSchema.parse(g), [])),
      );
      const error = await assertRejects(
        () =>
          behavior.methods.create.execute(
            { configHash },
            fakeCtx(g).ctx as any,
          ),
        Error,
        says,
      );
      assertStringIncludes(
        error.message,
        "(failed): the image server refused the download.",
      );
      assert(!error.message.includes("SECRET"));
      let r = fakeCtx(g);
      await behavior.methods.inspect.execute({}, r.ctx as any);
      assertEquals((r.written["instance-assistant-vm"] as any).state, state);
      if (!makes) return;
      await onCall(
        f,
        "delete",
        `rm -r "${f.home}/assistant-vm"; : > "${f.dir}/out.list"`,
      );
      r = fakeCtx(g);
      await behavior.methods.destroy.execute({
        confirmName: "assistant-vm",
        preservation: "no-unique-data",
      }, r.ctx as any);
      assertEquals(
        (r.written["instance-assistant-vm"] as any).state,
        "missing",
      );
      for (const path of ["assistant-vm", ".swamp-owned/assistant-vm.json"]) {
        await assertRejects(
          () => Deno.lstat(`${f.home}/${path}`),
          Deno.errors.NotFound,
        );
      }
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  });
}

Deno.test("create: an answer that cannot be read after success names the field; the VM stays ours", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    await onCall(f, "create", makesVm(f, { name: "assistant-vm", status: 1 }));
    const configHash = await sha256Hex(
      canonical(renderTemplate(GlobalArgsSchema.parse(g), [])),
    );
    const error = await assertRejects(
      () =>
        behavior.methods.create.execute({ configHash }, fakeCtx(g).ctx as any),
      Error,
      "cannot read field status: expected string",
    );
    assertStringIncludes(error.message, "recorded as ours");
    const marker = JSON.parse(
      await Deno.readTextFile(markerPath(GlobalArgsSchema.parse(g))),
    );
    assertEquals(typeof marker.instanceInode, "number");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("create: a cancel while limactl create runs still binds the marker to the VM", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    const dir = `${f.home}/assistant-vm`;
    await onCall(
      f,
      "create",
      makesVm(f, { name: "assistant-vm", status: "Stopped", dir }) +
        `\n: > "${f.dir}/made"\nexec sleep 30`,
    );
    const configHash = await sha256Hex(
      canonical(renderTemplate(GlobalArgsSchema.parse(g), [])),
    );
    const stop = new AbortController();
    const { ctx } = fakeCtx(g);
    ctx.signal = stop.signal;
    const run = assertRejects(
      () => behavior.methods.create.execute({ configHash }, ctx as any),
      Error,
      "caller cancelled",
    );
    // Bounded: a create that ends early, or never starts the fake, must fail
    // this test and not hang it.
    let ended = false;
    run.then(() => ended = true, () => ended = true);
    const deadline = Date.now() + 10_000;
    while (!await Deno.stat(`${f.dir}/made`).catch(() => null)) {
      assert(!ended && Date.now() < deadline, "the fake create did not start");
      await new Promise((r) => setTimeout(r, 10));
    }
    stop.abort(new Error("caller cancelled"));
    await run;
    const obs = await observe(
      GlobalArgsSchema.parse(g),
      id,
      new AbortController().signal,
      "inspect",
    );
    assertEquals(obs.instance.state, "owned");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a VM that replaced ours is never touched: new VM, clone, foreign VM during create", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const dir = inst.dir;
    const refused = async () => {
      for (const method of ["start", "stop", "destroy"] as const) {
        await assertRejects(
          () =>
            behavior.methods[method].execute({
              confirmName: "assistant-vm",
              preservation: "no-unique-data",
            } as never, fakeCtx(withFake(f)).ctx as any),
          Error,
          "not owned",
        );
      }
    };
    // A clone that was renamed: same lima.yaml, new directory.
    await Deno.rename(dir, `${dir}-old`);
    await vmDir(f.home);
    await refused();
    // A new VM with the old name: no create ID of ours.
    await vmDir(f.home, crypto.randomUUID());
    await refused();
    await Deno.writeTextFile(`${dir}/lima.yaml`, "{}\n");
    await refused();
    // limactl create refuses because somebody else was faster.
    await Deno.remove(`${f.home}/.swamp-owned/assistant-vm.json`);
    await f.set("out.list", "");
    await onCall(
      f,
      "create",
      `printf '%s' '${
        JSON.stringify(inst)
      }' > "${f.dir}/out.list"; echo exists >&2; exit 1`,
    );
    const configHash = await sha256Hex(
      canonical(renderTemplate(GlobalArgsSchema.parse(withFake(f)), [])),
    );
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash },
          fakeCtx(withFake(f)).ctx as any,
        ),
      Error,
      "not proven to be ours",
    );
    await refused();
    assert(!(await f.calls()).some((c) => / (start|stop|delete) /.test(c)));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a mount that is, holds, or lies in the Lima home is refused", async () => {
  // A real folder outside the denied roots, with a real parent.
  const dir = Deno.build.os === "darwin" ? "/Users/Shared" : "/usr/share";
  const parent = dir.slice(0, dir.lastIndexOf("/"));
  const check = (limaHome: string) =>
    validatePaths(
      GlobalArgsSchema.parse(
        args({ limaHome, mounts: [{ location: dir, writable: true }] }),
      ),
    );
  for (const home of [dir, `${dir}/none/lima`, parent]) {
    await assertRejects(() => check(home), Error, "overlaps the Lima home");
  }
  await check(`${dir}-lima`);
});

Deno.test("a share that is gone from the Mac blocks start, not inspect, stop or destroy", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const g = withFake(f, { mounts: [{ location: "/srv/no-such-share" }] });
    await assertRejects(
      () => behavior.methods.start.execute({}, fakeCtx(g).ctx as any),
      Error,
      "mount location does not exist",
    );
    await behavior.methods.inspect.execute({}, fakeCtx(g).ctx as any);
    await behavior.methods.stop.execute({}, fakeCtx(g).ctx as any);
    // Swamp runs these checks before stop and destroy.
    for (const [name, check] of Object.entries(behavior.checks)) {
      if ("appliesTo" in check) continue;
      if (name === "approved-limactl") continue;
      assertEquals(await check.execute({ globalArgs: g }), { pass: true });
    }
    await onCall(f, "delete", `rm -r "${inst.dir}"; : > "${f.dir}/out.list"`);
    const r = fakeCtx(g);
    await behavior.methods.destroy.execute({
      confirmName: "assistant-vm",
      preservation: "no-unique-data",
    }, r.ctx as any);
    assertEquals((r.written["instance-assistant-vm"] as any).state, "missing");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("plan: a script that is not the reviewed one is not rendered, hashed or stored", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const r = fakeCtx(withFake(f, {
      provision: [{ mode: "system", file: f.bin, sha256: "0".repeat(64) }],
    }));
    await behavior.methods.plan.execute({}, r.ctx as any);
    const plan = r.written["plan-assistant-vm"] as any;
    assertEquals(plan.action, "blocked-prerequisites");
    assertEquals(plan.configHash, null);
    assertEquals(PlanSchema.parse(plan), plan);
    assert(!PlanSchema.safeParse({ ...plan, configHash: "" }).success);
    assertEquals(plan.validated, false);
    assertStringIncludes(plan.prerequisites.join(), "hash mismatch");
    // Both hashes in full: a record says when it leaves something out.
    assertEquals(
      plan.prerequisites.join().match(/[0-9a-f]{64}/g)?.length,
      2,
    );
    assert(!JSON.stringify(r).includes("config-assistant-vm"));
    assert(!(await f.calls()).some((c) => c.includes(" validate ")));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a Lima home inside a VM is refused, and destroy keeps a VM that holds another home", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const inner = GlobalArgsSchema.parse(
      withFake(f, { limaHome: `${inst.dir}/SECRET/inner` }),
    );
    // The VM's directory has a lima.yaml; the inner home need not exist yet.
    await assertRejects(
      () => validatePaths(inner),
      Error,
      "inside the directory of a Lima VM",
    );
    const destroy = () =>
      behavior.methods.destroy.execute({
        confirmName: "assistant-vm",
        preservation: "no-unique-data",
      }, fakeCtx(withFake(f)).ctx as any);
    await Deno.mkdir(`${inst.dir}/SECRET/inner/b`, { recursive: true });
    const refused = await assertRejects(
      destroy,
      Error,
      "directory that Lima did not make",
    );
    assert(!refused.message.includes("SECRET"));
    await Deno.remove(`${inst.dir}/SECRET`, { recursive: true });
    // A link is only unlinked by the delete, so it does not block.
    await Deno.symlink(f.dir, `${inst.dir}/link`);
    await requireNoForeignContent(GlobalArgsSchema.parse(withFake(f)));
    // When the look itself fails, nothing is deleted.
    using _readDir = {
      [Symbol.dispose]: ((real) => () => {
        Deno.readDir = real;
      })(Deno.readDir),
    };
    Deno.readDir = () => {
      throw new Deno.errors.PermissionDenied("no");
    };
    await assertRejects(destroy, Error, "cannot check what");
    assert(!(await f.calls()).some((c) => c.includes(" delete ")));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a config that Lima's list could not give back is refused by plan and create", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const file = `${f.dir}/big.sh`;
    // 200,000 characters that Lima prints as six bytes each.
    const script = "<".repeat(200_000);
    await Deno.writeTextFile(file, script);
    const g = withFake(f, {
      provision: [{ mode: "system", file, sha256: await sha256Hex(script) }],
    });
    const rendered = renderTemplate(GlobalArgsSchema.parse(g), [script]);
    assertStringIncludes(configTooLarge(rendered)!, "the limit is 1048576");
    assertEquals(
      configTooLarge(
        renderTemplate(GlobalArgsSchema.parse(g), ["a".repeat(1_000_000)]),
      ),
      null,
    );
    const r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    const plan = r.written["plan-assistant-vm"] as any;
    assertEquals(plan.action, "blocked-prerequisites");
    assertEquals(Object.keys(r.files), [], "no config file over the limit");
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash: plan.configHash },
          fakeCtx(g).ctx as any,
        ),
      Error,
      "refusing to create: the rendered config",
    );
    assert(!(await f.calls()).some((c) => c.includes(" create ")));
    // A list of several large VMs, over the cap of other commands, is read.
    const inst = { name: "other", config: "a".repeat(3_000_000) };
    await f.set("out.list", JSON.stringify(inst));
    const obs = await observe(
      GlobalArgsSchema.parse(g),
      id,
      new AbortController().signal,
      "inspect",
    );
    assertEquals(obs.host.limactl, "ok");
    assertEquals(obs.host.instancesInHome, 1);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("create refuses for every reason for which plan is blocked, before the marker", async () => {
  type Setup = (f: Fake) => Promise<Record<string, unknown> | void>;
  const info = (f: Fake, over: Record<string, unknown>) =>
    f.set(
      "out.info",
      JSON.stringify({
        version: "2.2.0",
        limaHome: f.home,
        vmTypes: ["vz"],
        ...over,
      }),
    );
  const vm = (f: Fake) =>
    f.set(
      "out.list",
      JSON.stringify({
        name: "assistant-vm",
        status: "Stopped",
        dir: `${f.home}/assistant-vm`,
      }),
    );
  const script = async (f: Fake, text: string, sha256?: string) => {
    const file = `${f.dir}/p.sh`;
    await Deno.writeTextFile(file, text);
    return {
      provision: [{
        mode: "system",
        file,
        sha256: sha256 ?? await sha256Hex(text),
      }],
    };
  };
  const fail = async (f: Fake, sub: string) => {
    await f.set(`exit.${sub}`, "1");
    await f.set(`err.${sub}`, `no ${sub} today`);
  };
  // The text that plan stores; for an instance in the way, its state.
  const cases: [string, Setup, typeof Deno.build.os?, "x86_64"?][] = [
    ["host os is linux", async () => {}, "linux"],
    ["host arch x86_64", async () => {}, "darwin", "x86_64"],
    ["is not installed", (f) => Deno.remove(f.bin)],
    ["limactl info failed", (f) => fail(f, "info")],
    ["limactl info: ", (f) => f.set("out.info", "no json")],
    ["approved version is", (f) => info(f, { version: "2.1.0" })],
    ["is not offered", (f) => info(f, { vmTypes: ["qemu"] })],
    ["did not honour LIMA_HOME", (f) => info(f, { limaHome: "/elsewhere" })],
    ["limactl list failed", (f) => fail(f, "list")],
    ["limactl list: ", (f) => f.set("out.list", "no json")],
    ["ownership marker is unreadable", async (f) => {
      await Deno.mkdir(`${f.home}/.swamp-owned`);
      await Deno.writeTextFile(`${f.home}/.swamp-owned/assistant-vm.json`, "{");
    }],
    ["script is unreadable", async (f) => {
      const over = await script(f, "true");
      await Deno.remove(`${f.dir}/p.sh`);
      return over;
    }],
    ["script hash mismatch", (f) => script(f, "true", "0".repeat(64))],
    ['contains "{{"', (f) => script(f, "{{.Name}}")],
    ["the limit is 1048576", (f) => script(f, "<".repeat(200_000))],
    ["limactl validate rejected", (f) => fail(f, "validate")],
    ["unmanaged", vm],
    // The marker of another definition, with and without its VM.
    ["unmanaged", async (f) => {
      await writeOwned(f, { definitionId: "def-2" });
      await vm(f);
    }],
    ["orphan-marker", async (f) => {
      await writeOwned(f, { definitionId: "def-2" });
      await Deno.remove(`${f.home}/assistant-vm`, { recursive: true });
    }],
  ];
  for (const [reason, setup, os, arch] of cases) {
    using _host = fakeHost(os ?? "darwin", arch ?? "aarch64");
    const f = await fakeLimactl();
    try {
      const g = withFake(f, await setup(f) ?? {});
      const marker = markerPath(GlobalArgsSchema.parse(g));
      const read = () => Deno.readTextFile(marker).catch(() => null);
      const before = await read();
      const r = fakeCtx(g);
      await behavior.methods.plan.execute({}, r.ctx as any);
      const plan = r.written["plan-assistant-vm"] as any;
      assert(plan.action.startsWith("blocked-"), `${reason}: ${plan.action}`);
      const reasons = plan.action === "blocked-unmanaged"
        ? [plan.observedState]
        : plan.prerequisites;
      assertStringIncludes(reasons.join("; "), reason);
      const c = fakeCtx(g);
      const error = await assertRejects(
        () =>
          behavior.methods.create.execute(
            { configHash: plan.configHash ?? "0".repeat(64) },
            c.ctx as any,
          ),
        Error,
      );
      for (const r of reasons) assertStringIncludes(error.message, r);
      assertEquals(await read(), before, `${reason}: marker`);
      assertEquals(c.written, {}, reason);
      assert(!(await f.calls()).some((c) => c.includes(" create ")), reason);
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  }
});

Deno.test("a script with {{ is refused before create and start", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const file = `${f.dir}/template.sh`;
    // Short here, a megabyte after Lima evaluates it.
    const script = '{{printf "%0999999d" 1}}';
    await Deno.writeTextFile(file, script);
    const g = withFake(f, {
      provision: [{ mode: "system", file, sha256: await sha256Hex(script) }],
    });
    await assertRejects(
      () => behavior.methods.start.execute({}, fakeCtx(g).ctx as any),
      Error,
      'contains "{{"',
    );
    await f.set("out.list", "");
    await Deno.remove(inst.dir, { recursive: true });
    const r = fakeCtx(g);
    await behavior.methods.plan.execute({}, r.ctx as any);
    const plan = r.written["plan-assistant-vm"] as any;
    assertEquals(plan.action, "blocked-prerequisites");
    assertStringIncludes(plan.prerequisites.join(), 'contains "{{"');
    await assertRejects(
      () =>
        behavior.methods.create.execute(
          { configHash: "0".repeat(64) },
          fakeCtx(g).ctx as any,
        ),
      Error,
      'contains "{{"',
    );
    assert(!(await f.calls()).some((c) => / (create|start) /.test(c)));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("user lock: a time limit with a clear message, a cancel, and nothing left behind", async () => {
  const signal = new AbortController().signal;
  const before = [...Deno.readDirSync(LOCK_HOME)].length;
  const release = await acquireUserLock(signal);
  const started = Date.now();
  await assertRejects(
    () => acquireUserLock(signal, 300),
    Error,
    "another create or destroy of this Mac user did not end within 0.3s",
  );
  assert(Date.now() - started >= 300);
  const stop = new AbortController();
  const waiting = assertRejects(
    () => acquireUserLock(stop.signal),
    Error,
    "caller cancelled",
  );
  stop.abort(new Error("caller cancelled"));
  await waiting;
  // One that waits gets the lock as soon as it is free.
  const next = acquireUserLock(signal, 5_000);
  release();
  (await next)();
  // The Mac slept: the lock is free again, but the time is long over.
  const held = await acquireUserLock(signal);
  let holding = true;
  const free = () => {
    if (holding) held();
    holding = false;
  };
  const now = Date.now;
  // The clock stands still, so only the jump below can end the time.
  const start = now();
  const tryLock = Deno.FsFile.prototype.tryLock;
  try {
    Date.now = () => start;
    // First attempt: refused, in time. Then the Mac sleeps, and when the
    // second attempt comes the lock is free and the time is over.
    let attempts = 0;
    Deno.FsFile.prototype.tryLock = function (exclusive) {
      if (++attempts === 2) {
        free();
        Date.now = () => start + 3_600_000;
      }
      return tryLock.call(this, exclusive);
    };
    await assertRejects(
      () => acquireUserLock(signal, 5_000),
      Error,
      "did not end within 5s",
    );
    assertEquals(attempts, 2);
  } finally {
    Date.now = now;
    free();
    Deno.FsFile.prototype.tryLock = tryLock;
  }
  // The late one gave the lock back.
  (await acquireUserLock(signal, 100))();
  assertEquals([...Deno.readDirSync(LOCK_HOME)].length, before);
});

Deno.test("user lock: another process holds it, and its crash frees it", async () => {
  const signal = new AbortController().signal;
  const source = `import os from "node:os";
os.userInfo = () => ({ homedir: ${JSON.stringify(LOCK_HOME)} });
const { acquireUserLock } = await import(${
    JSON.stringify(new URL("./lima.ts", import.meta.url).href)
  });
await acquireUserLock(new AbortController().signal);
console.log("locked"); setInterval(()=>{},1000);`;
  const child = new Deno.Command(Deno.execPath(), {
    args: ["eval", "--cached-only", source],
    stdin: "null",
    stdout: "piped",
    stderr: "null",
  }).spawn();
  try {
    const reader = child.stdout.getReader();
    const first = await reader.read();
    reader.releaseLock();
    assertStringIncludes(new TextDecoder().decode(first.value), "locked");
    await assertRejects(
      () => acquireUserLock(signal, 100),
      Error,
      "did not end within",
    );
  } finally {
    child.kill("SIGKILL");
    await child.status;
    await child.stdout.cancel();
  }
  (await acquireUserLock(signal, 100))();
});

Deno.test("create and destroy hold the user lock, and check the paths under it before they make a directory", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const g = withFake(f);
    const inner = withFake(f, { limaHome: `${f.home}/assistant-vm/inner` });
    const hash = async (a: Record<string, unknown>) =>
      await sha256Hex(
        canonical(renderTemplate(GlobalArgsSchema.parse(a), [])),
      );
    const inst = {
      name: "assistant-vm",
      status: "Stopped",
      dir: `${f.home}/assistant-vm`,
      config: printed(g),
    };
    const busy =
      `n=0; : > "${f.dir}/busy-$sub"; while [ ! -e "${f.dir}/go" ] && [ $n -lt 200 ]; do sleep 0.05; n=$((n+1)); done`;
    await onCall(f, "create", `${busy}\n${makesVm(f, inst)}`);
    await onCall(
      f,
      "delete",
      `${busy}\nrm -r "${inst.dir}"; : > "${f.dir}/out.list"`,
    );
    const held = async (sub: string) => {
      const deadline = Date.now() + 10_000;
      while (!await Deno.stat(`${f.dir}/busy-${sub}`).catch(() => null)) {
        assert(Date.now() < deadline, `${sub} did not start`);
        await new Promise((r) => setTimeout(r, 10));
      }
      await assertRejects(
        () => acquireUserLock(new AbortController().signal, 50),
        Error,
        "did not end within",
      );
    };
    // The fake answers with the home that it was given.
    await onCall(
      f,
      "info",
      `sed "s#\"${f.home}\"#\"$LIMA_HOME\"#" "${f.dir}/out.info"; exit 0`,
    );
    const outer = behavior.methods.create.execute(
      { configHash: await hash(g) },
      fakeCtx(g).ctx as any,
    );
    await held("create");
    // The inner create passes its first checks now, then waits for the lock.
    const nested = assertRejects(
      async () =>
        await behavior.methods.create.execute(
          { configHash: await hash(inner) },
          fakeCtx(inner).ctx as any,
        ),
      Error,
      "inside the directory of a Lima VM",
    );
    await new Promise((r) => setTimeout(r, 300));
    await assertRejects(() => Deno.lstat(inst.dir), Deno.errors.NotFound);
    await Deno.writeTextFile(`${f.dir}/go`, "");
    await outer;
    await nested;
    await assertRejects(
      () => Deno.lstat(`${inst.dir}/inner`),
      Deno.errors.NotFound,
    );
    await Deno.remove(`${f.dir}/go`);
    const destroyed = behavior.methods.destroy.execute({
      confirmName: "assistant-vm",
      preservation: "no-unique-data",
    }, fakeCtx(g).ctx as any);
    await held("delete");
    await Deno.writeTextFile(`${f.dir}/go`, "");
    await destroyed;
    (await acquireUserLock(new AbortController().signal, 50))();
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("guest mounts must have the approved place and be virtiofs", () => {
  const g = GlobalArgsSchema.parse(
    args({ mounts: [{ location: "/srv/share" }] }),
  );
  const pass = (line: string) => guestMountsCheck(g, line).pass;
  assert(pass("/ ext4\t/srv/share virtiofs\t"));
  assert(!pass("/ ext4\t"));
  assert(!pass("/ ext4\t/srv/share fuse.sshfs\t"));
  assert(!pass("/ ext4\t/srv/share 9p\t"));
  assert(!pass("/ ext4\t/srv/share virtiofs\t/srv/share virtiofs\t"));
  assertEquals(
    guestMountsCheck(g, "/ ext4\t/srv/share virtiofs\t/srv/share virtiofs\t")
      .detail,
    "1 approved, 2 in the guest: 0 missing, 1 not approved",
  );
  assertEquals(guestMountsCheck(g, "/ ext4\t/SECRET virtiofs\t"), {
    name: "guest-mounts",
    pass: false,
    detail: "1 approved, 1 in the guest: 1 missing, 1 not approved",
  });
  assert(!pass(""));
  // Without approved mounts, text that is no mount list is not "no shares".
  const none = GlobalArgsSchema.parse(args());
  const clean = (line: string) => guestMountsCheck(none, line).pass;
  assert(
    clean(
      "/ ext4\t/proc proc\t/run/user/501 tmpfs\t/a\\x20b ext4\t/mnt/a;b tmpfs\t",
    ),
  );
  for (
    const line of [
      "unreadable",
      "/ ext4\tunreadable\t",
      "/ ext4\t/proc\t",
      "/ ext4\trelative ext4\t",
      "/ ext4\t/x y virtiofs\t",
      "/proc proc\t/dev devtmpfs\t",
    ]
  ) assert(!clean(line), line);
});

Deno.test("the README example holds placeholders that nobody can use by accident", async () => {
  const readme = await Deno.readTextFile(
    new URL("./README.md", import.meta.url),
  );
  const value = (key: string) =>
    readme.match(new RegExp(`^\\s+${key}: (<.*>)$`, "m"))?.[1];
  const limaHome = value("limaHome");
  const file = value("file");
  assert(limaHome && file, "both paths are placeholders");
  const script = { mode: "system", sha256: "0".repeat(64) };
  const ok = (over: Record<string, unknown>) =>
    GlobalArgsSchema.safeParse(args(over)).success;
  assert(ok({ provision: [{ ...script, file: "/x/base.sh" }] }));
  assert(!ok({ limaHome }));
  assert(!ok({ provision: [{ ...script, file }] }));
});

Deno.test("backupRef is marked as sensitive", () => {
  const shape = behavior.methods.destroy.arguments.shape;
  assertEquals(shape.backupRef.meta()?.sensitive, true);
});

Deno.test("a denied place is denied in any upper or lower case", () => {
  const home = "/Users/example";
  for (
    const place of [
      "/users/example",
      "/USERS/EXAMPLE/work",
      "/users",
      "/system/x",
      "/VOLUMES/x",
      "/Private/tmp",
      "/srv/.SSH",
      "/srv/.Aws/x",
      "/srv/.Config",
    ]
  ) assert(mountIsDenied(place, home), place);
  for (const place of ["/srv/share", "/srv/ssh", "/Users2/x", "/srv/.sshx"]) {
    assert(!mountIsDenied(place, home), place);
  }
});

Deno.test("the user's home and Lima's default home are refused in any case", () => {
  const home = Deno.env.get("HOME")!;
  const ok = (limaHome: string) =>
    GlobalArgsSchema.safeParse(args({ limaHome })).success;
  for (const bad of [home, `${home}/.lima`, `${home}/.lima/x`]) {
    for (const spelled of [bad, bad.toUpperCase(), bad.toLowerCase()]) {
      assert(!ok(spelled), spelled);
    }
  }
  assert(ok(`${home}/.lima2`));
  assert(ok(`${home}/lima`));
});

Deno.test("Lima's default home behind a linked user home is refused in any case", async () => {
  const dir = await Deno.realPath(await Deno.makeTempDir());
  const home = Deno.env.get("HOME");
  try {
    await Deno.mkdir(`${dir}/real`);
    await Deno.symlink(`${dir}/real`, `${dir}/link`);
    Deno.env.set("HOME", `${dir}/link`);
    // The schema compares with the link and sees nothing wrong.
    const g = (name: string) =>
      GlobalArgsSchema.parse(args({ limaHome: `${dir}/real/${name}` }));
    for (const name of [".lima", ".LIMA", ".Lima/x"]) {
      await assertRejects(
        () => validateHome(g(name)),
        Error,
        "canonical and dedicated",
      );
    }
    await validateHome(g("own"));
  } finally {
    if (home === undefined) Deno.env.delete("HOME");
    else Deno.env.set("HOME", home);
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("records are named by VM and home, a config file by its full hash", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const run = async (limaHome: string) => {
      await f.set(
        "out.info",
        JSON.stringify({ version: "2.2.0", limaHome, vmTypes: ["vz"] }),
      );
      const r = fakeCtx(withFake(f, { limaHome }));
      await behavior.methods.plan.execute({}, r.ctx as any);
      const { configHash } = r.written["plan-assistant-vm"] as any;
      assertEquals(Object.keys(r.files), [`config-assistant-vm-${configHash}`]);
      return r.names;
    };
    const other = `${f.dir}/other`;
    await Deno.mkdir(other);
    for (const home of [f.home, other]) {
      const hash = (await sha256Hex(home)).slice(0, 32);
      assertEquals(
        await run(home),
        ["host", "instance", "plan"].map((k) => `${k}-assistant-vm-${hash}`),
      );
    }
    await ownedFixture(f, "Running");
    await f.set("out.shell", "aarch64\nubuntu 24.04\n/ ext4\t\nrunning\n");
    await f.set(
      "out.info",
      JSON.stringify({ version: "2.2.0", limaHome: f.home, vmTypes: ["vz"] }),
    );
    const v = fakeCtx(withFake(f));
    await behavior.methods.verify.execute({}, v.ctx as any);
    assertEquals(
      v.names.at(-1),
      `verification-assistant-vm-${(await sha256Hex(f.home)).slice(0, 32)}`,
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a loopback address has four real parts", () => {
  const ok = (hostIP: string) =>
    GlobalArgsSchema.safeParse(
      args({ portForwards: [{ guestPort: 80, hostPort: 8080, hostIP }] }),
    ).success;
  for (const good of ["127.0.0.1", "127.255.255.254", "127.10.99.199"]) {
    assert(ok(good), good);
  }
  for (
    const bad of ["127.999.999.999", "127.0.0.256", "127.0.0.01", "128.0.0.1"]
  ) assert(!ok(bad), bad);
});

Deno.test("verify: a degraded guest is read, and an unreachable one says so", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f, "Running");
    await f.set("out.shell", "aarch64\nubuntu 24.04\n/ ext4\t\ndegraded\n");
    const verify = async (over = {}) => {
      const r = fakeCtx(withFake(f, over));
      await behavior.methods.verify.execute({}, r.ctx as any);
      const v = r.written["verification-assistant-vm"] as any;
      return Object.fromEntries(v.checks.map((c: any) => [c.name, c]));
    };
    let checks = await verify();
    assertEquals(checks["config-identity"].pass, true);
    assertEquals(checks["definition-identity"].pass, true);
    assertEquals(checks["guest-identity"].pass, true);
    assertEquals(checks["guest-readiness"], {
      name: "guest-readiness",
      pass: false,
      detail: "degraded",
    });
    assert(
      (await f.calls()).some((c) => c.endsWith("is-system-running || true")),
    );
    assertEquals(checks["guest-mounts"].pass, true);
    // The guest's own path stays out of the stored record.
    await f.set(
      "out.shell",
      "aarch64\nubuntu 24.04\n/ ext4\t/SECRET virtiofs\t\nrunning\n",
    );
    checks = await verify();
    assertEquals(checks["guest-mounts"].pass, false);
    assert(!JSON.stringify(checks).includes("SECRET"));
    for (
      const text of [
        "SECRET\nubuntu 24.04\n/ ext4\t\nrunning",
        "aarch64\nubuntu SECRET\n/ ext4\t\nrunning",
        "aarch64\nubuntu 24.04 SECRET\n/ ext4\t\nrunning",
        "aarch64\nubuntu 24.04\n/ ext4\t\nSECRET",
        "aarch64\nubuntu 24.04\n/ SECRET\t\nrunning SECRET",
      ]
    ) {
      await f.set("out.shell", text);
      checks = await verify();
      assert(!JSON.stringify(checks).includes("SECRET"), text);
      assert(
        !checks["guest-identity"].pass || !checks["guest-readiness"].pass,
        text,
      );
    }
    // Definition and VM changed alike after create: the marker still tells.
    await f.set(
      "out.list",
      JSON.stringify({ ...inst, config: { ...inst.config, cpus: 3 } }),
    );
    checks = await verify({ cpus: 3 });
    assertEquals(checks["config-identity"].pass, true);
    assertEquals(
      checks["definition-identity"].detail,
      "the definition changed after create",
    );
    await f.set("out.list", JSON.stringify(inst));
    // findmnt is missing or failed: no mounts at all is not "no shares".
    await f.set("out.shell", "aarch64\nubuntu 24.04\n\t\nrunning\n");
    checks = await verify();
    assertEquals(checks["guest-mounts"].pass, false);
    assertStringIncludes(checks["guest-mounts"].detail, "could not be read");
    await f.set("exit.shell", "255");
    await f.set("err.shell", "SECRET: Connection refused");
    checks = await verify();
    assertEquals(
      checks["guest-reachable"].detail,
      "no SSH connection to the guest",
    );
    assertEquals("guest-identity" in checks, false);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("verification compares full forwards, mount writability, SSH and complete config", () => {
  const g = GlobalArgsSchema.parse(
    args({
      mounts: [{ location: "/srv/data", writable: false }],
      portForwards: [{ guestPort: 8080, hostPort: 18080 }],
    }),
  );
  const approved = printed(g);
  assert(configChecks(g, [], approved).every((c) => c.pass));
  for (
    const change of [
      (c: any) => c.portForwards[0].hostIP = "0.0.0.0",
      (c: any) => c.portForwards[0].guestIP = "0.0.0.0",
      (c: any) => c.portForwards[0].guestPort = 22,
      (c: any) => c.portForwards[0].proto = "udp",
      (c: any) => c.portForwards[1].guestPortRange = [1, 10],
      (c: any) => c.portForwards[1].ignore = false,
      (c: any) => c.mounts[0].writable = true,
      (c: any) => c.ssh.forwardX11Trusted = true,
      (c: any) => c.provision = [{ mode: "system", script: "unexpected" }],
      (c: any) => delete c.mountInotify,
    ]
  ) {
    const modified = structuredClone(approved);
    change(modified);
    assert(!configChecks(g, [], modified).every((c) => c.pass));
  }
});

async function ownedFixture(f: Fake, status = "Stopped") {
  const g = GlobalArgsSchema.parse(withFake(f));
  const config = printed(withFake(f));
  const inst = { name: g.name, status, dir: `${f.home}/${g.name}`, config };
  await f.set("out.list", JSON.stringify(inst));
  await writeOwned(f, {
    configHash: await sha256Hex(canonical(renderTemplate(g, []))),
  });
  return { g, config, inst };
}

Deno.test("all persisted process strings are escaped and bounded; verification uses fixed diagnostics", async () => {
  const f = await fakeLimactl();
  try {
    const { g, inst } = await ownedFixture(f, "Running");
    const attack = "x\x1b\u202e" + "z".repeat(500);
    await f.set(
      "out.list",
      JSON.stringify({
        ...inst,
        dir: attack,
        vmType: attack,
        arch: attack,
        limaVersion: attack,
        errors: [attack],
        config: { ...inst.config, vmType: attack },
      }),
    );
    const r = fakeCtx(withFake(f));
    await behavior.methods.inspect.execute({}, r.ctx as any);
    const saved = r.written[`instance-${g.name}`] as any;
    for (const key of ["dir", "vmType", "arch", "limaVersion"]) {
      assertEquals(saved[key], safeText(attack));
    }
    assertEquals(saved.errors, [
      "Lima reports 1 problem(s); limactl list shows them",
    ]);
    const checks = configChecks(g, [], { ...inst.config, vmType: attack });
    assert(!JSON.stringify(checks).includes(attack));
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a record says when it leaves entries out: 50 fit, 51 do not", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f, "Running");
    await f.set("out.shell", "aarch64\nubuntu 24.04\n/ ext4\t\nrunning\n");
    // Unknown fields: off ones are listed as not checked, set ones block.
    for (const value of [false, true]) {
      for (const count of [50, 51]) {
        const extra = Object.fromEntries(
          Array.from({ length: count }, (_, i) => [`extra${i}`, value]),
        );
        await f.set(
          "out.list",
          JSON.stringify({ ...inst, config: { ...inst.config, ...extra } }),
        );
        const r = fakeCtx(withFake(f));
        await behavior.methods.plan.execute({}, r.ctx as any);
        await behavior.methods.verify.execute({}, r.ctx as any);
        const plan = PlanSchema.parse(r.written["plan-assistant-vm"]);
        const seen = VerificationSchema.parse(
          r.written["verification-assistant-vm"],
        );
        const list = value ? plan.diff : plan.unknownFields;
        assertEquals(list.length, count);
        assertEquals(list.at(-1) === "(1 more)", count === 51);
        assertEquals(plan.truncated, count === 51);
        assertEquals(seen.truncated, count === 51);
        const named = seen.checks.filter((c) => c.detail.includes("(1 more)"));
        assertEquals(named.length, count === 51 ? 1 : 0);
      }
    }
    // The limit is for each list, not for the record.
    const both = Object.fromEntries(
      Array.from({ length: 60 }, (_, i) => [`extra${i}`, i < 30]),
    );
    await f.set(
      "out.list",
      JSON.stringify({ ...inst, config: { ...inst.config, ...both } }),
    );
    const r = fakeCtx(withFake(f));
    await behavior.methods.plan.execute({}, r.ctx as any);
    await behavior.methods.verify.execute({}, r.ctx as any);
    const plan = r.written["plan-assistant-vm"] as any;
    assertEquals([plan.diff.length, plan.unknownFields.length], [30, 30]);
    assertEquals(plan.truncated, false);
    assertEquals(
      (r.written["verification-assistant-vm"] as any).truncated,
      false,
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("cut output is a failure, also when limactl has already ended with 0", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const good = "aarch64\\nubuntu 24.04\\n/ ext4\t\\nrunning\\n";
  const flood = `head -c 2200000 /dev/zero | tr '\\0' x`;
  // A child keeps the pipe open: limactl is gone before the limit is reached.
  const late = (to: string) =>
    `printf '${good}'; ( sleep 0.3; ${flood} ${to} ) & exit 0`;
  const cases: [string, string, boolean][] = [
    ["stdout, limactl ended", late(""), false],
    ["stderr, limactl ended", late(">&2"), false],
    ["stdout, limactl running", `printf '${good}'; ${flood}; exit 0`, false],
    ["nothing cut", `printf '${good}'; exit 0`, true],
  ];
  for (const [name, shell, pass] of cases) {
    const f = await fakeLimactl();
    try {
      const { g } = await ownedFixture(f, "Running");
      await onCall(f, "shell", shell);
      const r = await runLimactl(
        g,
        ["shell"],
        new AbortController().signal,
      );
      assertEquals(r.ok, pass, name);
      const c = fakeCtx(withFake(f));
      await behavior.methods.verify.execute({}, c.ctx as any);
      const v = c.written["verification-assistant-vm"] as any;
      assertEquals(v.pass, pass, name);
      if (pass) continue;
      assert(!r.ok && r.detail === "it printed more than this model reads");
      assertEquals(
        v.checks.find((c: any) => c.name === "guest-reachable")?.pass,
        false,
        name,
      );
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  }
});

Deno.test("verify: an answer that is not exactly four lines does not pass", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    await ownedFixture(f, "Running");
    const good = "aarch64\nubuntu 24.04\n/ ext4\t\nrunning\n";
    for (
      const [text, pass] of [
        [good, true],
        [good + "one more line\n", false],
        ["\n" + good, false],
        ["aarch64\nubuntu 24.04\n/ ext4\t\n", false],
        ["aarch64\nubuntu 24.04\nunreadable\nrunning\n", false],
      ] as const
    ) {
      await f.set("out.shell", text);
      const r = fakeCtx(withFake(f));
      await behavior.methods.verify.execute({}, r.ctx as any);
      const v = r.written["verification-assistant-vm"] as any;
      assertEquals(v.pass, pass, JSON.stringify(text));
    }
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("records say when a version, a status or a field name was shortened", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f, "Running");
    const record = async (over = {}, version = "2.2.0") => {
      await f.set(
        "out.info",
        JSON.stringify({ version, limaHome: f.home, vmTypes: ["vz"] }),
      );
      await f.set("out.list", JSON.stringify({ ...inst, ...over }));
      const r = fakeCtx(withFake(f));
      await behavior.methods.plan.execute({}, r.ctx as any);
      if (version === "2.2.0" && !("status" in over)) {
        await behavior.methods.verify.execute({}, r.ctx as any);
      }
      return Object.fromEntries(
        Object.entries(r.written).map(([k, v]) => [
          k.split("-")[0],
          (v as any).truncated,
        ]),
      );
    };
    const key = (n: number) => ({
      config: { ...inst.config, ["k".repeat(n)]: false },
    });
    const all = (plan: boolean, verification: boolean) => ({
      host: false,
      instance: false,
      plan,
      verification,
    });
    assertEquals(await record(), all(false, false));
    assertEquals(await record(key(64)), all(false, false));
    assertEquals(await record(key(65)), all(true, true));
    const cut = await record({ status: "z".repeat(41) });
    assertEquals([cut.instance, cut.plan], [true, true]);
    assertEquals((await record({}, "2".repeat(40))).host, false);
    const version = await record({}, "2".repeat(41));
    assertEquals([version.host, version.plan], [true, true]);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("an unreadable marker without a VM is unknown, not missing", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    await Deno.mkdir(`${f.home}/.swamp-owned`);
    await Deno.writeTextFile(`${f.home}/.swamp-owned/assistant-vm.json`, "{");
    const r = fakeCtx(withFake(f));
    await behavior.methods.inspect.execute({}, r.ctx as any);
    assertEquals((r.written["instance-assistant-vm"] as any).state, "unknown");
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

for (const verb of ["start", "stop"] as const) {
  Deno.test(`${verb}: a VM that cannot be read afterwards is not called absent`, async () => {
    using _host = fakeHost("darwin", "aarch64");
    const f = await fakeLimactl();
    try {
      await ownedFixture(f, verb === "start" ? "Stopped" : "Running");
      const run = () =>
        behavior.methods[verb].execute({}, fakeCtx(withFake(f)).ctx as any);
      // limactl says yes, but the VM did not change.
      await assertRejects(
        run,
        Error,
        `the instance is ${verb === "start" ? "Stopped" : "Running"}`,
      );
      await onCall(
        f,
        verb,
        `echo 1 > "${f.dir}/exit.list"; : > "${f.dir}/err.list"; exit 0`,
      );
      const error = await assertRejects(run, Error, "the VM cannot be read");
      assertStringIncludes(error.message, "limactl list failed");
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  });
}

Deno.test("destroy: a marker that cannot be removed is reported", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  const owned = `${f.home}/.swamp-owned`;
  try {
    await ownedFixture(f);
    await onCall(
      f,
      "delete",
      `: > "${f.dir}/out.list"; chmod 500 "${owned}"; exit 0`,
    );
    await assertRejects(
      () =>
        behavior.methods.destroy.execute(
          { confirmName: "assistant-vm", preservation: "no-unique-data" },
          fakeCtx(withFake(f)).ctx as any,
        ),
      Error,
      "the marker is still there; run inspect",
    );
  } finally {
    await Deno.chmod(owned, 0o700);
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("create: a template that cannot be written leaves no marker and no file", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  const write = Deno.writeTextFile;
  let folder = "";
  let templates = 0;
  try {
    const g = withFake(f);
    const planned = fakeCtx(g);
    await behavior.methods.plan.execute({}, planned.ctx as any);
    const configHash = (planned.written["plan-assistant-vm"] as any)
      .configHash as string;
    // The first two are for the checks, the third is the one for create.
    Deno.writeTextFile = async (path, data, options) => {
      if (String(path).endsWith("/assistant-vm.yaml") && ++templates === 3) {
        folder = String(path).slice(0, String(path).lastIndexOf("/"));
        throw new Error("disk full");
      }
      await write(path, data, options);
    };
    await assertRejects(
      () =>
        behavior.methods.create.execute({ configHash }, fakeCtx(g).ctx as any),
      Error,
      "disk full",
    );
    Deno.writeTextFile = write;
    for (const gone of [markerPath(GlobalArgsSchema.parse(g)), folder]) {
      assert(gone !== "");
      await assertRejects(() => Deno.lstat(gone), Deno.errors.NotFound);
    }
    assert(!(await f.calls()).some((c) => c.includes(" create ")));
  } finally {
    Deno.writeTextFile = write;
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a stream that breaks ends limactl before the call returns", async () => {
  const f = await fakeLimactl();
  const Real = Deno.Command;
  let pid = 0;
  try {
    await onCall(f, "shell", "exec sleep 20");
    const g = GlobalArgsSchema.parse(withFake(f));
    class Broken {
      #real: Deno.Command;
      constructor(path: string, options?: Deno.CommandOptions) {
        this.#real = new Real(path, options);
      }
      spawn() {
        const child = this.#real.spawn();
        pid = child.pid;
        void child.stdout.cancel();
        const stdout = new ReadableStream({
          start: (c) =>
            void setTimeout(() => c.error(new Error("SECRET")), 100),
        });
        return new Proxy(child, {
          get(target, key) {
            if (key === "stdout") return stdout;
            const value = Reflect.get(target, key, target);
            return typeof value === "function" ? value.bind(target) : value;
          },
        });
      }
    }
    Object.defineProperty(Deno, "Command", {
      value: Broken,
      configurable: true,
      writable: true,
    });
    const started = Date.now();
    const r = await runLimactl(g, ["shell"], new AbortController().signal);
    assert(!r.ok);
    assertEquals(r.detail, "limactl could not be run or read (Error)");
    assert(Date.now() - started < 10_000, "limactl was ended, not awaited");
    assertThrowsProcessGone(pid);
  } finally {
    Object.defineProperty(Deno, "Command", {
      value: Real,
      configurable: true,
      writable: true,
    });
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("an instance record says when a text of Lima is not there in full", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const long = "z".repeat(5000);
    for (
      const [over, truncated] of [
        [{}, false],
        [{ errors: [] }, false],
        [{ errors: ["a problem"] }, true],
        [{ arch: long }, true],
        [{ vmType: long }, true],
        [{ limaVersion: long }, true],
        [{ dir: long }, true],
        [{ status: "z".repeat(40) }, false],
        [{ status: "z".repeat(41) }, true],
      ] as const
    ) {
      await f.set("out.list", JSON.stringify({ ...inst, ...over }));
      const r = fakeCtx(withFake(f));
      await behavior.methods.inspect.execute({}, r.ctx as any);
      const saved = InstanceSchema.parse(r.written["instance-assistant-vm"]);
      assertEquals(saved.truncated, truncated, Object.keys(over).join());
    }
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("a VM with the marker of an older version is unmanaged and never touched", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { g } = await ownedFixture(f);
    const marker = JSON.parse(await Deno.readTextFile(markerPath(g)));
    delete marker.createId;
    delete marker.instanceInode;
    const old = JSON.stringify(marker);
    await Deno.writeTextFile(markerPath(g), old);
    const r = fakeCtx(withFake(f));
    await behavior.methods.inspect.execute({}, r.ctx as any);
    assertEquals(
      (r.written["instance-assistant-vm"] as any).state,
      "unmanaged",
    );
    const { start, stop, destroy } = behavior.methods;
    const door = { confirmName: g.name, preservation: "no-unique-data" };
    for (
      const run of [
        () => start.execute({}, r.ctx as any),
        () => stop.execute({}, r.ctx as any),
        () => destroy.execute(door, r.ctx as any),
      ]
    ) await assertRejects(run, Error, "from a version before 2026.12.28.1");
    assert(!(await f.calls()).some((c) => / (start|stop|delete) /.test(c)));
    assertEquals(await Deno.readTextFile(markerPath(g)), old);
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("start refuses desired drift, observed drift and missing config, including running no-op", async () => {
  using _host = fakeHost("darwin", "aarch64");
  for (const status of ["Stopped", "Running"]) {
    const f = await fakeLimactl();
    try {
      const { inst } = await ownedFixture(f, status);
      await assertRejects(
        () =>
          behavior.methods.start.execute(
            {},
            fakeCtx(withFake(f, { cpus: 5 })).ctx as any,
          ),
        Error,
        "replacement-required",
      );
      await f.set(
        "out.list",
        JSON.stringify({
          ...inst,
          config: {
            ...inst.config,
            mounts: [{ location: "/srv/data", writable: true }],
          },
        }),
      );
      await assertRejects(
        () =>
          behavior.methods.start.execute({}, fakeCtx(withFake(f)).ctx as any),
        Error,
        "replacement-required",
      );
      const { config: _config, ...missing } = inst;
      await f.set("out.list", JSON.stringify(missing));
      await assertRejects(
        () =>
          behavior.methods.start.execute({}, fakeCtx(withFake(f)).ctx as any),
        Error,
        "replacement-required",
      );
      assert(!(await f.calls()).some((c) => c.includes(" start ")));
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  }
});

Deno.test("mutations observe ownership and state only after acquiring the lock", async () => {
  using _host = fakeHost("darwin", "aarch64");
  for (const method of ["start", "stop", "destroy"] as const) {
    const f = await fakeLimactl();
    try {
      const { inst } = await ownedFixture(
        f,
        method === "stop" ? "Running" : "Stopped",
      );
      // Fake list changes ownership whenever it is invoked while the lock exists.
      const changed = { ...inst, dir: `${f.home}/foreign` };
      await Deno.writeTextFile(
        f.bin,
        (await Deno.readTextFile(f.bin)).replace(
          'sub="$1"',
          `sub="$1"\n[ "$sub" = list ] && [ -f "${f.home}/.swamp-owned/assistant-vm.lock" ] && printf '%s' '${
            JSON.stringify(changed)
          }' > "${f.dir}/out.list"`,
        ),
      );
      await assertRejects(
        () =>
          behavior.methods[method].execute(
            {
              confirmName: "assistant-vm",
              preservation: "no-unique-data",
            } as never,
            fakeCtx(withFake(f)).ctx as any,
          ),
        Error,
        "not owned",
      );
      assert(
        !(await f.calls()).some((c) =>
          new RegExp(" (start|stop|delete) ").test(c)
        ),
      );
    } finally {
      await Deno.remove(f.dir, { recursive: true });
    }
  }
});

Deno.test("destroy rechecks running state and all mutations reject unmet prerequisites under lock", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    const running = { ...inst, status: "Running" };
    await Deno.writeTextFile(
      f.bin,
      (await Deno.readTextFile(f.bin)).replace(
        'sub="$1"',
        `sub="$1"\n[ "$sub" = list ] && [ -f "${f.home}/.swamp-owned/assistant-vm.lock" ] && printf '%s' '${
          JSON.stringify(running)
        }' > "${f.dir}/out.list"`,
      ),
    );
    await assertRejects(
      () =>
        behavior.methods.destroy.execute({
          confirmName: "assistant-vm",
          preservation: "no-unique-data",
        }, fakeCtx(withFake(f)).ctx as any),
      Error,
      "stopped",
    );
    await f.set(
      "out.info",
      JSON.stringify({
        version: "2.2.0",
        limaHome: "/wrong/home",
        vmTypes: ["vz"],
      }),
    );
    for (const method of ["start", "stop", "destroy"] as const) {
      await assertRejects(
        () =>
          behavior.methods[method].execute(
            {
              confirmName: "assistant-vm",
              preservation: "no-unique-data",
            } as never,
            fakeCtx(withFake(f)).ctx as any,
          ),
        Error,
        "host is not ready",
      );
    }
    assert(
      !(await f.calls()).some((c) =>
        new RegExp(" (start|stop|delete) ").test(c)
      ),
    );
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("approved start and stopped destroy still work under their locks", async () => {
  using _host = fakeHost("darwin", "aarch64");
  const f = await fakeLimactl();
  try {
    const { inst } = await ownedFixture(f);
    await Deno.writeTextFile(
      f.bin,
      (await Deno.readTextFile(f.bin)).replace(
        'sub="$1"',
        `sub="$1"\n[ "$sub" = start ] && printf '%s' '${
          JSON.stringify({ ...inst, status: "Running" })
        }' > "${f.dir}/out.list"\n[ "$sub" = delete ] && rm -r "${inst.dir}" && printf '' > "${f.dir}/out.list"`,
      ),
    );
    const started = fakeCtx(withFake(f));
    await behavior.methods.start.execute({}, started.ctx as any);
    assertEquals(
      (started.written["instance-assistant-vm"] as any).changed,
      true,
    );
    await f.set("out.list", JSON.stringify(inst));
    const destroyed = fakeCtx(withFake(f));
    await behavior.methods.destroy.execute({
      confirmName: "assistant-vm",
      preservation: "no-unique-data",
    }, destroyed.ctx as any);
    assertEquals(
      (destroyed.written["instance-assistant-vm"] as any).state,
      "missing",
    );
    assert(
      (await f.calls()).includes(
        "--tty=false start --timeout 600s assistant-vm",
      ),
    );
    assert((await f.calls()).includes("--tty=false delete assistant-vm"));
    for (
      const path of [inst.dir, `${f.home}/.swamp-owned/assistant-vm.json`]
    ) {
      await assertRejects(() => Deno.lstat(path), Deno.errors.NotFound);
    }
  } finally {
    await Deno.remove(f.dir, { recursive: true });
  }
});

Deno.test("OS lock excludes another process and releases after that process exits", async () => {
  const f = await fakeLimactl();
  let child: Deno.ChildProcess | undefined;
  try {
    const g = GlobalArgsSchema.parse(withFake(f));
    const module = new URL("./lima.ts", import.meta.url).href;
    const source = `import { acquireLock } from ${JSON.stringify(module)};
await acquireLock(${
      JSON.stringify(g)
    }, "child-test", {info:()=>{},warning:()=>{}});
console.log("locked"); setInterval(()=>{},1000);`;
    child = new Deno.Command(Deno.execPath(), {
      args: ["eval", "--cached-only", source],
      clearEnv: true,
      env: {
        HOME,
        DENO_DIR: Deno.env.get("DENO_DIR") ?? "",
        DENO_NO_UPDATE_CHECK: "1",
      },
      stdin: "null",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const reader = child.stdout.getReader();
    try {
      const first = await reader.read();
      assertStringIncludes(new TextDecoder().decode(first.value), "locked");
    } finally {
      reader.releaseLock();
    }
    const log = { info: () => {}, warning: () => {} };
    await assertRejects(
      () => acquireLock(g, "parent-test", log),
      Error,
      "holds the lock",
    );
    child.kill("SIGKILL");
    await child.status;
    await child.stdout.cancel();
    await child.stderr.cancel();
    child = undefined;
    const release = await acquireLock(g, "after-exit", log);
    await release();
  } finally {
    if (child) {
      try {
        child.kill("SIGKILL");
      } catch { /* Already exited. */ }
      await child.status;
      await child.stdout.cancel();
      await child.stderr.cancel();
    }
    await Deno.remove(f.dir, { recursive: true });
  }
});
