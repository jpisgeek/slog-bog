/**
 * The four types beside @jpisgeek/hyperv: host, vm, image and updates. They
 * share one set of method definitions with the old type, so each method has
 * the same description, arguments, guards and handler in both, and every old
 * method is in exactly one new type.
 */
import { assert, assertEquals } from "jsr:@std/assert@1";
import { model as old, MUTATING_METHODS } from "./hyperv.ts";
import { model as host } from "./host.ts";
import { model as vm } from "./vm.ts";
import { model as image } from "./image.ts";
import { model as updates } from "./updates.ts";

const TYPES = { host, vm, image, updates };

Deno.test("each new type is named under @jpisgeek/hyperv and shares the version", () => {
  for (const [area, m] of Object.entries(TYPES)) {
    assertEquals(m.type, `@jpisgeek/hyperv/${area}`);
    assertEquals(m.version, old.version);
    assertEquals(m.globalArguments, old.globalArguments);
    assertEquals(m.upgrades.length, 1);
  }
});

Deno.test("every old method is in exactly one new type, as the same definition", () => {
  const seen = new Map<string, string>();
  for (const [area, m] of Object.entries(TYPES)) {
    for (const [name, def] of Object.entries(m.methods)) {
      assert(!seen.has(name), `${name} is in ${seen.get(name)} and ${area}`);
      seen.set(name, area);
      // The same object: description, arguments and handler cannot drift.
      assert(
        (old.methods as Record<string, unknown>)[name] === def,
        `${area}.${name} differs from the old type's`,
      );
    }
  }
  assertEquals([...seen.keys()].sort(), Object.keys(old.methods).sort());
});

Deno.test("the old type keeps its method and resource order", () => {
  assertEquals(Object.keys(old.methods), [
    "updatesScan",
    "updatesInstall",
    "restartHost",
    "waitHost",
    "buildWindowsImage",
    "uploadImage",
    "createVm",
    "provisionWindows",
    "provisionLinux",
    "waitReady",
    "consoleThumbnail",
    "guestExec",
    "deleteDisk",
    "gpuState",
    "discover",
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
  ]);
  assertEquals(Object.keys(old.resources), [
    "gpu",
    "updateScan",
    "updateInstall",
    "hostRestart",
    "hostBoot",
    "image",
    "upload",
    "dvdDrive",
    "networkAdapter",
    "diskResize",
    "exec",
    "consoleThumbnail",
    "diskDelete",
    "vmHost",
    "vm",
    "checkpoint",
    "vmSwitch",
  ]);
});

Deno.test("each type's resources are the old definitions its methods write", () => {
  const expected: Record<string, string[]> = {
    host: ["gpu", "hostRestart", "hostBoot", "vmHost", "vmSwitch", "vm"],
    vm: [
      "dvdDrive",
      "networkAdapter",
      "diskResize",
      "consoleThumbnail",
      "exec",
      "checkpoint",
      "vm",
    ],
    image: ["image", "upload", "diskDelete"],
    updates: ["updateScan", "updateInstall"],
  };
  for (const [area, m] of Object.entries(TYPES)) {
    assertEquals(Object.keys(m.resources).sort(), expected[area].sort(), area);
    for (const [key, def] of Object.entries(m.resources)) {
      assert(
        (old.resources as Record<string, unknown>)[key] === def,
        `${area}.${key} differs from the old type's`,
      );
    }
  }
});

Deno.test("the host-answers check covers each type's changing methods, and only those", () => {
  assert(vm.methods.consoleThumbnail === old.methods.consoleThumbnail);
  assert(
    ![...MUTATING_METHODS].some((name: string) => name === "consoleThumbnail"),
  );
  assert(MUTATING_METHODS.includes("setNetworkAdapter"));
  assert(vm.checks["host-answers"].appliesTo.includes("setNetworkAdapter"));
  const all: string[] = [];
  for (const [area, m] of Object.entries(TYPES)) {
    const check = m.checks["host-answers"];
    assertEquals(check.description, old.checks["host-answers"].description);
    assertEquals(check.labels, ["live"]);
    for (const name of check.appliesTo) {
      assert(name in m.methods, `${area} check names ${name}`);
    }
    all.push(...check.appliesTo);
  }
  assertEquals(all.sort(), [...MUTATING_METHODS].sort());
  assertEquals(
    [...old.checks["host-answers"].appliesTo].sort(),
    [...MUTATING_METHODS].sort(),
  );
});

Deno.test("all five types move stored SSH arguments without replacing new values", () => {
  const base = { host: "hv.example", port: 2222 };
  const vault = "${{ vault.get('example', 'login') }}";
  for (const m of [old, ...Object.values(TYPES)]) {
    const step = m.upgrades.at(-1)!;
    assertEquals(step.toVersion, "2026.12.26.3");
    const move = step.upgradeAttributes;
    assertEquals(move(base), base);
    assertEquals(move({ ...base, user: vault, timeoutSec: 45 }), {
      ...base,
      sshUser: vault,
      sshTimeoutSec: 45,
    });
    const current = { ...base, sshUser: "admin", sshTimeoutSec: 90 };
    assertEquals(move({ ...current, user: vault, timeoutSec: 7200 }), current);
    assertEquals(move({ timeoutSec: 7200 }), { sshTimeoutSec: 3600 });
    assertEquals(move({ timeoutSec: "${{ inputs.t }}" }), {
      sshTimeoutSec: "${{ inputs.t }}",
    });
    assertEquals(move({ user: "admin" }), { sshUser: "admin" });
  }
});
