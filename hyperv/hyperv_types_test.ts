/** The registry reads each type from its own file. Check both listings. */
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

Deno.test("every old method is in exactly one new type, with the same schema and handler", async () => {
  // logged returns a fresh closure. Compare its full call, including the
  // attach/detach flag, and check where the old type imports the handler.
  const source = (name: string) =>
    Deno.readTextFile(new URL(`./${name}.ts`, import.meta.url));
  const legacy = await source("hyperv");
  function call(text: string, name: string) {
    const match = text.match(
      new RegExp(
        `\\n +${name}: \\{[^}]*?execute:\\s*(logged\\([^}]+?\\)),\\s*\\}`,
      ),
    );
    assert(match, name);
    return match[1].replace(/\s+/g, " ").replace("logged( ", "logged(").replace(
      ", )",
      ")",
    );
  }
  const seen = new Map<string, string>();
  for (const [area, m] of Object.entries(TYPES)) {
    const current = await source(area);
    for (const [name, def] of Object.entries(m.methods)) {
      assert(!seen.has(name), `${name} is in ${seen.get(name)} and ${area}`);
      seen.set(name, area);
      const original = old.methods[name as keyof typeof old.methods];
      assertEquals(original.description, def.description, name);
      assert(original.arguments === def.arguments, name);
      const wrapper = call(current, name);
      assertEquals(call(legacy, name), wrapper, name);
      const handler = wrapper.match(
        /^logged\("\w+", (?:\(input, ctx\) => )?(\w+)/,
      )?.[1];
      assert(handler, name);
      const imports = legacy.split(`} from "./${area}.ts";`)[0].split(
        "import {",
      ).at(-1)!;
      assert(imports.split(",").map((s) => s.trim()).includes(handler), name);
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
    "vmReady",
    "vmSettings",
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
      "vmReady",
      "vmSettings",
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
