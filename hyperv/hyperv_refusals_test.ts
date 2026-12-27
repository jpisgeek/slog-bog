/**
 * Every fixed refusal a script throws reaches the caller as a code, never as
 * "unclassified" (live finding, 2026-12-26: a missing base image gave
 * "unclassified"), and never with other remote text.
 */
import { assert, assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import {
  classifyRemote,
  FIXED_REFUSALS,
  refusalCode,
} from "./_lib/transport.ts";
import {
  createVmRequest,
  provisionLinuxRequest,
  provisionWindowsRequest,
} from "./vm.ts";
import { readHypervSource } from "./test_source.ts";

/**
 * One-word markers that a script throws and catches itself (a stage name, a
 * failed read inside a try): they never leave their script as text.
 */
const INTERNAL = [
  "administrator",
  "bootsequence",
  "displayorder",
  "fwbootmgr",
  "identity",
  "leftover",
  "temporary path exists",
  "result",
  "eula",
  "revision",
  "search",
  "stage",
  "store",
  "types",
];

Deno.test("FIXED_REFUSALS lists every fixed text the scripts throw", async () => {
  const src = await readHypervSource();
  // The '<text>' in this list's own comment is not a throw. Texts with a
  // hyperv-<area>: prefix are classified by their own marker patterns.
  const thrown = new Set(
    [...src.matchAll(/throw '(?!hyperv-)([^'<>]+)'/g)].map((m) => m[1]),
  );
  const fixed = [...thrown].filter((t) => !INTERNAL.includes(t)).sort();
  assertEquals([...FIXED_REFUSALS].sort(), fixed);
  for (const t of INTERNAL) assert(thrown.has(t), `${t} is no longer thrown`);
});

Deno.test("each fixed refusal is classified, and only its code escapes", () => {
  for (const text of FIXED_REFUSALS) {
    const code = classifyRemote(
      `At line:3 char:1\n+ ${text} at C:\\secret\\host-01 for user admin`,
    );
    assert(code !== "unclassified", `${text} is unclassified`);
    assert(/^[a-z0-9-]+$/.test(code), `${text} gave ${code}`);
    assert(!code.includes("secret") && !code.includes("admin"));
  }
  assertEquals(
    classifyRemote("base image is missing"),
    "base-image-is-missing",
  );
  assertEquals(
    classifyRemote("switch does not exist"),
    "switch-does-not-exist",
  );
  assertEquals(
    classifyRemote("hyperv-host:vm-cleanup-failed secret"),
    "host-vm-cleanup-failed",
  );
  assertEquals(refusalCode("VM must be Off"), "vm-must-be-off");
  assertEquals(classifyRemote("something else entirely"), "unclassified");
});

Deno.test("create, Windows and Linux provisioning refuse a missing base image first", () => {
  const args = {
    vmName: "vm1",
    baseImage: "C:\\images\\linux.vhdx",
    switchName: "lan",
  };
  const scripts = [
    createVmRequest(args).script,
    provisionLinuxRequest({
      ...args,
      secureBoot: "off",
      guest: {
        hostname: "vm1",
        user: "ops",
        authorizedKeys: [
          "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV1K2ZLpIKGtS1ULVwlvdP1Q2kFqYn9+jfNIHVSzFJd fixture@example.invalid",
        ],
      },
    }, "0123456789abcdef0123456789abcdef").script,
    provisionWindowsRequest(
      {
        ...args,
        guest: {
          os: "windows",
          computerName: "VM1",
          adminPassword: "aaaaaaaaaaaaaaaa",
          authorizedKeys: [],
        },
      },
      "Kq7-Vt2_Mx9.Rb4!Hn6#Pz3%Wc8+Ld5=",
      "0123456789abcdef0123456789abcdef",
    ).script,
  ];
  for (const script of scripts) {
    const check = script.indexOf(
      "if (-not (Test-Present $Data.baseImage)) { throw 'base image is missing' }",
    );
    assert(check > 0);
    assert(check < script.indexOf("New-Item -Path $folder"));
  }
  assertStringIncludes(scripts[0], "throw 'VM folder already exists'");
});
