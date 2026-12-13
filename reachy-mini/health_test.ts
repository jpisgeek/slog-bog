// Offline tests for the read-only health method.
// Run: deno test --allow-read --allow-write reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import { model } from "./reachy_mini.ts";
import { assessHealth, Health, TestedDaemonVersion } from "./health.ts";

const base = "http://127.0.0.1:8000/";
const daemon = JSON.parse(
  await Deno.readTextFile(
    new URL("./fixtures/daemon-status.json", import.meta.url),
  ),
);
type Call = { method: string; path: string };

const healthy: Record<string, unknown> = {
  "/api/daemon/status": { ...daemon, state: "running", version: "1.16.0" },
  "/api/motors/status": { mode: "disabled" },
  "/update/available": {
    update: {
      reachy_mini: {
        is_available: false,
        current_version: "1.16.0",
        available_version: "1.16.0",
      },
    },
  },
  "/update/install-source": {
    version: "1.16.0",
    source: "git",
    git_ref: "SECRET-REF",
    commit: "abcdef12",
  },
  "/api/apps/check-updates": {
    apps_with_updates: [],
    apps_checked: 3,
    apps_skipped: 0,
  },
  "/api/media/status": { available: true, released: false, no_media: false },
};

async function runHealth(
  over: Record<string, unknown | Response> = {},
  signal?: AbortSignal,
) {
  const original = globalThis.fetch;
  const calls: Call[] = [];
  const writes: { spec: string; name: string; data: Health }[] = [];
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    calls.push({ method: init?.method ?? "GET", path: url.pathname });
    const body = url.pathname in over
      ? over[url.pathname]
      : healthy[url.pathname];
    if (body instanceof Response) return Promise.resolve(body);
    if (body === undefined) {
      return Promise.resolve(new Response("x", { status: 404 }));
    }
    return Promise.resolve(Response.json(body));
  };
  try {
    await model.methods.health.execute({}, {
      globalArgs: model.globalArguments.parse({ baseUrl: base }),
      signal,
      writeResource: (spec: string, name: string, data: Health) => {
        writes.push({ spec, name, data });
        return Promise.resolve(name);
      },
    });
  } finally {
    globalThis.fetch = original;
  }
  return { calls, writes, record: writes.at(-1)?.data };
}

Deno.test("health: a healthy robot reads ok with GETs only and stores no refs or names", async () => {
  const { calls, writes, record } = await runHealth();
  equal(calls.every((c) => c.method === "GET"), true);
  equal(calls.map((c) => c.path).sort(), Object.keys(healthy).sort());
  equal([writes.length, writes[0].spec, writes[0].name], [
    1,
    "health",
    "health",
  ]);
  equal(record!.verdict, "ok");
  equal(record!.reasons, []);
  equal(
    [record!.daemonVersion, record!.versionDrift, record!.installSource],
    ["1.16.0", false, "git"],
  );
  equal(record!.testedDaemonVersion, TestedDaemonVersion);
  const text = JSON.stringify(record);
  for (const leak of ["SECRET-REF", "abcdef12", daemon.robot_name]) {
    equal(text.includes(String(leak)), false, String(leak));
  }
});

Deno.test("health: drift, an update, app updates and media off each raise attention", async () => {
  const { record } = await runHealth({
    "/api/daemon/status": { ...daemon, state: "running", version: "1.17.0" },
    "/update/available": {
      update: {
        reachy_mini: {
          is_available: true,
          current_version: "1.17.0",
          available_version: "1.18.0",
        },
      },
    },
    "/api/apps/check-updates": {
      apps_with_updates: [{ name: "private-app-name" }],
      apps_checked: 3,
      apps_skipped: 0,
    },
    "/api/media/status": { available: true, released: true, no_media: false },
  });
  equal(record!.verdict, "attention");
  equal(record!.reasons, [
    "version-drift",
    "update-available",
    "app-updates",
    "media-unavailable",
  ]);
  equal([record!.availableVersion, record!.appsWithUpdates], ["1.18.0", 1]);
  equal(JSON.stringify(record).includes("private-app-name"), false);
});

Deno.test("health: an unreachable daemon and failed or malformed routes", async () => {
  let { record } = await runHealth({
    "/api/daemon/status": new Response("x", { status: 500 }),
  });
  equal([record!.verdict, record!.reasons[0], record!.daemonState], [
    "unreachable",
    "unreachable",
    null,
  ]);
  ({ record } = await runHealth({
    "/update/available": { nope: true },
    "/api/motors/status": { mode: "warp" },
  }));
  equal(record!.verdict, "attention");
  equal(record!.reasons, ["motors-unknown", "route-failed"]);
  equal([record!.routes.update, record!.updateAvailable], ["failed", null]);
  // Offline robot: available "unknown" is stored as null, not as a version.
  ({ record } = await runHealth({
    "/update/available": {
      update: {
        reachy_mini: {
          is_available: false,
          current_version: "1.16.0",
          available_version: "unknown",
        },
      },
    },
    "/api/daemon/status": { ...daemon, state: "stopped", version: "1.16.0" },
  }));
  equal([record!.availableVersion, record!.reasons], [null, [
    "daemon-not-running",
  ]]);
});

Deno.test("health: a cancelled run writes nothing", async () => {
  const controller = new AbortController();
  controller.abort();
  await rejects(runHealth({}, controller.signal));
});

Deno.test("assessHealth: a version string that is not a plain version is not stored", () => {
  const r = assessHealth({
    daemon: { state: "running", version: "1.16.0; rm -rf /" },
  }, new Date("2026-12-13T00:00:00Z"));
  equal([r.daemonVersion, r.versionDrift], [null, null]);
});
