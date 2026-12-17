// Offline tests for the read-only health method.
// Run: deno test --allow-read --allow-write reachy-mini/
import { deepStrictEqual as equal, rejects } from "node:assert/strict";
import { model } from "./reachy_mini.ts";
import {
  assessHealth,
  Health,
  HealthTimeoutMs,
  TestedDaemonVersion,
} from "./health.ts";

const base = "http://127.0.0.1:8000/";
const daemon = JSON.parse(
  await Deno.readTextFile(
    new URL("./fixtures/daemon-status.json", import.meta.url),
  ),
);
type Call = { method: string; path: string };
/** The daemon fields that health reads. */
const daemonFields = { state: "running" };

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
    if (body instanceof Promise) {
      // Like a real fetch: the request's abort signal ends the wait.
      return new Promise<Response>((resolve, reject) => {
        init?.signal?.addEventListener(
          "abort",
          () => reject(new DOMException("aborted", "AbortError")),
        );
        (body as Promise<Response>).then(resolve);
      });
    }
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
      apps_with_updates: [
        { app_name: "private-app-name", update_available: true },
      ],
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
  equal(
    [record!.availableVersion, record!.updateAvailable, record!.reasons],
    [null, null, ["daemon-not-running", "update-unknown"]],
  );
});

Deno.test("health: a cancelled run writes nothing", async () => {
  const controller = new AbortController();
  controller.abort();
  await rejects(runHealth({}, controller.signal));
});

Deno.test("assessHealth: only plain release versions are stored; others raise version-unknown", () => {
  for (
    const bad of [
      "1.16.0; rm -rf /",
      "SECRET-REF",
      "abcdef12",
      "1.16.0+private.branch",
      "v1.16.0",
    ]
  ) {
    const r = assessHealth({
      daemon: { ...daemonFields, version: bad },
      update: {
        update: {
          reachy_mini: {
            is_available: true,
            current_version: bad,
            available_version: bad,
          },
        },
      },
    }, new Date("2026-12-13T00:00:00Z"));
    equal([r.daemonVersion, r.versionDrift, r.availableVersion], [
      null,
      null,
      null,
    ], bad);
    equal(r.updateAvailable, null, bad);
    equal(r.reasons.includes("version-unknown"), true, bad);
    equal(r.reasons.includes("update-unknown"), true, bad);
    equal(r.verdict, "attention", bad);
    equal(JSON.stringify(r).includes(bad), false, bad);
  }
  for (const good of ["1.16.0", "1.17.0rc1", "1.16.0.post1"]) {
    const r = assessHealth(
      { daemon: { ...daemonFields, version: good } },
      new Date(),
    );
    equal(r.daemonVersion, good);
  }
});

Deno.test("health: the update and app checks get a longer read budget than the 5 s default", () => {
  equal(HealthTimeoutMs.update! > 5000 + 5000, true);
  equal(HealthTimeoutMs.apps! > 5000, true);
  equal(HealthTimeoutMs.daemon, undefined);
});

Deno.test("health: a slow update check (6 s, past the 5 s default) still counts", async () => {
  const slow = new Promise<Response>((resolve) =>
    setTimeout(() => resolve(Response.json(healthy["/update/available"])), 6000)
  );
  const { record } = await runHealth({ "/update/available": slow });
  equal([record!.routes.update, record!.updateAvailable], ["ok", false]);
});

Deno.test("health: skipped app checks and an unknown current version raise attention", async () => {
  let { record } = await runHealth({
    "/api/apps/check-updates": {
      apps_with_updates: [],
      apps_checked: 0,
      apps_skipped: 3,
    },
  });
  equal([record!.verdict, record!.reasons, record!.appsSkipped], [
    "attention",
    ["apps-skipped"],
    3,
  ]);
  ({ record } = await runHealth({
    "/update/available": {
      update: {
        reachy_mini: {
          is_available: false,
          current_version: "unknown",
          available_version: "1.16.0",
        },
      },
    },
  }));
  equal([record!.verdict, record!.updateAvailable, record!.reasons], [
    "attention",
    null,
    ["update-unknown"],
  ]);
});

Deno.test("health: a reply missing a used field, or with a wrong type value, is a failed route", async () => {
  for (
    const body of [
      { ...daemon, state: undefined },
      { ...daemon, version: undefined },
      { ...daemon, version: 116 },
      { ...daemon, type: "motor_status" },
      { mode: "enabled" },
    ]
  ) {
    const { record } = await runHealth({
      "/api/daemon/status": JSON.parse(JSON.stringify(body)),
    });
    equal(record!.routes.daemon, "failed", JSON.stringify(body));
    equal(record!.daemonVersion, null);
  }
  for (
    const entry of ["private-app-name", 3, null, ["private-app-name"]]
  ) {
    const { record } = await runHealth({
      "/api/apps/check-updates": {
        apps_with_updates: [entry],
        apps_checked: 1,
        apps_skipped: 0,
      },
    });
    equal(record!.routes.apps, "failed", JSON.stringify(entry));
    equal(record!.appsWithUpdates, null);
  }
});

Deno.test("health: unused fields may be absent; used fields are enough", async () => {
  const { record } = await runHealth({
    "/api/daemon/status": { state: "running", version: "1.16.0" },
    "/api/apps/check-updates": {
      apps_with_updates: [{}],
      apps_checked: 1,
      apps_skipped: 0,
    },
  });
  equal(record!.routes.daemon, "ok");
  equal(record!.daemonVersion, "1.16.0");
  equal(record!.routes.apps, "ok");
  equal(record!.appsWithUpdates, 1);
});

Deno.test("health: each used field missing on its own fails its route", async () => {
  /** Drop one field, named by its path, from a copy of a healthy reply. */
  const without = (body: unknown, path: string[]): unknown => {
    const copy = structuredClone(body) as Record<string, unknown>;
    let node = copy;
    for (const key of path.slice(0, -1)) {
      node = node[key] as Record<string, unknown>;
    }
    delete node[path.at(-1)!];
    return copy;
  };
  const cases: [string, string, string[]][] = [
    ["daemon", "/api/daemon/status", ["state"]],
    ["daemon", "/api/daemon/status", ["version"]],
    ["motors", "/api/motors/status", ["mode"]],
    ["update", "/update/available", ["update", "reachy_mini", "is_available"]],
    ["update", "/update/available", [
      "update",
      "reachy_mini",
      "current_version",
    ]],
    ["update", "/update/available", [
      "update",
      "reachy_mini",
      "available_version",
    ]],
    ["source", "/update/install-source", ["source"]],
    ["apps", "/api/apps/check-updates", ["apps_with_updates"]],
    ["apps", "/api/apps/check-updates", ["apps_checked"]],
    ["apps", "/api/apps/check-updates", ["apps_skipped"]],
    ["media", "/api/media/status", ["available"]],
    ["media", "/api/media/status", ["released"]],
    ["media", "/api/media/status", ["no_media"]],
  ];
  for (const [route, path, field] of cases) {
    const { record } = await runHealth({
      [path]: without(healthy[path], field),
    });
    const label = `${route}: ${field.join(".")}`;
    equal(record!.routes[route], "failed", label);
    for (const other of Object.keys(record!.routes)) {
      if (other !== route) equal(record!.routes[other], "ok", label);
    }
  }
});
