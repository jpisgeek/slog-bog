/**
 * Health and update drift for `health` (read-only).
 *
 * Six GET routes are read once. The record holds scalar fields and fixed
 * reason codes only: no names, paths, git refs, error text or app names.
 */
import { z } from "npm:zod@4";

/** The daemon version this extension was built and tested against. */
export const TestedDaemonVersion = "1.16.0";

export const HealthRoutes = Object.freeze(
  {
    daemon: "/api/daemon/status",
    motors: "/api/motors/status",
    // The robot asks PyPI for the latest reachy_mini release (5 s timeout
    // on the robot); it answers is_available false and "unknown" offline.
    update: "/update/available",
    source: "/update/install-source",
    // The daemon checks installed apps against Hugging Face (rate limited)
    // and caches the result for 5 minutes; `force` is never sent.
    apps: "/api/apps/check-updates",
    media: "/api/media/status",
  } as const,
);
export type HealthRouteKey = keyof typeof HealthRoutes;

/** A plain release version (PEP 440 subset): no local or branch labels. */
const Version = z.string().regex(
  /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}((a|b|rc)[0-9]{1,4}|\.post[0-9]{1,4}|\.dev[0-9]{1,4})?$/,
);

/** Read budgets: the update and app checks wait on the internet. */
export const HealthTimeoutMs: Readonly<
  Partial<Record<HealthRouteKey, number>>
> = Object.freeze({ update: 15_000, apps: 15_000 });

/** Reply shapes: only the fields read here; extra fields are allowed. */
export const HealthReplies = {
  // Required fields follow the daemon 1.16.0 OpenAPI `DaemonStatus`, so a
  // reply meant for another route cannot pass as a daemon status.
  daemon: z.object({
    robot_name: z.string().max(256),
    state: z.string().max(64),
    wireless_version: z.boolean(),
    desktop_app_daemon: z.boolean(),
    version: z.string().max(64).nullable(),
  }),
  motors: z.object({ mode: z.string().max(64) }),
  update: z.object({
    update: z.object({
      reachy_mini: z.object({
        is_available: z.boolean(),
        current_version: z.string().max(64),
        available_version: z.string().max(64),
      }),
    }),
  }),
  source: z.object({ source: z.string().max(64) }),
  apps: z.object({
    // Each entry follows `AppUpdateStatus`. Only the count is stored; the
    // app names are checked here and never kept.
    apps_with_updates: z.array(
      z.object({
        app_name: z.string().max(256),
        update_available: z.boolean(),
      }),
    ).max(1000),
    apps_checked: z.number().int().min(0),
    apps_skipped: z.number().int().min(0),
  }),
  media: z.object({
    available: z.boolean(),
    released: z.boolean(),
    no_media: z.boolean(),
  }),
} as const;

export const HealthReason = z.enum([
  "unreachable",
  "daemon-not-running",
  "version-drift",
  "version-unknown",
  "update-available",
  "update-unknown",
  "app-updates",
  "apps-skipped",
  "media-unavailable",
  "motors-unknown",
  "route-failed",
]);

/** One health record. `verdict` is ok, attention or unreachable. */
export const Health = z.strictObject({
  checkedAt: z.iso.datetime(),
  verdict: z.enum(["ok", "attention", "unreachable"]),
  reasons: z.array(HealthReason).max(11),
  daemonState: z.string().max(32).nullable(),
  daemonVersion: Version.nullable(),
  testedDaemonVersion: z.literal(TestedDaemonVersion),
  versionDrift: z.boolean().nullable(),
  updateAvailable: z.boolean().nullable(),
  availableVersion: Version.nullable(),
  installSource: z.enum(["pypi", "git", "editable", "unknown"]).nullable(),
  appsChecked: z.number().int().min(0).nullable(),
  appsWithUpdates: z.number().int().min(0).nullable(),
  appsSkipped: z.number().int().min(0).nullable(),
  mediaAvailable: z.boolean().nullable(),
  motorMode: z.string().max(32).nullable(),
  routes: z.record(z.string(), z.enum(["ok", "failed"])),
});
export type Health = z.infer<typeof Health>;

const KnownStates = new Set([
  "not_initialized",
  "starting",
  "running",
  "stopping",
  "stopped",
  "error",
]);
const KnownModes = new Set(["enabled", "disabled", "gravity_compensation"]);

/** Build the record from parsed replies (undefined = route failed). */
export function assessHealth(
  replies: {
    [K in HealthRouteKey]?: z.infer<(typeof HealthReplies)[K]>;
  },
  checkedAt: Date,
): Health {
  const routes: Record<string, "ok" | "failed"> = {};
  for (const key of Object.keys(HealthRoutes) as HealthRouteKey[]) {
    routes[key] = replies[key] === undefined ? "failed" : "ok";
  }
  const reasons = new Set<z.infer<typeof HealthReason>>();
  const d = replies.daemon;
  const versionParsed = Version.safeParse(d?.version);
  const daemonVersion = versionParsed.success ? versionParsed.data : null;
  const daemonState = d
    ? (KnownStates.has(d.state) ? d.state : "unknown")
    : null;
  const u = replies.update?.update.reachy_mini;
  const avail = Version.safeParse(u?.available_version);
  // Offline, the daemon answers is_available false with "unknown": that is
  // not a known "no update", so it is stored as null.
  // The answer counts only when both versions are plain release versions.
  const current = Version.safeParse(u?.current_version);
  const updateAvailable = u && avail.success && current.success
    ? u.is_available
    : null;
  const src = replies.source?.source;
  const installSource = src === undefined
    ? null
    : (["pypi", "git", "editable"].includes(src)
      ? src as "pypi" | "git" | "editable"
      : "unknown");
  const m = replies.media;
  const mediaAvailable = m ? m.available && !m.released && !m.no_media : null;
  const mode = replies.motors?.mode;
  const motorMode = mode === undefined
    ? null
    : (KnownModes.has(mode) ? mode : "unknown");
  const versionDrift = daemonVersion === null
    ? null
    : daemonVersion !== TestedDaemonVersion;
  const appsWithUpdates = replies.apps?.apps_with_updates.length ?? null;

  if (!d) reasons.add("unreachable");
  else if (daemonState !== "running") reasons.add("daemon-not-running");
  if (versionDrift) reasons.add("version-drift");
  if (d && daemonVersion === null) reasons.add("version-unknown");
  if (updateAvailable) reasons.add("update-available");
  if (u && updateAvailable === null) reasons.add("update-unknown");
  if (appsWithUpdates !== null && appsWithUpdates > 0) {
    reasons.add("app-updates");
  }
  // A skipped app was not checked, so "no app updates" is not known for it.
  if ((replies.apps?.apps_skipped ?? 0) > 0) reasons.add("apps-skipped");
  if (mediaAvailable === false) reasons.add("media-unavailable");
  if (motorMode === "unknown") reasons.add("motors-unknown");
  if (d && Object.values(routes).includes("failed")) {
    reasons.add("route-failed");
  }
  const verdict = !d ? "unreachable" : reasons.size > 0 ? "attention" : "ok";
  return Health.parse({
    checkedAt: checkedAt.toISOString(),
    verdict,
    reasons: [...reasons],
    daemonState,
    daemonVersion,
    testedDaemonVersion: TestedDaemonVersion,
    versionDrift,
    updateAvailable,
    availableVersion: avail.success ? avail.data : null,
    installSource,
    appsChecked: replies.apps?.apps_checked ?? null,
    appsWithUpdates,
    appsSkipped: replies.apps?.apps_skipped ?? null,
    mediaAvailable,
    motorMode,
    routes,
  });
}
