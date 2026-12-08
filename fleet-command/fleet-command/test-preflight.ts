// Tests import the SDK from .swamp-platform/, which `swamp app build` writes
// (git-ignored). Without it two test files fail to load with a module error
// that looks like a flaky test. Fail early and say what to run instead.
import { existsSync } from "node:fs";
import { join } from "node:path";

if (!existsSync(join(import.meta.dir, ".swamp-platform", "app-sdk"))) {
  throw new Error("Run `swamp app build . --no-telemetry` before `bun test`: .swamp-platform/ is missing (see README, Build).");
}
