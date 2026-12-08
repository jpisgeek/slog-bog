// Checks the extension manifest and the app's release files. The app's own
// bun test suite runs in publish.sh gate 2; deno fmt and deno test leave the
// app folder out.
import { assertEquals } from "jsr:@std/assert@1.0.13";
import { parse as parseYaml } from "jsr:@std/yaml@1.0.5";

const HERE = import.meta.dirname!;
const APP = `${HERE}/fleet-command`;

const readYaml = (path: string) =>
  parseYaml(Deno.readTextFileSync(path)) as Record<string, unknown>;

Deno.test("manifest.yaml ships the fleet-command app", () => {
  const manifest = readYaml(`${HERE}/manifest.yaml`);
  assertEquals(manifest.apps, ["fleet-command"]);
});

Deno.test("app.yaml is read-only: data:read, no runs, no methods, platform 1.7", () => {
  const app = readYaml(`${APP}/app.yaml`);
  assertEquals(app.name, "@jpisgeek/fleet-command");
  assertEquals(app.capabilities, ["data:read"]);
  assertEquals(app.run, []);
  assertEquals(app.methods, []);
  assertEquals(app.platform, "1.7");
});

Deno.test("package.json ships no font packages", () => {
  const pkg = JSON.parse(Deno.readTextFileSync(`${APP}/package.json`));
  const deps = Object.keys(pkg.dependencies ?? {});
  assertEquals(deps.filter((d) => d.startsWith("@fontsource/")), []);
});

Deno.test("mise.toml pins bun", () => {
  const mise = Deno.readTextFileSync(`${APP}/mise.toml`);
  assertEquals(
    /^\[tools\]\s*\nbun\s*=\s*"\d+\.\d+\.\d+"\s*$/m.test(mise),
    true,
  );
});
