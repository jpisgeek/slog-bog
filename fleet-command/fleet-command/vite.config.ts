import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
// swamp writes .swamp-platform on app init, dev and build
import { swampApp } from "./.swamp-platform/app-sdk/vite.ts";

/**
 * Optional fonts, off by default. src/main.tsx imports the virtual module
 * "virtual:fleet-command-fonts". By default it is empty, so the build has no
 * font files and does not need the font packages. With FLEET_COMMAND_FONTS=1
 * it imports fonts/fonts.css, which adds Inter and Space Grotesk; the font
 * packages must then be installed first (see README, "Optional fonts").
 */
function optionalFonts(enabled: boolean): Plugin {
  const id = "virtual:fleet-command-fonts";
  const resolved = "\0" + id;
  const css = fileURLToPath(new URL("./fonts/fonts.css", import.meta.url));
  return {
    name: "fleet-command-optional-fonts",
    resolveId: (source) => (source === id ? resolved : null),
    load(source) {
      if (source !== resolved) return null;
      if (!enabled) return "export {};";
      for (const pkg of ["@fontsource/inter", "@fontsource/space-grotesk"]) {
        if (!existsSync(fileURLToPath(new URL(`./node_modules/${pkg}/package.json`, import.meta.url)))) {
          this.error(`FLEET_COMMAND_FONTS=1 needs ${pkg}: run \`bun add @fontsource/inter@5.2.8 @fontsource/space-grotesk@5.2.10\` first.`);
        }
      }
      return `import ${JSON.stringify(css)};`;
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), swampApp(), optionalFonts(process.env.FLEET_COMMAND_FONTS === "1")],
});
