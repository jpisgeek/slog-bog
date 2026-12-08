#!/usr/bin/env -S deno run --allow-read
// classify.ts — the one rule for "text" and "binary" that every gate uses
// (content-hash.ts, app-inventory.sh, the gate 6 prompt).
//
// A file is TEXT only if it has no binary extension, no NUL byte, and is
// valid UTF-8. Everything else is BINARY: it is never text-scanned and never
// sent to the reviewer; it must pass app-binaries.ts instead.
//
// As a command: reads NUL-separated paths on stdin and prints
// "T\t<path>" or "B\t<path>" per line. Exits 1 if a path cannot be read.

export const BINARY_EXT =
  /\.(woff2?|ttf|otf|eot|png|jpe?g|gif|webp|avif|ico|wasm|pdf|zip|gz|tgz)$/i;

export function isBinaryBytes(path: string, data: Uint8Array): boolean {
  if (BINARY_EXT.test(path)) return true;
  if (data.includes(0)) return true;
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(data);
    return false;
  } catch {
    return true;
  }
}

export async function isBinary(path: string): Promise<boolean> {
  return isBinaryBytes(path, await Deno.readFile(path));
}

if (import.meta.main) {
  const input = new TextDecoder().decode(
    await new Response(Deno.stdin.readable).arrayBuffer(),
  );
  for (const p of input.split("\0").filter(Boolean)) {
    // The output is one line per path, so a name with a newline or a tab
    // cannot be represented: refuse it rather than lose or merge it.
    if (/[\n\t]/.test(p)) {
      console.error(
        `classify: refusing a file name with a newline or tab: ${
          JSON.stringify(p)
        }`,
      );
      Deno.exit(1);
    }
    try {
      console.log(`${(await isBinary(p)) ? "B" : "T"}\t${p}`);
    } catch {
      console.error(`classify: cannot read ${p}`);
      Deno.exit(1);
    }
  }
}
