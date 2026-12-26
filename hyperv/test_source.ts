/**
 * The extension's source files, for tests that read the code as text (the
 * PowerShell rules, published literals, scripts that must or must not hold a
 * construct). The code lives in hyperv.ts, the area files and _lib/ since the
 * split; these tests read all of it, in this fixed order.
 */
export const HYPERV_SOURCES = [
  "_lib/text.ts",
  "_lib/transport.ts",
  "_lib/parse.ts",
  "_lib/ps.ts",
  "_lib/records.ts",
  "_lib/host_state.ts",
  "host.ts",
  "vm/shared.ts",
  "vm/create.ts",
  "vm/change.ts",
  "vm/checkpoint.ts",
  "vm/guest.ts",
  "vm/delete.ts",
  "vm.ts",
  "image.ts",
  "updates.ts",
  "hyperv.ts",
] as const;

/** Every source file's text, joined with a newline, in HYPERV_SOURCES order. */
export async function readHypervSource(): Promise<string> {
  const parts = await Promise.all(
    HYPERV_SOURCES.map((f) =>
      Deno.readTextFile(new URL(`./${f}`, import.meta.url))
    ),
  );
  return parts.join("\n");
}

// The holder stays alive until the caller closes its input.
export function fakeHolder(code = 1, closed = () => {}) {
  const done = Promise.withResolvers<{ success: boolean; code: number }>();
  return {
    stderr: new Blob([]).stream(),
    stdout: new Blob([new Uint8Array([code])]).stream(),
    status: done.promise,
    stdin: new WritableStream({
      close() {
        closed();
        done.resolve({ success: code === 1, code: code === 1 ? 0 : 1 });
      },
    }),
  };
}
