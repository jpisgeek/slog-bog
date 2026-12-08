/**
 * runPowerShell must report our own abort as an abort. When cancellation or
 * the local timeout kills ssh mid-response, a stream read can fail before
 * the process status settles; that failure must not be reported as a
 * transport error in place of "cancelled" or "timed out".
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { runPowerShell } from "./hyperv.ts";

const G = { host: "hv.example", user: "admin", port: 22, timeoutSec: 30 };

type Active = "stdout" | "stderr" | "stdin";

/**
 * A fake ssh that keeps the named pipe busy until the spawn signal aborts.
 * Then that pipe errors at once and the exit status follows a little later,
 * which is the ordering that defeated Promise.all.
 */
function fakeSsh(active: Active, opts: { failWithoutAbort?: boolean } = {}) {
  return class {
    signal: AbortSignal;
    constructor(_cmd: string, o: { signal: AbortSignal }) {
      this.signal = o.signal;
    }
    spawn() {
      const signal = this.signal;
      const busy = () =>
        new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new TextEncoder().encode("partial"));
            if (opts.failWithoutAbort) {
              queueMicrotask(() => c.error(new TypeError("pipe broke")));
              return;
            }
            signal.addEventListener("abort", () =>
              c.error(new DOMException("aborted", "AbortError")));
          },
        });
      const done = () =>
        new ReadableStream<Uint8Array>({
          start(c) {
            signal.addEventListener("abort", () => c.close());
            if (opts.failWithoutAbort) queueMicrotask(() => c.close());
          },
        });
      const status = new Promise((resolve) => {
        const exit = () =>
          setTimeout(
            () => resolve({ code: 1, success: false, signal: null }),
            5,
          );
        if (opts.failWithoutAbort) exit();
        else signal.addEventListener("abort", exit);
      });
      const stdin = new WritableStream<Uint8Array>({
        write() {
          if (active !== "stdin") return;
          return new Promise((_, reject) =>
            signal.addEventListener(
              "abort",
              () => reject(new DOMException("aborted", "AbortError")),
            )
          );
        },
      });
      return {
        stdout: active === "stdout" ? busy() : done(),
        stderr: active === "stderr" ? busy() : done(),
        status,
        stdin,
        kill() {},
      };
    }
  };
}

async function withFake<T>(
  cls: unknown,
  fn: () => Promise<T>,
  timeout?: AbortController,
): Promise<T> {
  const realCommand = Deno.Command;
  const realTimeout = AbortSignal.timeout;
  // deno-lint-ignore no-explicit-any
  (Deno as any).Command = cls;
  if (timeout) AbortSignal.timeout = () => timeout.signal;
  try {
    return await fn();
  } finally {
    // deno-lint-ignore no-explicit-any
    (Deno as any).Command = realCommand;
    AbortSignal.timeout = realTimeout;
  }
}

const REQUEST = { script: "Get-Date", data: {} };

for (const active of ["stdout", "stderr", "stdin"] as const) {
  Deno.test(`a caller cancellation during active ${active} is reported as cancelled`, async () => {
    const caller = new AbortController();
    await withFake(fakeSsh(active), async () => {
      const run = runPowerShell(G, "", caller.signal, REQUEST);
      setTimeout(() => caller.abort(), 5);
      await assertRejects(
        () => run,
        Error,
        "cancelled before the remote command completed",
      );
    });
  });

  Deno.test(`a local timeout during active ${active} is reported as a timeout`, async () => {
    const timer = new AbortController();
    await withFake(fakeSsh(active), async () => {
      const run = runPowerShell(G, "", new AbortController().signal, REQUEST);
      setTimeout(() => timer.abort(), 5);
      await assertRejects(
        () => run,
        Error,
        `timed out locally after ${G.timeoutSec + 10}s waiting for the host`,
      );
    }, timer);
  });
}

for (const active of ["stdout", "stderr"] as const) {
  Deno.test(`a genuine ${active} failure with no abort is still a read failure`, async () => {
    await withFake(fakeSsh(active, { failWithoutAbort: true }), async () => {
      const err = await assertRejects(
        () => runPowerShell(G, "", new AbortController().signal, REQUEST),
        Error,
        "reading the remote response failed",
      );
      // Only the error type escapes, never the remote text.
      assertEquals(
        err.message,
        "reading the remote response failed: TypeError",
      );
    });
  });
}
