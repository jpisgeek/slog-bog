import {
  assertEquals,
  assertFalse,
  assertRejects,
} from "jsr:@std/assert@1.0.19";
import {
  type Context,
  model,
  readTls,
  readUnit,
  type Tools,
} from "./comet_x.ts";
import { LIMITS, type Limits } from "./transport.ts";
import { makeCerts, MockUnit, PASSWORD, PRIVATE } from "./mock_unit_test.ts";

export const certs = await makeCerts();
export type Kind = "status" | "ports" | "media";
// deno-lint-ignore no-explicit-any
type Any = any;

export class Bench {
  store: Record<string, Any> = {};
  writes: { name: string; data: Any }[] = [];
  logs: string[] = [];
  errors: string[] = [];
  lookups = 0;
  limits: Limits = LIMITS;
  signal?: AbortSignal;
  onWrite?: (name: string, data: Any) => void;
  args: Record<string, unknown>;
  constructor(readonly unit: MockUnit) {
    this.args = {
      host: "kvm.example.com",
      port: unit.port,
      fingerprint: certs.factory.fingerprint,
      password: PASSWORD,
    };
  }
  static async with(
    work: (b: Bench) => Promise<void>,
    pair = certs.factory,
  ) {
    const unit = await MockUnit.start(pair);
    try {
      const b = new Bench(unit);
      await work(b);
      // Nothing that is private or secret leaves, in any test.
      const all = JSON.stringify([b.writes, b.logs, b.errors]);
      for (const p of PRIVATE) assertFalse(all.includes(p), p);
      for (const { name, data } of b.writes) {
        const spec = model.resources[name as keyof typeof model.resources];
        assertEquals((spec.schema as Any).strict().parse(data), data);
      }
    } finally {
      await unit.stop();
    }
  }
  get ctx(): Context {
    const log = (t: string, v?: unknown) =>
      void this.logs.push(t + JSON.stringify(v ?? ""));
    return {
      globalArgs: this.args,
      signal: this.signal,
      logger: { info: log, warning: log },
      readResource: (n) => Promise.resolve(this.store[n] ?? null),
      writeResource: (spec, name, data) => {
        this.onWrite?.(name, data);
        assertEquals(spec, name);
        this.writes.push({ name, data });
        this.store[name] = data;
        return Promise.resolve({ name });
      },
    };
  }
  get tools(): Tools {
    return {
      limits: this.limits,
      lookup: () => {
        // A second lookup would lead to another address.
        return Promise.resolve([this.lookups++ ? "127.9.9.9" : "127.0.0.1"]);
      },
    };
  }
  async run(kind: Kind): Promise<Any> {
    this.lookups = 0;
    let complete = true;
    try {
      await readUnit(kind, this.ctx, this.tools);
    } catch (e) {
      // An incomplete read stores its record and then fails the run.
      if (!/^Read incomplete: /.test((e as Error).message)) throw e;
      this.errors.push((e as Error).message);
      complete = false;
    }
    assertEquals(this.store[kind].verdict, complete ? "ok" : "incomplete");
    return this.store[kind];
  }
  async tls(): Promise<Any> {
    this.lookups = 0;
    await readTls(this.ctx, this.tools);
    return this.store.tls;
  }
  async fails(kind: Kind): Promise<string> {
    this.lookups = 0;
    const e = await assertRejects(
      () => readUnit(kind, this.ctx, this.tools),
      Error,
    );
    this.errors.push(e.message);
    return e.message;
  }
  clear() {
    return model.methods.signInClear.execute({ approved: "clear" }, this.ctx);
  }
  get logins() {
    return this.unit.asked.filter((r) => r.endsWith("/auth/login")).length;
  }
}
