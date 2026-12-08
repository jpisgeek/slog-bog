import { expect, test } from "bun:test";
import type { Item } from "../../shared/attention.ts";
import { safeId } from "../../shared/attention/common.ts";
import { checksFor } from "./useHosts.ts";

const it = (id: string): Item => ({ id, module: "hosts", level: "ok", title: "", evidence: "", observedAt: null, path: "/hosts" });

test("checksFor matches a host by id or label, and not by prefix", () => {
  const label = safeId("check", "Example host", "memory");
  const checks = [it("check:example-host:disk"), it(label), it("check:Example_host:memory"), it("check:example-host2:disk"),
    it("check-gap:memory")];
  expect(checksFor(checks, { id: "example-host", label: "Example host" }).map((i) => i.id))
    .toEqual(["check:example-host:disk", label]);
});
test("checksFor decodes encoded names", () => {
  expect(checksFor([it("check:a%3Ab:disk")], { id: "a:b", label: "x" })).toHaveLength(1);
  expect(checksFor([it("check:a%3Ab:disk")], { id: "a%3Ab", label: "x" })).toHaveLength(0);
});
test("checksFor ignores items that aren't host checks", () => {
  expect(checksFor([it("host:example-host"), it("check-gap:example-host")], { id: "example-host", label: "x" })).toHaveLength(0);
});
