import {
  assertEquals,
  assertFalse,
  assertMatch,
  assertThrows,
} from "jsr:@std/assert@1";
import { GPU_STATE_PS, GpuEnvelope, model } from "./hyperv.ts";

const empty = {
  partitionable: [],
  hostDevices: [],
  adapters: [],
  vmDevices: [],
};
const gpu = {
  Name: "PCI#GPU0",
  PartitionCount: 2,
  ValidPartitionCounts: [1, 2],
  TotalVRAM: "8589934592",
  TotalEncode: "18446744073709551615",
  TotalDecode: null,
  TotalCompute: "100",
};
const device = {
  InstanceId: "PCI#DEVICE1",
  LocationPath: "PCIROOT(0)#PCI(0100)",
};
const adapter = { VMName: "vm1", Id: "adapter1", InstancePath: gpu.Name };

Deno.test("gpuState accepts four empty lists", () => {
  assertEquals(GpuEnvelope.parse(empty), empty);
});

Deno.test("gpuState preserves a GPU, VM adapter and host and VM DDA devices", () => {
  const reply = {
    partitionable: [gpu],
    adapters: [adapter],
    hostDevices: [device],
    vmDevices: [{
      VMName: "vm2",
      InstanceId: "PCI#DEVICE2",
      LocationPath: "PCIROOT(0)#PCI(0200)",
    }],
  };
  assertEquals(GpuEnvelope.parse(reply), reply);
});

Deno.test("gpuState rejects missing fields, extra keys and invalid rows", () => {
  for (const key of Object.keys(empty)) {
    assertThrows(() => GpuEnvelope.parse({ ...empty, [key]: undefined }));
  }
  for (
    const bad of [
      { extra: 0 },
      { partitionable: [{ ...gpu, TotalVRAM: undefined }] },
      { partitionable: [{ ...gpu, TotalCompute: "18446744073709551616" }] },
      { adapters: [{ ...adapter, VMName: "*" }] },
      { hostDevices: [{ ...device, LocationPath: "a\nb" }] },
      { vmDevices: [device] },
      { hostDevices: Array(513).fill(device) },
    ]
  ) assertThrows(() => GpuEnvelope.parse({ ...empty, ...bad }));
});

Deno.test("gpuState checks exports and stops on read failures without mutation", () => {
  assertFalse(/\b(Add|Remove|Set|Dismount|Mount)-/i.test(GPU_STATE_PS));
  assertFalse(
    /-ErrorAction\s+(Ignore|SilentlyContinue)|\bcatch\b/i.test(GPU_STATE_PS),
  );
  assertMatch(
    GPU_STATE_PS,
    /function Assert-Command[\s\S]*?throw 'Cannot inspect Hyper-V commands'\n}/,
  );
  assertMatch(GPU_STATE_PS, /\$ErrorActionPreference='Stop'/);
  for (
    const name of [
      "Get-VMHostPartitionableGpu",
      "Get-VMHostAssignableDevice",
      "Get-VMGpuPartitionAdapter",
      "Get-VMAssignableDevice",
    ]
  ) {
    assertEquals(GPU_STATE_PS.includes(`Assert-Command '${name}'`), true);
    assertEquals(GPU_STATE_PS.split(name).length, 3);
  }
  assertFalse(
    (model.checks["host-answers"].appliesTo as readonly string[]).includes(
      "gpuState",
    ),
  );
});
