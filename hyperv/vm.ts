/**
 * Hyper-V virtual machines: create (bare, Windows, Linux), start, stop,
 * processor and memory, checkpoints, delete, readiness and guest commands.
 */
import { z } from "npm:zod@4";
import {
  CheckpointSchema,
  hostAnswersChecks,
  logged,
  SettingsRecord,
  VM_RESOURCE,
  VmNameArgs,
  VmReadyRecord,
} from "./_lib/records.ts";
import { SafeName } from "./_lib/text.ts";
import { GlobalArgsSchema, SSH_ARGUMENTS_UPGRADE } from "./_lib/transport.ts";
import {
  AttachIsoArgs,
  changeIso,
  DetachIsoArgs,
  DiskResizeRecord,
  IsoHash,
  IsoPath,
  NetworkAdapterRecord,
  resizeDisk,
  ResizeDiskArgs,
  setMemory,
  SetMemoryArgs,
  setNetworkAdapter,
  SetNetworkAdapterArgs,
  setProcessor,
  SetProcessorArgs,
} from "./vm/change.ts";
import {
  checkpoint,
  CheckpointArgsSchema,
  removeCheckpoint,
  RemoveCheckpointArgsSchema,
  RestoreArgsSchema,
  restoreCheckpoint,
  start,
  stop,
  StopArgsSchema,
} from "./vm/checkpoint.ts";
import {
  CreateBareVmArgsSchema,
  createVm,
  provisionLinux,
  ProvisionLinuxArgsSchema,
  provisionWindows,
  ProvisionWindowsArgsSchema,
} from "./vm/create.ts";
import { DeleteArgsSchema, deleteVm } from "./vm/delete.ts";
import {
  consoleThumbnail,
  ExecSchema,
  guestExec,
  GuestExecArgsSchema,
  ThumbnailArgs,
  ThumbnailReply,
  waitReady,
  WaitReadyArgsSchema,
} from "./vm/guest.ts";

/**
 * WHY CALLER-SUPPLIED NAMES STAY IN ERRORS AND LOGS -- a deliberate decision,
 * recorded here so it is reviewable rather than assumed.
 *
 * Messages like `no VM named <your-vm-name>` name infrastructure, and this model is
 * emphatic elsewhere about not doing that. The distinction is where the string
 * came from. Remote OUTPUT is screened hard: stderr is classified to a fixed
 * verdict, malformed stdout is reported as a byte count, and parse failures
 * name the field rather than the value -- because none of that was chosen by
 * the caller and all of it can carry things nobody asked for.
 *
 * A `vmName` is different. The caller typed it. It is already in the workflow
 * definition that invoked the method, and -- per the retention trade-off the
 * README states plainly -- it is already stored as a resource field, as a tag,
 * and in readable form inside the resource ID itself. Redacting it from the
 * error while writing it to the record beside that error protects nothing; it
 * only makes a destructive method impossible to diagnose. "delete refused"
 * without saying which machine is worse than useless when a workflow passes
 * the wrong input, which is precisely the failure the confirmation guards
 * exist to catch.
 *
 * The honest description is that this model treats caller-supplied names as
 * the operator's own data, and remote output as untrusted. Anyone unwilling to
 * accept the first half should not accept the resource records either, and
 * that is the operator-decision the README already asks them to make.
 */

/** The methods of this area. @jpisgeek/hyperv/vm and @jpisgeek/hyperv share them. */
export const VM_METHODS = {
  createVm: {
    description:
      "Create a stopped Generation 2 VM from a prepared disk image, with no guest setup. Secure Boot is on; for a Linux image set secureBootTemplate. For a configured Windows guest use provisionWindows. For a differencing child, leave disks in place when deleting the VM, then remove only its child with deleteDisk.",
    arguments: CreateBareVmArgsSchema,
    execute: logged("createVm", createVm),
  },
  provisionWindows: {
    description:
      "Create, boot and configure a Windows guest in one run. Setup uses a random one-time administrator password, rotated to adminPassword and proven rejected before success; adminPassword is never written to a guest file or passed to a cmdlet in plain text. A failure before the rotation is verified removes the VM and its disk; if that cleanup fails, the one-time password may still work on that disk, so the disk must be deleted.",
    arguments: ProvisionWindowsArgsSchema,
    execute: logged("provisionWindows", provisionWindows),
  },
  provisionLinux: {
    description:
      "Create a stopped Generation 2 VM from a Linux disk image, with a " +
      "cloud-init NoCloud seed disk (seed.vhdx, FAT32, label CIDATA) that holds" +
      " the host name, one user with SSH public keys and no password, and " +
      "optional packages. secureBoot is required: on uses the " +
      "MicrosoftUEFICertificateAuthority template, off turns Secure Boot off " +
      "for this VM. nestedVirtualization exposes the processor's virtualization" +
      " extensions. Memory is static and automatic checkpoints are off. " +
      "If creation fails on the host, the host tries to remove the VM and " +
      "both disks. If the reply is lost, the result is rejected or the " +
      "record write fails, check the VM with discover. With diskMode" +
      " copy (the default; the base image must have no parent), delete with " +
      "deleteDisks removes both disks; with differencing, see the diskMode " +
      "argument.",
    arguments: ProvisionLinuxArgsSchema,
    execute: logged("provisionLinux", provisionLinux),
  },
  waitReady: {
    description: "Wait for heartbeat, IPv4, and the optional TCP port. " +
      "addressFrom kvp-or-neighbor also reads the host's neighbour table " +
      "by MAC address when the guest reports no address.",
    arguments: WaitReadyArgsSchema,
    execute: logged("waitReady", waitReady),
  },
  consoleThumbnail: {
    description:
      "Capture a running VM's console as a base64 PNG of at most 2 MiB. The screen may show secrets.",
    arguments: ThumbnailArgs,
    execute: logged("consoleThumbnail", consoleThumbnail),
  },
  guestExec: {
    description: "Execute a PowerShell script inside the VM. Output is " +
      "stored only when storeOutput is set.",
    arguments: GuestExecArgsSchema,
    execute: logged("guestExec", guestExec),
  },
  setProcessor: {
    description:
      "Change the CPU count (1 to 64), nested virtualization, or both on an Off VM. Enabling nesting requires static memory and no checkpoints. It sets the automatic stop action to ShutDown.",
    arguments: SetProcessorArgs,
    execute: logged("setProcessor", setProcessor),
  },
  setMemory: {
    description:
      "Set static startup memory (1 to 256 GiB) on an Off VM. Refuse a VM that uses dynamic memory.",
    arguments: SetMemoryArgs,
    execute: logged("setMemory", setMemory),
  },
  setNetworkAdapter: {
    description:
      "Set MAC address spoofing on one adapter by MAC address, even while the VM runs. Read the setting back. Spoofing removes a network protection: enable it only for a trusted guest that needs it, for example one that runs its own VMs on the same network.",
    arguments: SetNetworkAdapterArgs,
    execute: logged("setNetworkAdapter", setNetworkAdapter),
  },
  resizeDisk: {
    description:
      "Grow a fixed or dynamic VHDX on an Off VM without checkpoints. The guest partition and file system do not grow here. On most Linux cloud images, cloud-init runs growpart on the next boot.",
    arguments: ResizeDiskArgs,
    execute: logged("resizeDisk", resizeDisk),
  },
  attachIso: {
    description:
      "Verify an ISO and attach it to a stopped Generation 2 VM. Optionally boot from it first. A retry accepts one drive with the same ISO if the requested boot priority is already met.",
    arguments: AttachIsoArgs,
    execute: logged("attachIso", (input, ctx) => changeIso(input, ctx, true)),
  },
  detachIso: {
    description:
      "Remove the only DVD drive from a stopped VM. If it boots first, move the first hard disk ahead of it.",
    arguments: DetachIsoArgs,
    execute: logged("detachIso", (input, ctx) => changeIso(input, ctx, false)),
  },
  start: {
    description: "Start a VM. No-op if already running; verifies by " +
      "reading the state back rather than trusting the cmdlet's exit.",
    arguments: VmNameArgs,
    execute: logged("start", start),
  },
  stop: {
    description: "Stop a VM. Graceful by default, which needs the guest's " +
      "Shutdown integration service responding. force cuts power instead " +
      "and risks the guest filesystem; it warns when used.",
    arguments: StopArgsSchema,
    execute: logged("stop", stop),
  },
  checkpoint: {
    description: "Take a checkpoint. Verifies the checkpoint actually " +
      "appeared afterwards -- a zero exit is not proof it exists.",
    arguments: CheckpointArgsSchema,
    execute: logged("checkpoint", checkpoint),
  },
  restoreCheckpoint: {
    description: "Roll a VM back to a checkpoint. DESTRUCTIVE: everything " +
      "since that checkpoint is discarded, silently and with no undo, so " +
      "confirmDiscardSince must repeat the checkpoint name.",
    arguments: RestoreArgsSchema,
    execute: logged("restoreCheckpoint", restoreCheckpoint),
  },
  removeCheckpoint: {
    description: "Delete a checkpoint, merging its differencing disk. " +
      "Does not change the running state of the VM.",
    arguments: RemoveCheckpointArgsSchema,
    execute: logged("removeCheckpoint", removeCheckpoint),
  },
  delete: {
    description: "Delete a VM. DESTRUCTIVE: confirmName must exactly " +
      "equal vmName. Disks are LEFT IN PLACE unless deleteDisks is set, " +
      "matching Hyper-V's default. With deleteDisks, a base image behind a " +
      "differencing disk makes it refuse (base-disk-in-chain) unless " +
      "allowBaseDisk is set. For a differencing VM, leave disks in place " +
      "and use deleteDisk on its child. Afterwards it removes the VM's own " +
      "folder (named like the VM) when that folder holds no file, so the " +
      "name can be used again.",
    arguments: DeleteArgsSchema,
    execute: logged("delete", deleteVm),
  },
};

/** The records the methods of this area write. */
export const VM_RESOURCES = {
  dvdDrive: {
    description:
      "Verified DVD drive state after attaching or detaching an ISO.",
    schema: z.object({
      vmName: SafeName,
      isoPath: IsoPath.nullable(),
      isoSha256: IsoHash.nullable(),
      firstBoot: z.boolean(),
    }).strict(),
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  networkAdapter: {
    description: "Verified MAC address spoofing setting for one VM adapter.",
    schema: NetworkAdapterRecord,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  diskResize: {
    description: "Verified disk sizes before and after growth.",
    schema: DiskResizeRecord,
    lifetime: "infinite" as const,
    garbageCollection: 10,
  },
  exec: {
    description: "PowerShell Direct status, and output only when " +
      "storeOutput is set. Kept for seven days.",
    schema: ExecSchema,
    lifetime: "7d" as const,
    garbageCollection: 10,
  },
  consoleThumbnail: {
    description: "The guest screen at capture time. Kept for seven days.",
    schema: ThumbnailReply.extend({
      vmName: SafeName,
      takenAt: z.iso.datetime(),
    }),
    lifetime: "7d" as const,
    garbageCollection: 10,
  },
  checkpoint: {
    description: "One record per checkpoint. createdAt is normalised to " +
      "ISO-8601 from the /Date(ms)/ form PowerShell emits.",
    schema: CheckpointSchema,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  vmReady: {
    description: "Guest readiness and IPv4 address from waitReady.",
    schema: VmReadyRecord,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  vmSettings: {
    description: "CPU and memory settings after a change.",
    schema: SettingsRecord,
    lifetime: "infinite" as const,
    garbageCollection: 20,
  },
  vm: VM_RESOURCE,
};

/** Methods of this area that change the host or a guest. */
export const VM_MUTATING_METHODS = [
  "createVm",
  "provisionWindows",
  "provisionLinux",
  "guestExec",
  "setProcessor",
  "setMemory",
  "setNetworkAdapter",
  "resizeDisk",
  "attachIso",
  "detachIso",
  "start",
  "stop",
  "checkpoint",
  "restoreCheckpoint",
  "removeCheckpoint",
  "delete",
] as const;

/**
 * @jpisgeek/hyperv/vm: Hyper-V virtual machines: create, start, stop, processor and memory, checkpoints, delete, readiness and guest commands.
 * The same methods, arguments and guards as in @jpisgeek/hyperv.
 */
export const model = {
  type: "@jpisgeek/hyperv/vm",
  version: "2026.12.26.3",
  globalArguments: GlobalArgsSchema,
  checks: hostAnswersChecks(VM_MUTATING_METHODS),
  // Written out so the registry's static upgrade-chain check sees the
  // version; the function is the shared one.
  upgrades: [
    {
      toVersion: "2026.12.26.3",
      description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
      upgradeAttributes: SSH_ARGUMENTS_UPGRADE.upgradeAttributes,
    },
  ],
  resources: VM_RESOURCES,
  methods: VM_METHODS,
};

export {
  AttachIsoArgs,
  changeIso,
  DetachIsoArgs,
  resizeDisk,
  ResizeDiskArgs,
  setMemory,
  SetMemoryArgs,
  setNetworkAdapter,
  SetNetworkAdapterArgs,
  setProcessor,
  SetProcessorArgs,
} from "./vm/change.ts";
export {
  assertRestoreConfirmed,
  checkpoint,
  CheckpointArgsSchema,
  CheckpointEnvelope,
  matchCheckpoints,
  PsCheckpointRow,
  removeCheckpoint,
  RemoveCheckpointArgsSchema,
  RestoreArgsSchema,
  restoreCheckpoint,
  start,
  stop,
  StopArgsSchema,
} from "./vm/checkpoint.ts";
export {
  AUTH_FAILURE_CAP,
  ComputerName,
  CreateBareVmArgsSchema,
  createVm,
  CreateVmArgsSchema,
  createVmRequest,
  DONE_MARKER,
  KVP_NONCE_NAME,
  LinuxGuest,
  LinuxHostname,
  LinuxPackage,
  type LinuxSeed,
  LinuxUser,
  LinuxVmCreatedRecord,
  LOGON_ATTEMPT_CAP,
  oneTimePassword,
  ProvisionCleanup,
  ProvisionFailure,
  provisionFailureMessage,
  provisionLinux,
  ProvisionLinuxArgsSchema,
  provisionLinuxRequest,
  ProvisionNonce,
  provisionNonce,
  ProvisionResponse,
  ProvisionStage,
  provisionUnresolvedMessage,
  provisionWindows,
  ProvisionWindowsArgsSchema,
  provisionWindowsRequest,
  renderLinuxSeed,
  renderSetupComplete,
  renderUnattend,
  SECURE_BOOT_TEMPLATES,
  WindowsGuest,
} from "./vm/create.ts";
export {
  assertDeleteConfirmed,
  DeleteArgsSchema,
  deleteVm,
  DiskDeleteEnvelope,
  FOLDER_OUTCOMES,
  renderDeleteScript,
} from "./vm/delete.ts";
export {
  classifyHeartbeat,
  consoleThumbnail,
  dropTrailingPrefix,
  ExecReply,
  ExecSchema,
  FindNeighborAddress,
  guestExec,
  GuestExecArgsSchema,
  guestExecRequest,
  passwordForms,
  shapeExecRecord,
  ThumbnailArgs,
  waitReady,
  WaitReadyArgsSchema,
  WaitReadyResponse,
} from "./vm/guest.ts";
export { encodeUnattendPassword } from "./vm/shared.ts";
