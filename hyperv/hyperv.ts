/**
 * Read the Hyper-V host, its VMs, and its virtual switches.
 *
 * Reached by SSH to the Windows OpenSSH server, running PowerShell there.
 * There is no REST or JSON-RPC surface for Hyper-V, so PowerShell is the API,
 * and SSH is how we get to it. Authentication is whatever identity the ambient
 * ssh-agent already holds, and separate guest credentials travel on SSH stdin.
 *
 * Two things make the transport less fragile than it looks:
 *
 *   - Commands are sent with `-EncodedCommand`, base64 UTF-16LE. The Windows
 *     sshd's default shell is cmd.exe, so anything with a quote, pipe, or
 *     brace in it gets mangled twice before PowerShell ever sees it. Encoding
 *     removes every layer of quoting at once. This is not premature: a literal
 *     pipe in a remote command already truncated a script earlier in this
 *     repo's history and left a file half-written.
 *   - Output is parsed as JSON, and PowerShell is told to emit an array even
 *     for a single object. `ConvertTo-Json` on one item returns an object, on
 *     many an array; code that assumes one shape breaks the first time the
 *     count changes.
 *
 * Authentication is public key only, and which key is offered is ssh's
 * decision, not this model's. An agent identity or an identity file named by
 * the caller's ssh configuration will both be used; this model handles no key
 * material and narrows ssh to publickey so
 * a host offering passwords cannot be used as a fallback. It does not claim
 * to control which identities ssh loads -- that is listed as an operator
 * decision in the README rather than as a guarantee.
 *
 * Collection is read-only; lifecycle methods mutate and are guarded.
 *
 * The guards are not ceremony. `delete` destroys a machine and its disks, and
 * `restoreCheckpoint` silently discards everything since the checkpoint was
 * taken -- a rollback that quietly throws away an hour of work is worse than
 * one that refuses. Both require the caller to name what they are destroying,
 * so a wrong vmName arriving from a workflow input fails rather than
 * succeeding against the wrong machine.
 *
 * Three serialisation traps live on this API, all the same shape: a value that
 * arrives as a .NET type rather than the thing it represents. VM `State` is an
 * enum number (a stopped VM is 3, not "Off"). `SecureBoot` is also an enum
 * number, where 0 means ON -- read as a boolean it reports the security
 * posture backwards. `CreationTime` arrives as `/Date(1234567890000)/`. Each
 * parses cleanly into something wrong, which is the dangerous kind, so all
 * three are resolved PowerShell-side rather than decoded here from a table
 * that drifts as Microsoft adds values.
 */
import { GlobalArgsSchema, SSH_ARGUMENTS_UPGRADE } from "./_lib/transport.ts";
import {
  hostAnswersChecks,
  logged,
  VM_RESOURCE,
  VmNameArgs,
} from "./_lib/records.ts";
import {
  discover,
  DiscoverArgsSchema,
  gpuState,
  HOST_RESOURCES,
  restartHost,
  RestartHostArgsSchema,
  waitHost,
  WaitHostArgsSchema,
} from "./host.ts";
import {
  BuildImageArgsSchema,
  buildWindowsImage,
  deleteDisk,
  DeleteDiskArgsSchema,
  IMAGE_RESOURCES,
  uploadImage,
  UploadImageArgsSchema,
} from "./image.ts";
import {
  UPDATES_RESOURCES,
  updatesInstall,
  UpdatesInstallArgsSchema,
  updatesScan,
  UpdatesScanArgsSchema,
} from "./updates.ts";
import {
  AttachIsoArgs,
  changeIso,
  checkpoint,
  CheckpointArgsSchema,
  consoleThumbnail,
  CreateBareVmArgsSchema,
  createVm,
  DeleteArgsSchema,
  deleteVm,
  DetachIsoArgs,
  guestExec,
  GuestExecArgsSchema,
  provisionLinux,
  ProvisionLinuxArgsSchema,
  provisionWindows,
  ProvisionWindowsArgsSchema,
  removeCheckpoint,
  RemoveCheckpointArgsSchema,
  resizeDisk,
  ResizeDiskArgs,
  RestoreArgsSchema,
  restoreCheckpoint,
  setMemory,
  SetMemoryArgs,
  setNetworkAdapter,
  SetNetworkAdapterArgs,
  setProcessor,
  SetProcessorArgs,
  start,
  stop,
  StopArgsSchema,
  ThumbnailArgs,
  VM_RESOURCES,
  waitReady,
  WaitReadyArgsSchema,
} from "./vm.ts";

/** Methods that change the host or a guest; the live check runs before these. */
export const MUTATING_METHODS = [
  "buildWindowsImage",
  "uploadImage",
  "createVm",
  "provisionWindows",
  "provisionLinux",
  "guestExec",
  "deleteDisk",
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
  "updatesInstall",
  "restartHost",
] as const;

/**
 * The model: read-only collection, plus lifecycle methods that mutate and are
 * guarded. Resource lifetimes are `infinite` with garbage collection rather
 * than a TTL, because a VM that stops being reported has usually been deleted
 * and that is worth keeping a record of, not expiring quietly.
 */
export const model = {
  type: "@jpisgeek/hyperv",
  version: "2026.12.26.3",
  globalArguments: GlobalArgsSchema,
  /**
   * Swamp runs these before the methods named in appliesTo. Checks receive
   * the global arguments but not a method's own arguments, so the guards on a
   * target (confirmName, exactly one match, no wildcard, no shared or base
   * disk) stay inside each method, before it changes anything.
   */
  checks: hostAnswersChecks(MUTATING_METHODS),

  /**
   * Migrations of stored global arguments, applied once per instance by Swamp.
   *
   * 2026.12.04.1 caps timeoutSec at 3600; 2026.11.25.1 accepted any positive
   * integer. A larger stored number is clamped to 3600, the most any SSH call
   * may now take. Anything else, including a value that is not a plain number,
   * is left exactly as it was. 2026.12.26.3 renames user and timeoutSec
   * to sshUser and sshTimeoutSec.
   */
  upgrades: [
    {
      toVersion: "2026.12.04.1",
      description: "Cap timeoutSec at 3600 seconds",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> =>
        typeof old.timeoutSec === "number" && old.timeoutSec > 3600
          ? { ...old, timeoutSec: 3600 }
          : old,
    },
    {
      toVersion: "2026.12.12.1",
      description: "No argument changes; the release adds license metadata",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.23.1",
      description: "No argument changes; the release adds Windows update " +
        "and host restart methods",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.26.1",
      description: "No stored argument changes; createVm gains " +
        "secureBootTemplate",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.26.2",
      description: "No stored argument changes; adds provisionLinux and " +
        "waitReady addressFrom",
      upgradeAttributes: (
        old: Record<string, unknown>,
      ): Record<string, unknown> => old,
    },
    {
      toVersion: "2026.12.26.3",
      description: "Rename user and timeoutSec to sshUser and sshTimeoutSec",
      upgradeAttributes: SSH_ARGUMENTS_UPGRADE.upgradeAttributes,
    },
  ],

  resources: {
    gpu: HOST_RESOURCES.gpu,
    updateScan: UPDATES_RESOURCES.updateScan,
    updateInstall: UPDATES_RESOURCES.updateInstall,
    hostRestart: HOST_RESOURCES.hostRestart,
    hostBoot: HOST_RESOURCES.hostBoot,
    image: IMAGE_RESOURCES.image,
    upload: IMAGE_RESOURCES.upload,
    dvdDrive: VM_RESOURCES.dvdDrive,
    networkAdapter: VM_RESOURCES.networkAdapter,
    diskResize: VM_RESOURCES.diskResize,
    exec: VM_RESOURCES.exec,
    consoleThumbnail: VM_RESOURCES.consoleThumbnail,
    diskDelete: IMAGE_RESOURCES.diskDelete,
    vmHost: HOST_RESOURCES.vmHost,
    vmReady: VM_RESOURCES.vmReady,
    vmSettings: VM_RESOURCES.vmSettings,
    vm: VM_RESOURCE,
    checkpoint: VM_RESOURCES.checkpoint,
    vmSwitch: HOST_RESOURCES.vmSwitch,
  },

  methods: {
    updatesScan: {
      description: "Read-only: list pending software updates (ID, revision, " +
        "KB, title, severity, reboot behaviour), the OS build, last boot " +
        "time, whether a restart is pending, leftover install tasks, and " +
        "whether restartHost would refuse on boot order or VM states (it " +
        "takes no lock, so it cannot see an install starting at the same " +
        "moment). Changes nothing.",
      arguments: UpdatesScanArgsSchema,
      execute: logged("updatesScan", updatesScan),
    },
    updatesInstall: {
      description: "Install exactly the named updates, by updateId and " +
        "revision, as SYSTEM in a one-time task, in one SSH connection. " +
        "Approving an update accepts its license terms: the task accepts " +
        "the EULA of each approved update that has one, and of no other. " +
        "Never restarts. An update no longer offered, or offered at a new " +
        "revision, is recorded and skipped. Tries to remove the task and its " +
        "folder afterwards, also after a failure, unless the task still " +
        "runs; cleanupComplete false reports a removal that failed.",
      arguments: UpdatesInstallArgsSchema,
      execute: logged("updatesInstall", updatesInstall),
    },
    restartHost: {
      description: "Restart the host. Refuses, with nothing changed, unless " +
        "Windows Boot Manager is first in the UEFI boot order (not checked " +
        "on BIOS), no install task runs, and every VM is Off or Saved or " +
        "named in shutdownVms. Named VMs are shut down gracefully first; " +
        "if a later step fails, they stay off, and the record names them " +
        "when the host's reply arrives and can be used (otherwise the error " +
        "says to check them). " +
        "Returns once the restart is requested; follow with waitHost.",
      arguments: RestartHostArgsSchema,
      execute: logged("restartHost", restartHost),
    },
    waitHost: {
      description: "Read-only: wait until the host has booted after " +
        "sinceBootTime, kept the same boot time for stableSec, and " +
        "no readable restart signal is set. Safe to run again.",
      arguments: WaitHostArgsSchema,
      execute: logged("waitHost", waitHost),
    },
    buildWindowsImage: {
      description:
        "Build a generic Windows image from an exact ISO edition. Reuse status: reused, contents not verified. For rebuild, set confirmReplace to outputPath exactly.",
      arguments: BuildImageArgsSchema,
      execute: logged("buildWindowsImage", buildWindowsImage),
    },
    uploadImage: {
      description: "Upload a local VHDX and verify its SHA-256 before rename.",
      arguments: UploadImageArgsSchema,
      execute: logged("uploadImage", uploadImage),
    },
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
    deleteDisk: {
      description: "Remove one unattached disk after exact confirmation.",
      arguments: DeleteDiskArgsSchema,
      execute: logged("deleteDisk", deleteDisk),
    },
    gpuState: {
      description:
        "Read GPU-P and DDA state in one host snapshot. DDA lists include non-GPU devices. " +
        "A missing GPU or DDA command leaves its list null. A failed GPU or DDA read stops with gpu-read-failed. Capacity totals are decimal strings or null when unavailable.",
      arguments: DiscoverArgsSchema,
      execute: logged("gpuState", gpuState),
    },
    discover: {
      description: "Read-only sweep of the Hyper-V host, its VMs, and its " +
        "virtual switches. Writes one resource each and never mutates.",
      arguments: DiscoverArgsSchema,
      execute: logged("discover", discover),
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
      execute: logged(
        "detachIso",
        (input, ctx) => changeIso(input, ctx, false),
      ),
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
  },
};

// The names hyperv.ts exported before the split, unchanged: the area files
// and _lib hold the code now.
export {
  anyRestartPending,
  blockingVms,
  BootOrderVerdict,
  FIRMWARE_BOOT_MANAGER,
  HostStateScript,
  judgeBootOrder,
  MAX_TASK_COMMAND,
  PsBootOrder,
  PsHostState,
  UPDATE_FUNCTIONS,
  UPDATE_TASK_PREFIX,
  WINDOWS_BOOT_MANAGER,
  WORK_FOLDER_SIDS,
} from "./_lib/host_state.ts";
export {
  asArray,
  assertUniqueIdentities,
  dotNetDate,
  ISO_DATE,
  isRealInstant,
  KNOWN_VM_STATES,
  num,
  oneEnvelope,
  parseRow,
  RealInstant,
  safeState,
} from "./_lib/parse.ts";
export {
  CasePath,
  DiskChain,
  DoneEnvelope,
  FileIdentity,
  FolderCase,
  PathPresence,
  RESOLVE_ONE_VM_FROM_DATA,
  VmDrivePaths,
} from "./_lib/ps.ts";
export {
  FAILED_HEARTBEATS,
  hostAnswersCheck,
  logged,
  PsStateRow,
  PsVmStateRow,
  READY_HEARTBEATS,
  VmCreatedRecord,
  VmNameArgs,
  VmReadyRecord,
  VmResultRecord,
} from "./_lib/records.ts";
export {
  AdminPassword,
  foldName,
  foldWindowsPath,
  frameParts,
  hasControlChar,
  Measure,
  PART_SEP,
  PS_SINGLE_QUOTES,
  psQuote,
  PsText,
  RemoteText,
  resourceId,
  SafeName,
  sameName,
  sha256Hex,
  slugPart,
  SshPublicKey,
  targetKey,
  WindowsPath,
} from "./_lib/text.ts";
export {
  classifyRemote,
  DELETE_REFUSALS,
  encodeCommand,
  GlobalArgsSchema,
  invocation,
  MAX_ARGV_COMMAND,
  MAX_OUTPUT_BYTES,
  runPowerShell,
  SECRET_DATA_KEYS,
  sshArgs,
  STDIN_LAUNCHER,
  stdinRequest,
  UPDATE_REFUSALS,
} from "./_lib/transport.ts";
export type { BootObservation, BootWait } from "./host.ts";
export {
  checkStoppedVms,
  DiscoverEnvelope,
  FATAL_POLL_FAILURES,
  GPU_STATE_PS,
  GpuEnvelope,
  HostBootSchema,
  HostRestartSchema,
  NEW_BOOT_MARGIN_MS,
  observeBoot,
  PollTransportError,
  PsSwitchRow,
  PsVmHostRow,
  PsVmRow,
  RestartHostArgsSchema,
  restartLostMessage,
  RestartPreflight,
  RestartPreflightScript,
  restartRefusal,
  RestartReply,
  RestartScript,
  SAME_BOOT_MS,
  startBootWait,
  SWITCH_TYPES,
  waitClock,
  waitForStableBoot,
  WaitHostArgsSchema,
} from "./host.ts";
export {
  assertDiskDeleteConfirmed,
  BuildImageArgsSchema,
  BuildImageResponse,
  DeleteDiskArgsSchema,
  DiskDeleteSchema,
  ImageSchema,
} from "./image.ts";
export {
  checkInstallResult,
  INSTALL_OUTCOMES,
  INSTALL_REFUSED_BEFORE_TASK,
  InstallEnvelope,
  installFailureMessage,
  InstallItem,
  installRequest,
  installResultContradiction,
  InstallScript,
  installTaskName,
  LeftoverRow,
  PsUpdateRow,
  REBOOT_BEHAVIOURS,
  renderInstallTaskScript,
  SCAN_AGAIN,
  ScanEnvelope,
  ScanScript,
  shapeScanRecord,
  summariseInstall,
  TaskResult,
  UpdateInstallSchema,
  UpdateRef,
  UpdateScanSchema,
  UpdatesInstallArgsSchema,
  UpdatesScanArgsSchema,
} from "./updates.ts";
export type { LinuxSeed } from "./vm.ts";
export {
  assertDeleteConfirmed,
  assertRestoreConfirmed,
  AUTH_FAILURE_CAP,
  CheckpointArgsSchema,
  CheckpointEnvelope,
  classifyHeartbeat,
  ComputerName,
  CreateBareVmArgsSchema,
  CreateVmArgsSchema,
  createVmRequest,
  DeleteArgsSchema,
  DiskDeleteEnvelope,
  DONE_MARKER,
  dropTrailingPrefix,
  encodeUnattendPassword,
  ExecReply,
  ExecSchema,
  FindNeighborAddress,
  GuestExecArgsSchema,
  guestExecRequest,
  KVP_NONCE_NAME,
  LinuxGuest,
  LinuxHostname,
  LinuxPackage,
  LinuxUser,
  LinuxVmCreatedRecord,
  LOGON_ATTEMPT_CAP,
  matchCheckpoints,
  oneTimePassword,
  passwordForms,
  ProvisionCleanup,
  ProvisionFailure,
  provisionFailureMessage,
  ProvisionLinuxArgsSchema,
  provisionLinuxRequest,
  ProvisionNonce,
  provisionNonce,
  ProvisionResponse,
  ProvisionStage,
  provisionUnresolvedMessage,
  ProvisionWindowsArgsSchema,
  provisionWindowsRequest,
  PsCheckpointRow,
  RemoveCheckpointArgsSchema,
  renderDeleteScript,
  renderLinuxSeed,
  renderSetupComplete,
  renderUnattend,
  RestoreArgsSchema,
  SECURE_BOOT_TEMPLATES,
  shapeExecRecord,
  StopArgsSchema,
  WaitReadyArgsSchema,
  WaitReadyResponse,
  WindowsGuest,
} from "./vm.ts";
