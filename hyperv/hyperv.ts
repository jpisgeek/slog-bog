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
import { hostAnswersChecks, VM_RESOURCE } from "./_lib/records.ts";
import { HOST_METHODS, HOST_RESOURCES } from "./host.ts";
import { IMAGE_METHODS, IMAGE_RESOURCES } from "./image.ts";
import { UPDATES_METHODS, UPDATES_RESOURCES } from "./updates.ts";
import { VM_METHODS, VM_RESOURCES } from "./vm.ts";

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
    vm: VM_RESOURCE,
    checkpoint: VM_RESOURCES.checkpoint,
    vmSwitch: HOST_RESOURCES.vmSwitch,
  },

  methods: {
    updatesScan: UPDATES_METHODS.updatesScan,
    updatesInstall: UPDATES_METHODS.updatesInstall,
    restartHost: HOST_METHODS.restartHost,
    waitHost: HOST_METHODS.waitHost,
    buildWindowsImage: IMAGE_METHODS.buildWindowsImage,
    uploadImage: IMAGE_METHODS.uploadImage,
    createVm: VM_METHODS.createVm,
    provisionWindows: VM_METHODS.provisionWindows,
    provisionLinux: VM_METHODS.provisionLinux,
    waitReady: VM_METHODS.waitReady,
    consoleThumbnail: VM_METHODS.consoleThumbnail,
    guestExec: VM_METHODS.guestExec,
    deleteDisk: IMAGE_METHODS.deleteDisk,
    gpuState: HOST_METHODS.gpuState,
    discover: HOST_METHODS.discover,
    setProcessor: VM_METHODS.setProcessor,
    setMemory: VM_METHODS.setMemory,
    setNetworkAdapter: VM_METHODS.setNetworkAdapter,
    resizeDisk: VM_METHODS.resizeDisk,
    attachIso: VM_METHODS.attachIso,
    detachIso: VM_METHODS.detachIso,
    start: VM_METHODS.start,
    stop: VM_METHODS.stop,
    checkpoint: VM_METHODS.checkpoint,
    restoreCheckpoint: VM_METHODS.restoreCheckpoint,
    removeCheckpoint: VM_METHODS.removeCheckpoint,
    delete: VM_METHODS.delete,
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
