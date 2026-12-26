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
import { z } from "npm:zod@4";

/**
 * How to reach the host. `host` and `user` are required and deliberately have
 * no defaults: a default address is a way to act on the wrong machine, and on
 * Windows the login account is frequently not the fleet's usual one. Source
 * both from a vault expression so no machine identity lands in a tracked file.
 */
/**
 * A hostname, IPv4 literal, or bracketed IPv6 literal -- and nothing else.
 *
 * This string becomes half of an ssh destination argument, so the shapes it
 * must refuse are not hypothetical. `user@evil` in the host smuggles a second
 * userinfo section and ssh honours the LAST one, silently redirecting the
 * connection. A leading `-` is read by ssh as an option rather than a
 * destination. Whitespace and control characters split or truncate the
 * argument. None of these need a shell to be dangerous; ssh's own parser is
 * enough.
 */
const HOSTLIKE =
  /^(?:\[[0-9A-Fa-f:.]+\]|[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?(?:\.[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?)*)$/;

/**
 * A login name. Deliberately narrower than what Windows will accept: the
 * point is to refuse `-oProxyCommand=...` and anything carrying `@`, a space,
 * or a control character, not to model every legal account name. A host whose
 * account does not fit this can be reached by an ssh_config Host block.
 */
const USERLIKE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;

/**
 * True if the text holds a C0 or C1 control character (U+0000-U+001F,
 * U+007F-U+009F). Checked by code point so the source carries no control
 * characters or control escapes of its own.
 */
export function hasControlChar(text: string): boolean {
  for (let k = 0; k < text.length; k++) {
    const c = text.charCodeAt(k);
    if (c <= 0x1f || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}

/**
 * A name that identifies exactly ONE object on the host.
 *
 * PowerShell's `-Name` parameters accept WILDCARDS. `Remove-VM -Name *`
 * selects every machine, and quoting does not help: the string is a perfectly
 * well-formed argument, it just means "all of them". This is what made the
 * confirmation guards insufficient rather than merely thin -- `confirmName`
 * equalling `vmName` is satisfied by passing `*` twice, and the model would
 * have confirmed the caller's intent to destroy the entire host.
 *
 * The refused set is wider than ASCII controls, and each addition earns its
 * place. C1 controls (U+0080-U+009F) are controls that survive a naive ASCII
 * check. U+2028 and U+2029 are line and paragraph separators, so a name
 * carrying one can forge an extra line in a log and make a record appear to
 * say something it does not. The bidi and zero-width family
 * (U+200B-U+200F, U+202A-U+202E, U+2066-U+2069, U+FEFF) can reorder or hide
 * text on display, so what an operator reads before confirming a deletion is
 * not what the string actually is -- which matters most in exactly the place
 * this model asks a human to compare two names.
 *
 * Control characters are refused for one more reason.
 * Resource IDs are digested over parts joined by NUL, so a name allowed to
 * contain NUL could shift the boundary and make two different names produce
 * one ID -- the exact collision the digest exists to prevent.
 */
export const SafeName = z
  .string()
  .min(1)
  .max(128)
  // The backtick is refused too: it is the wildcard escape, so 'a`b' given to
  // a -Name parameter matches a VM named "ab". With all four wildcard
  // characters and the escape gone, Hyper-V's -Name match is a plain
  // case-insensitive comparison, the same as -eq.
  .refine((v) => !/[*?\[\]`]/.test(v), {
    message:
      "name must not contain PowerShell wildcards (* ? [ ]) or the backtick " +
      "escape: they select a different or more than one object, and a " +
      "confirmation that repeats a wildcard confirms nothing",
  })
  .refine((v) => !hasControlChar(v), {
    message: "name must not contain control characters",
  })
  .refine((v) => !/[\u2028\u2029]/.test(v), {
    message: "name must not contain line or paragraph separators",
  })
  .refine(
    (v) => !/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(v),
    {
      message:
        "name must not contain zero-width or direction-formatting characters",
    },
  )
  .refine((v) => v.trim() === v && v.trim() !== "", {
    message: "name must not be blank or padded with whitespace",
  })
  .refine(
    (v) => {
      // Iterating a string yields whole code points, so any surrogate still
      // visible here is UNPAIRED. TextEncoder maps every one of them to the
      // same replacement character before hashing, and slugPart drops them
      // all -- so two different malformed names would produce one identical
      // resource ID, which is exactly the collision the digest exists to
      // prevent.
      for (const ch of v) {
        const cp = ch.codePointAt(0)!;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
      }
      return true;
    },
    { message: "name must not contain unpaired surrogate code units" },
  );

/**
 * A remote string that will be STORED but is not an identifier: status text,
 * a checkpoint type, a filesystem path. It cannot be held to SafeName -- a
 * path contains separators and a status contains spaces -- but it can be
 * bounded. Unbounded and unscreened, a broken or hostile host could write
 * control text or arbitrary bulk into a resource, and in one case into a
 * datastore TAG, which is a queryable index rather than an opaque blob.
 */
export const RemoteText = (max: number) =>
  z
    .string()
    .max(max)
    .refine((v) => !hasControlChar(v) && !/[\u2028\u2029]/.test(v), {
      message: "value must not contain control or line-separator characters",
    })
    // The same families SafeName refuses. They were added there and not here,
    // which left the gap open on the class of strings that is actually
    // remote-controlled -- including the queryable state tag. Bidi and
    // zero-width characters reorder or hide displayed text; unpaired
    // surrogates survive as replacement characters and make distinct values
    // look identical.
    .refine(
      (v) => !/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(v),
      {
        message:
          "value must not contain zero-width or direction-formatting characters",
      },
    )
    .refine((v) => {
      for (const ch of v) {
        const cp = ch.codePointAt(0)!;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
      }
      return true;
    }, { message: "value must not contain unpaired surrogate code units" });

/**
 * A physical measurement from the host: finite, and inside the range the
 * hardware could actually produce.
 *
 * `z.number()` alone accepts -99999999 seconds of uptime and 1e308 bytes of
 * memory -- both schema-valid, both nonsense, both written straight into a
 * resource. zod does reject Infinity, so that vector was already closed, but
 * "large finite absurdity" was not. The bounds are deliberately generous
 * (roughly a petabyte of RAM, a century of uptime, 4096 processors): they are
 * there to catch a broken or hostile response, not to predict hardware.
 *
 * This file already had `num()` for exactly this purpose, with a comment
 * explaining the failure it prevents -- and it was never called from the
 * production path. A guard that exists and is not wired up is worse than one
 * that was never written, because reading the file suggests the problem is
 * handled.
 */
export const Measure = (min: number, max: number) =>
  z.number().finite().min(min).max(max);

export const GlobalArgsSchema = z.object({
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(
      HOSTLIKE,
      "host must be a bare hostname, IPv4 literal, or bracketed IPv6 " +
        "literal: no userinfo, scheme, port, whitespace, or leading dash",
    )
    .describe(
      "Address of the Hyper-V host's SSH server. Source it from a vault " +
        "expression so no machine identity lands in a tracked file.",
    )
    .meta({ sensitive: true }),
  user: z
    .string()
    .min(1)
    .max(64)
    .regex(
      USERLIKE,
      "user must be a plain login name: no @, whitespace, or leading dash",
    )
    .describe(
      "Login user for SSH. Also vault-sourced; on Windows this is frequently " +
        "an account whose name differs from the fleet default.",
    )
    .meta({ sensitive: true }),
  port: z.number().int().positive().max(65535).default(22),
  // Bounded so AbortSignal.timeout always gets a finite, supported delay.
  // No method needs more: those that wait longer pass their own timeoutSec,
  // and the longest (provisionWindows, 1800 + 300) stays under it.
  timeoutSec: z.number().int().min(1).max(3600).default(30).describe(
    "Seconds each SSH call may take, 1 to 3600. Methods with their own " +
      "timeoutSec use that instead.",
  ),
});

const DiscoverArgsSchema = z.object({});

/**
 * The argument shape for the methods that only need to name a target:
 * `start`, and the read side of the checkpoint methods. Empty names are
 * rejected at the schema rather than passed to the host, where an empty
 * `-Name` would select nothing or, worse, everything.
 */
export const VmNameArgs = z.object({
  vmName: SafeName.describe("Name of the target virtual machine."),
});

/**
 * `stop`, whose danger is entirely in the `force` flag. A graceful stop needs
 * the guest's Shutdown integration service to answer; `force` does not, and
 * risks the guest filesystem exactly as pulling the plug would. It defaults
 * off and warns when set.
 */
export const StopArgsSchema = z.object({
  vmName: SafeName,
  // The default branch used to pass -Force anyway, which is not the graceful
  // stop the README promised: Microsoft documents Stop-VM -Force as forcing
  // the shutdown after five minutes, or immediately if the guest is locked,
  // with the unsaved-data loss that implies. A default that quietly does the
  // dangerous thing is worse than no default.
  force: z.boolean().default(false).describe(
    "Cut power instead of asking the guest to shut down. A graceful stop " +
      "needs the Shutdown integration service responding; force does not, " +
      "and risks the guest filesystem exactly as pulling the plug would.",
  ),
});

/**
 * `checkpoint`. The name must not already exist on the VM -- Hyper-V would
 * otherwise decide for itself what to do about the collision, and the caller
 * would not know which restore point they ended up with.
 */
export const CheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint name to create. Must not already exist on this VM: the " +
      "method refuses a duplicate rather than letting Hyper-V decide what to " +
      "do about the collision, because the caller would not then know which " +
      "restore point they ended up with.",
  ),
});

/**
 * `removeCheckpoint`, which is the mirror of `checkpoint` and therefore needs
 * the opposite precondition. It shared `CheckpointArgsSchema` until a review
 * pointed out that the published description then told callers of THIS method
 * that the name must not already exist -- the exact inverse of the truth. Two
 * verbs, two schemas.
 */
export const RemoveCheckpointArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe(
    "Checkpoint to remove. Must already exist on this VM; it is the " +
      "checkpoint that will be deleted.",
  ),
});

/**
 * `restoreCheckpoint`, which is the most dangerous read-shaped verb here.
 * Rolling back discards every change made since the checkpoint was taken, the
 * loss is silent -- Hyper-V neither warns nor offers an undo -- so
 * `confirmDiscardSince` must repeat the checkpoint name. A rollback that
 * quietly throws away an hour of work is worse than one that refuses.
 */
export const RestoreArgsSchema = z.object({
  vmName: SafeName,
  name: SafeName.describe("Checkpoint to roll back to."),
  confirmDiscardSince: SafeName.describe(
    "Must equal the checkpoint name. Restoring discards every change made " +
      "since it was taken, and that loss is silent -- Hyper-V does not warn " +
      "and there is no undo. Naming it again is the acknowledgement.",
  ),
});

/**
 * `delete`, guarded by making the caller say the name twice. `confirmName`
 * must equal `vmName` exactly, because a `vmName` arriving from a workflow
 * input is not something to take on trust and this verb removes the machine
 * and its checkpoints. `deleteDisks` is off by default so the VHDX files
 * survive: Hyper-V's own Remove-VM leaves them, and destroying them silently
 * would be a harsher default than the platform's.
 */
export const DeleteArgsSchema = z.object({
  vmName: SafeName,
  confirmName: SafeName.describe(
    "Must exactly equal vmName. Deleting removes the machine and its " +
      "checkpoints; a vmName arriving from a workflow input is not something " +
      "to take on trust.",
  ),
  confirmForcePowerOff: z.boolean().default(false).describe(
    "Required when the VM is RUNNING. Deleting a running machine cuts its " +
      "power -- there is no graceful shutdown in this path and the guest " +
      "filesystem takes the same risk as pulling the plug. Deletion of a " +
      "running VM is refused unless this is set, so the power-off is a " +
      "decision rather than a side effect of the delete.",
  ),
  deleteDisks: z.boolean().default(false).describe(
    "Also delete the VHDX files. Off by default: Hyper-V's own Remove-VM " +
      "leaves disks behind, and silently destroying them would be a harsher " +
      "default than the platform's own.",
  ),
  allowBaseDisk: z.boolean().default(false).describe(
    "With deleteDisks, also delete a base disk the VM's chain leads to. Off " +
      "by default: a parent is treated as this VM's own only when the child " +
      "is a checkpoint disk (.avhdx) in the same folder. Any other parent, " +
      "such as a golden image behind a differencing disk, makes the delete " +
      "refuse (base-disk-in-chain) before anything is touched. Unattached " +
      "children of that base are not visible to this check.",
  ),
});

const VmHostSchema = z.object({
  name: z.string(),
  logicalProcessorCount: z.number().int(),
  memoryCapacityBytes: z.number(),
  // From discover since 2026.12.26.2; older records lack them.
  freeMemoryBytes: z.number().optional(),
  virtualMachinePath: z.string(),
  vmVolumeFreeBytes: z.number().nullable().optional(),
  vmCount: z.number().int(),
  switchCount: z.number().int(),
});

const VmSchema = z.object({
  name: z.string(),
  // From discover since 2026.12.26.2: the VM's GUID and the files its drives
  // are attached to now.
  id: z.string().optional(),
  diskPaths: z.array(z.string()).optional(),
  /** Resolved name, e.g. Running / Off / Paused -- never the raw enum number. */
  state: z.string(),
  cpuCount: z.number().int().nullable(),
  // The setters report configuration only. They do not run discovery.
  status: z.string().optional(),
  generation: z.number().int().nullable().optional(),
  memoryAssignedBytes: z.number().nullable().optional(),
  uptimeSeconds: z.number().nullable().optional(),
  startupBytes: z.number().int().positive().optional(),
  automaticStopAction: z.enum(["TurnOff", "Save", "ShutDown"]).optional(),
  // Nullable as well as optional: VmResultRecord, which createVm and
  // provisionWindows write here, reports a VM without a disk as null.
  diskPath: z.string().nullable().optional(),
  parentPath: z.string().nullable().optional(),
  ipv4: z.ipv4().optional(),
  heartbeat: z.string().optional(),
  elapsedMs: z.number().nonnegative().optional(),
  // waitReady with addressFrom kvp-or-neighbor, when the address came from
  // the host's neighbour table.
  addressSource: z.literal("neighbor").optional(),
  // Generation 1 has no Secure Boot setting.
  secureBoot: z.enum(["On", "Off"]).nullable().optional(),
  secureBootTemplate: z.string().nullable().optional(),
  nestedVirtualization: z.boolean().optional(),
  automaticCheckpoints: z.boolean().optional(),
  seedPath: z.string().optional(),
});

const CheckpointSchema = z.object({
  vmName: z.string(),
  name: z.string(),
  /** Standard or Production. Production checkpoints use VSS in the guest. */
  checkpointType: z.string(),
  createdAt: z.string().nullable(),
  parentName: z.string().nullable(),
});

const VmSwitchSchema = z.object({
  name: z.string(),
  /** External / Internal / Private, resolved from the numeric SwitchType. */
  switchType: z.string(),
});

/** Drive-absolute Windows filesystem path. */
export const WindowsPath = RemoteText(240).refine(
  (path) =>
    /^[A-Za-z]:\\/.test(path) &&
    path.slice(3).split("\\").every((part) =>
      !!part && !/[\/:"<>|*?]/.test(part) && part.trim() === part &&
      !part.endsWith(".") &&
      !/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part)
    ),
  "expected a drive-absolute Windows path without traversal or device names",
);

/** Windows guest computer name. */
export const ComputerName = z.string().min(1).max(15).regex(
  /^(?!\d+$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/,
);

/** An OpenSSH public key with a matching wire-format type. */
export const SshPublicKey = z.string().max(16384).refine((key) => {
  const fields =
    /^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|ssh-rsa) ([A-Za-z0-9+/]+={0,2})(?: [A-Za-z0-9@._+:= -]+)?$/
      .exec(key);
  if (!fields || fields[0] !== key) return false;
  try {
    // The key blob opens with a big-endian uint32 length and then the key
    // type, which must match the type named in front of it. The prefix is
    // read by code point rather than compared with a literal of NULs.
    const bytes = atob(fields[2]);
    const type = fields[1];
    if (bytes.length <= 4 + type.length) return false;
    const declared = ((bytes.charCodeAt(0) << 24) |
      (bytes.charCodeAt(1) << 16) | (bytes.charCodeAt(2) << 8) |
      bytes.charCodeAt(3)) >>> 0;
    return declared === type.length && bytes.slice(4, 4 + type.length) === type;
  } catch {
    return false;
  }
}, "expected an OpenSSH public key without options");

/** Windows setup password. */
export const AdminPassword = RemoteText(127).refine(
  (value) => value.length >= 14,
  "password must contain at least 14 characters",
).meta({ sensitive: true });

const TimeZone = z.string().min(1).max(128).regex(/^[A-Za-z0-9 ()._+-]+$/);
const AuthorizedKeys = z.array(SshPublicKey).max(16).refine(
  (keys) => new Set(keys.map((key) => key.split(" ")[1])).size === keys.length,
  "authorized keys must be unique",
);
const UnattendInput = z.object({
  computerName: ComputerName,
  adminPassword: AdminPassword,
  timeZone: TimeZone.optional(),
});
const SetupCompleteInput = z.object({
  enableSsh: z.boolean().default(true),
  authorizedKeys: AuthorizedKeys,
});

const VhdxPath = WindowsPath.refine((path) => /\.vhdx$/i.test(path));
const DeleteDiskPath = WindowsPath.refine((path) => /\.a?vhdx$/i.test(path));

/** Arguments for building a generic Windows disk. */
export const BuildImageArgsSchema = z.object({
  isoPath: WindowsPath.refine((path) => /\.iso$/i.test(path)),
  edition: RemoteText(128).refine((edition) => edition.length > 0),
  outputPath: VhdxPath,
  sizeGb: z.number().int().min(32).max(2048).default(64),
  rebuild: z.boolean().default(false),
});

/** Arguments for creating a Generation 2 VM. */
export const CreateVmArgsSchema = VmNameArgs.extend({
  baseImage: VhdxPath,
  switchName: SafeName,
  cpuCount: z.number().int().min(1).max(64).default(2),
  memoryGb: z.number().int().min(1).max(256).default(4),
  diskMode: z.enum(["differencing", "copy"]).default("differencing"),
  guest: z.discriminatedUnion("os", [
    UnattendInput.merge(SetupCompleteInput).extend({
      os: z.literal("windows"),
    }),
  ]).optional(),
});

/** Hyper-V's Secure Boot templates for a Windows and for a Linux guest. */
export const SECURE_BOOT_TEMPLATES = [
  "MicrosoftWindows",
  "MicrosoftUEFICertificateAuthority",
] as const;

/**
 * Arguments for the createVm method: a bare VM and nothing else.
 *
 * Guest setup moved to provisionWindows. Writing the caller's administrator
 * password into an answer file on the guest disk left it recoverable from
 * that disk indefinitely -- deleting the file does not remove its bytes -- so
 * no method writes the caller's password into a guest file any more.
 */
export const CreateBareVmArgsSchema = CreateVmArgsSchema.omit({ guest: true })
  .extend({
    // Refused rather than silently dropped: a caller still passing guest
    // setup here would otherwise get an unconfigured VM and no error.
    guest: z.never({ error: "guest setup moved to provisionWindows" })
      .optional(),
    secureBootTemplate: z.enum(SECURE_BOOT_TEMPLATES)
      .default("MicrosoftWindows").describe(
        "Whose boot loaders Secure Boot accepts. MicrosoftWindows (default) " +
          "is for Windows; MicrosoftUEFICertificateAuthority is for Linux " +
          "distributions with a Microsoft-signed boot loader. Secure Boot " +
          "stays on with both.",
      ),
  });

/** The Windows guest that provisionWindows sets up. */
export const WindowsGuest = z.discriminatedUnion("os", [
  UnattendInput.merge(SetupCompleteInput).extend({
    os: z.literal("windows"),
  }),
])
  // Sensitive as a whole: it carries adminPassword, so the entire guest object
  // is redacted wherever Swamp records arguments, not just the nested field.
  .meta({
    sensitive: true,
    description:
      'Windows guest setup: os ("windows"), computerName (1-15 characters), ' +
      "adminPassword (sensitive, 14-127 characters; set by rotation, never " +
      "written to a guest file or passed to a cmdlet in plain text), authorizedKeys (up to 16 unique SSH public keys), " +
      'timeZone (optional, default "UTC") and enableSsh (default true). See ' +
      '"Windows guest" below.',
  });

/** Arguments for provisioning a Windows guest in one run. */
export const ProvisionWindowsArgsSchema = CreateBareVmArgsSchema.extend({
  guest: WindowsGuest,
  // Refused rather than ignored: a Windows guest has one right template.
  secureBootTemplate: z.never({
    error: "provisionWindows always uses the MicrosoftWindows template",
  }).optional(),
  timeoutSec: z.number().int().min(300).max(1800).default(1200).describe(
    "Seconds for first boot, setup, rotation and the setup-complete " +
      "check. Creating the VM and cleaning up after a failure get 300 more, " +
      "and the SSH call itself up to 10 more, so a run (and the behavior's " +
      "lock) takes up to about timeoutSec + 310 seconds; this is a time " +
      "limit on the call, not a promise about the guest.",
  ),
});

/** A Linux host name: one lower-case DNS label. */
export const LinuxHostname = z.string().min(1).max(63).regex(
  /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/,
  "expected one lower-case DNS label",
);

/** A Linux login name that cloud-init creates. Never root. */
export const LinuxUser = z.string().min(1).max(32).regex(
  /^[a-z_][a-z0-9_-]*$/,
  "expected a lower-case login name",
).refine((name) => name !== "root", "the guest user cannot be root");

/** A distribution package name, as apt and dnf spell them. */
export const LinuxPackage = z.string().min(1).max(64).regex(
  /^[a-z0-9][a-z0-9+._-]*$/,
  "expected a plain package name",
);

/**
 * The Linux guest that provisionLinux writes into the cloud-init seed. No
 * password and no free-form cloud-config: every field is checked against a
 * fixed pattern and the YAML is rendered from these fields only, so the seed
 * holds no secret and no caller text that YAML could read as structure.
 */
export const LinuxGuest = z.object({
  hostname: LinuxHostname,
  user: LinuxUser,
  authorizedKeys: AuthorizedKeys.refine(
    (keys) => keys.length >= 1,
    "at least one SSH public key is needed: the guest has no password",
  ),
  sudo: z.boolean().default(true).describe(
    "Give the user passwordless sudo. The account has no password, so sudo " +
      "without this asks for one that does not exist.",
  ),
  packages: z.array(LinuxPackage).max(16).default([]).describe(
    "Packages cloud-init installs at first boot, for example the Hyper-V " +
      "daemons that report the guest's address. Needs network in the guest.",
  ),
}).strict();

/**
 * Arguments for provisionLinux: a stopped Generation 2 VM from a Linux disk
 * image, with a cloud-init NoCloud seed disk.
 */
export const ProvisionLinuxArgsSchema = CreateVmArgsSchema.omit({
  guest: true,
}).extend({
  guest: LinuxGuest,
  diskMode: z.enum(["differencing", "copy"]).default("copy").describe(
    "copy (default) gives the VM its own system.vhdx, so delete with " +
      "deleteDisks removes it and the seed. differencing makes a child of " +
      "baseImage: delete then refuses deleteDisks (base-disk-in-chain), so " +
      "delete with disks kept, then remove system.vhdx with deleteDisk and " +
      "seed.vhdx with deleteDisk and allowBaseDisk.",
  ),
  secureBoot: z.enum(["on", "off"]).describe(
    'Required, no default. "on" keeps Secure Boot with the ' +
      "MicrosoftUEFICertificateAuthority template, for an image with a " +
      'Microsoft-signed boot loader (shim). "off" turns Secure Boot off for ' +
      "this VM only, for an unsigned boot loader or kernel. Windows guests " +
      "use provisionWindows, which never turns it off.",
  ),
  nestedVirtualization: z.boolean().default(false).describe(
    "Expose the processor's virtualization extensions to the guest, so it " +
      "can run its own VMs. Memory is static on every VM this model makes. " +
      "With this on, the VM's automatic stop action is ShutDown, because " +
      "Hyper-V cannot save the state of a VM with nested virtualization.",
  ),
});

/** The two seed files, rendered from checked fields only. */
export type LinuxSeed = { metaData: string; userData: string };

/** YAML double-quoted scalar for text that holds no quote or backslash. */
function yamlQuoted(text: string): string {
  if (/["\\]/.test(text) || hasControlChar(text)) {
    throw new Error("seed text cannot be quoted");
  }
  return `"${text}"`;
}

/**
 * Render the NoCloud seed. instanceId must be new for each VM: cloud-init
 * runs its first-boot setup once per instance ID.
 */
export function renderLinuxSeed(input: unknown, instanceId: string): LinuxSeed {
  const guest = LinuxGuest.parse(input);
  ProvisionNonce.parse(instanceId);
  const metaData = [
    `instance-id: ${yamlQuoted(`iid-${instanceId}`)}`,
    `local-hostname: ${yamlQuoted(guest.hostname)}`,
    "",
  ].join("\n");
  const lines = [
    "#cloud-config",
    `hostname: ${yamlQuoted(guest.hostname)}`,
    "preserve_hostname: false",
    "manage_etc_hosts: true",
    "ssh_pwauth: false",
    "disable_root: true",
    "users:",
    `  - name: ${yamlQuoted(guest.user)}`,
    '    shell: "/bin/bash"',
    "    lock_passwd: true",
  ];
  if (guest.sudo) lines.push('    sudo: "ALL=(ALL) NOPASSWD:ALL"');
  lines.push("    ssh_authorized_keys:");
  for (const key of guest.authorizedKeys) {
    lines.push(`      - ${yamlQuoted(key)}`);
  }
  if (guest.packages.length > 0) {
    lines.push("packages:");
    for (const pkg of guest.packages) lines.push(`  - ${yamlQuoted(pkg)}`);
  }
  lines.push("");
  return { metaData, userData: lines.join("\n") };
}

/** Arguments for a readiness probe. */
export const WaitReadyArgsSchema = VmNameArgs.extend({
  timeoutSec: z.number().int().min(30).max(1800).default(600),
  tcpPort: z.number().int().min(1).max(65535).optional(),
  addressFrom: z.enum(["kvp", "kvp-or-neighbor"]).default("kvp").describe(
    'Where the IPv4 address comes from. "kvp" (default): the guest\'s ' +
      'Hyper-V data exchange daemon only. "kvp-or-neighbor": if the guest ' +
      "reports none, the host's IPv4 neighbour (ARP) table, matched by the " +
      "VM's MAC address. The host knows a neighbour only after traffic with " +
      "it, and two different addresses for one MAC are refused.",
  ),
});

/** Arguments for a PowerShell Direct invocation. */
export const GuestExecArgsSchema = VmNameArgs.extend({
  user: z.string().min(1).max(64).regex(USERLIKE).meta({
    sensitive: true,
    description: "Guest account to run as. Marked sensitive, so Swamp " +
      "redacts it, like the host login.",
  }),
  password: AdminPassword,
  // Sensitive: a script can carry credentials, tokens or keys. Swamp redacts
  // it; Windows PowerShell logging on the host and guest can still record it.
  script: z.string().min(1).max(65536).meta({
    sensitive: true,
    description: "PowerShell to run in the guest. Marked sensitive, so Swamp " +
      "redacts it, but host and guest PowerShell logs can still record it: " +
      "keep secrets out of scripts.",
  }),
  timeoutSec: z.number().int().min(1).max(600).default(120),
  storeOutput: z.boolean().default(false).describe(
    "Store the script's bounded output in the exec record. Off by default: " +
      "guest output can carry secrets or personal data, and only the " +
      "supplied password is scrubbed from it.",
  ),
});

/** Arguments for deleting an unattached virtual disk. */
export const DeleteDiskArgsSchema = z.object({
  path: DeleteDiskPath,
  confirmPath: DeleteDiskPath,
  allowBaseDisk: z.boolean().default(false),
});

/** Require the caller to repeat the disk path exactly. */
export function assertDiskDeleteConfirmed(path: string, confirmPath: string) {
  if (path !== confirmPath) {
    throw new Error("confirmPath must exactly match path");
  }
}

/** Encode a password field in the format Windows Setup expects. */
export function encodeUnattendPassword(
  password: string,
  kind: "AdministratorPassword" | "Password",
): string {
  if (kind !== "AdministratorPassword" && kind !== "Password") {
    throw new Error("unsupported unattended password field");
  }
  return encodeCommand(password + kind);
}

/** Render an unattended Windows setup answer file. */
export function renderUnattend(input: unknown): string {
  const { computerName, adminPassword, timeZone = "UTC" } = UnattendInput.parse(
    input,
  );
  const component =
    'name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"';
  return `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component ${component}>
      <ComputerName>${computerName}</ComputerName>
      <TimeZone>${timeZone}</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component ${component}>
      <UserAccounts>
        <AdministratorPassword>
          <Value>${
    encodeUnattendPassword(adminPassword, "AdministratorPassword")
  }</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
    </component>
  </settings>
</unattend>`;
}

/** A per-run provisioning nonce: 32 lowercase hex characters. */
export const ProvisionNonce = z.string().regex(/^[0-9a-f]{32}$/);

/** Guest KVP value name that SetupComplete writes first, for the host to read. */
export const KVP_NONCE_NAME = "SwampProvisionNonce";

/** File SetupComplete writes after cleanup, holding the run's nonce. */
export const DONE_MARKER = "swamp-provision-done.txt";

/**
 * Render the first-boot guest configuration and cleanup.
 *
 * With a run nonce (provisionWindows), the script first publishes the nonce as
 * a guest KVP value. The host reads it without logging in, so no logon is
 * attempted before Windows Setup has applied the one-time password -- failed
 * logons are what lock an account out. After cleanup it writes the done
 * marker, also holding the nonce, so the host can tell this run's setup
 * finished.
 */
export function renderSetupComplete(
  input: unknown,
  run?: { nonce: string },
): string {
  const { enableSsh, authorizedKeys } = SetupCompleteInput.parse(input);
  const nonce = run === undefined ? undefined : ProvisionNonce.parse(run.nonce);
  const signal = nonce === undefined
    ? ""
    : `$kvp = 'HKLM:\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest'
if (-not (Test-Path -LiteralPath $kvp)) { New-Item -Path $kvp | Out-Null }
Set-ItemProperty -LiteralPath $kvp -Name '${KVP_NONCE_NAME}' -Value '${nonce}'
`;
  const done = nonce === undefined
    ? ""
    : `[IO.File]::WriteAllText((Join-Path $env:WINDIR 'Setup\\Scripts\\${DONE_MARKER}'), '${nonce}', (New-Object System.Text.UTF8Encoding($false)))
`;
  const ssh = enableSsh
    ? `$branch = 'preinstalled'
if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
  Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
  $branch = 'installed'
}
$dir = Join-Path $env:ProgramData 'ssh'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
$keys = Join-Path $dir 'administrators_authorized_keys'
[IO.File]::WriteAllLines($keys, [string[]]@(${
      authorizedKeys.map(psQuote).join(", ")
    }), $utf8)
# The WHOLE access list and owner, not added grants: an image may already
# have a file with other grants. Owner Administrators, inheritance off, full
# control for SYSTEM and Administrators only; then read it back.
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
function Set-AdminOnlyAcl([string]$path) {
  $acl = New-Object System.Security.AccessControl.FileSecurity
  $acl.SetOwner($admins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($system, $admins)) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')))
  }
  Set-Acl -LiteralPath $path -AclObject $acl
  $check = Get-Acl -LiteralPath $path
  $rules = @($check.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
  $sids = [string[]]@($rules | ForEach-Object { [string]$_.IdentityReference.Value })
  [Array]::Sort($sids, [StringComparer]::Ordinal)
  $allAllow = @($rules | Where-Object { -not $_.AccessControlType.Equals([System.Security.AccessControl.AccessControlType]::Allow) }).Count -eq 0
  if (-not $check.AreAccessRulesProtected -or -not $check.GetOwner([System.Security.Principal.SecurityIdentifier]).Equals($admins) -or
      -not $allAllow -or -not [string]::Equals(($sids -join ','), 'S-1-5-18,S-1-5-32-544', [StringComparison]::Ordinal)) {
    throw 'access list not as set'
  }
}
Set-AdminOnlyAcl $keys
# A known sshd_config, written whole from this fixed text: provisioning owns
# a new guest, and only a known file lets the check below stand for every
# connection. Nothing is read from the image or from sshd_config_default, so
# no directive (Include, Match, either written with '=') can slip in. The
# image's SSH customizations are dropped; add them after setup.
$config = Join-Path $dir 'sshd_config'
$known = @(
  'PasswordAuthentication no',
  'KbdInteractiveAuthentication no',
  'PubkeyAuthentication yes',
  'AuthorizedKeysFile .ssh/authorized_keys',
  'Subsystem sftp sftp-server.exe',
  'Match Group administrators',
  '       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'
)
# The whole file is replaced (removed, then written), and so is its access list.
if (Test-Path -LiteralPath $config) { Remove-Item -LiteralPath $config -Force }
[IO.File]::WriteAllText($config, ($known -join "\`r\`n") + "\`r\`n", $utf8)
Set-AdminOnlyAcl $config
# No other sshd_config source may apply: the service must start sshd.exe
# itself, with no argument (no -f file, no -o option).
$sshd = Join-Path $env:WINDIR 'System32\\OpenSSH\\sshd.exe'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'"
if ($null -eq $service) { throw 'sshd service missing' }
if (-not [string]::Equals(([string]$service.PathName).Trim().Trim('"'), $sshd, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'sshd service has arguments or another binary'
}
if (-not (Get-NetFirewallRule -Name 'Swamp-OpenSSH-Server' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'Swamp-OpenSSH-Server' -DisplayName 'OpenSSH Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 | Out-Null
}
# Check the file, restart (a running sshd keeps its old settings until then),
# then read the settings sshd actually uses for an administrator and require
# password and keyboard-interactive sign-in off. Any failure stops this
# script before the done marker, so setup does not report success.
& $sshd -t
if ($LASTEXITCODE -ne 0) { throw 'sshd configuration test failed' }
Set-Service -Name sshd -StartupType Automatic
Restart-Service -Name sshd -Force
# The connection spec applies Match blocks for an administrator; the address
# is the loopback address, built here rather than written out.
$spec = 'user=Administrator,host=localhost,addr=' + [Net.IPAddress]::Loopback.ToString()
$effective = @(& $sshd -T -C $spec)
if ($LASTEXITCODE -ne 0) { throw 'sshd effective settings unreadable' }
foreach ($want in @('passwordauthentication no', 'kbdinteractiveauthentication no')) {
  $found = $false
  foreach ($line in $effective) {
    if ([string]::Equals(([string]$line).Trim(), $want, [StringComparison]::Ordinal)) { $found = $true }
  }
  if (-not $found) { throw 'sshd still allows password sign-in' }
}
[IO.File]::WriteAllText((Join-Path $env:WINDIR 'Setup\\Scripts\\OpenSSH-provisioning.txt'), $branch, $utf8)
`
    : "";
  return `$ErrorActionPreference = 'Stop'
${signal}${ssh}Remove-Item -LiteralPath (Join-Path $env:WINDIR 'Panther\\unattend.xml') -Force
${done}Remove-Item -LiteralPath $PSCommandPath -Force
`;
}

type Ctx = {
  signal: AbortSignal;
  globalArgs: Record<string, unknown>;
  modelType: string;
  modelId: string;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  // Typed rather than `any`. This is the boundary that is supposed to
  // guarantee only validated values reach a resource, and a signature of
  // `(...a: any[]) => Promise<any>` guarantees nothing at all -- it would
  // accept the raw remote object just as happily as the parsed one.
  readResource?: (id: string) => Promise<unknown>;
  writeResource: (
    spec: string,
    id: string,
    attributes: Record<string, unknown>,
    options?: { tags?: Record<string, string> },
  ) => Promise<unknown>;
};

/**
 * The ssh argument vector, built in one place so it can be asserted by
 * property rather than by reading the call site.
 *
 * Everything ssh would otherwise take from ambient configuration is pinned
 * here, because this model's guarantees have to be its own rather than the
 * environment's -- and it carries a `delete` verb, so "connected somewhere
 * slightly different than you thought" is not a survivable failure mode.
 */
export function sshArgs(
  g: { host: string; user: string; port: number; timeoutSec: number },
  remote: string,
): string[] {
  return [
    // Everything ssh will otherwise take from ambient config is pinned
    // here, because this model's guarantees have to be its own rather than
    // the environment's. StrictHostKeyChecking=yes refuses an unknown or
    // changed host key instead of trusting it -- a Hyper-V host that has
    // been replaced underneath you is exactly the case worth failing on.
    // ControlMaster/ControlPath matter more than they look: an already-open
    // multiplexed socket makes ssh reuse that connection and skip the host
    // key policy entirely, so a strict setting here would be decorative
    // without them. ProxyCommand and PermitLocalCommand both run local
    // programs, and forwarding hands this process's agent to the remote
    // host, where a socket signs for every key it holds.
    // An ssh_config `Host` block can rewrite HostName, and canonicalisation
    // can rewrite it again -- so a host string this model validated can
    // still resolve to a different machine, which for a model with `delete`
    // in it is the whole ballgame. HostName is pinned to the validated
    // value and canonicalisation is off, so config may still supply
    // per-host settings but cannot change WHERE this connects.
    "-o",
    `HostName=${g.host}`,
    "-o",
    "CanonicalizeHostname=no",
    "-o",
    "BatchMode=yes",
    // BatchMode only suppresses PROMPTS. On its own ssh will still try
    // password and keyboard-interactive against a host that offers them,
    // and will still read default identity files. Public key only, so the
    // set of things that can authenticate is the set the caller configured.
    "-o",
    "PreferredAuthentications=publickey",
    "-o",
    "PasswordAuthentication=no",
    "-o",
    "KbdInteractiveAuthentication=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ProxyCommand=none",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "ForwardX11Trusted=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    `ConnectTimeout=${Math.min(g.timeoutSec, 10)}`,
    "-p",
    String(g.port),
    // `--` so a destination can never be read as an option, belt to the
    // regex's braces.
    "--",
    `${g.user}@${g.host}`,
    `powershell -NoProfile -NonInteractive -EncodedCommand ${remote}`,
  ];
}

/** base64 of the UTF-16LE bytes, which is what -EncodedCommand expects. */
export function encodeCommand(ps: string): string {
  const u16 = new Uint8Array(ps.length * 2);
  for (let i = 0; i < ps.length; i++) {
    const c = ps.charCodeAt(i);
    u16[i * 2] = c & 0xff;
    u16[i * 2 + 1] = c >> 8;
  }
  return btoa(String.fromCharCode(...u16));
}

/**
 * The request data fields that carry a password, directly or (unattend) inside
 * the answer file. The launcher lifts these out before any cmdlet sees the
 * request, so module logging (event 4103), which records cmdlet parameter
 * bindings, cannot capture them. A test ties this list to every field any
 * request builder fills with a secret.
 */
export const SECRET_DATA_KEYS = [
  "password",
  "adminPassword",
  "otp",
  "unattend",
] as const;

/**
 * Fixed launcher for requests whose values must travel over SSH stdin.
 *
 * The request is parsed once with .NET (JavaScriptSerializer), which is not a
 * cmdlet and so is not module-logged. The secret fields are removed from that
 * parse -- removed, not blanked, so the later Properties.Add cannot collide --
 * and only the redacted request is re-serialized and handed to
 * ConvertFrom-Json, which builds $Data exactly as before. The secrets are then
 * re-attached with PSObject.Properties.Add, a .NET call, never Add-Member,
 * whose -Value binding would be logged. Script-block logging (4104) records
 * this launcher's text, which holds no values.
 */
export const STDIN_LAUNCHER = `$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$raw = [Console]::In.ReadLine()
Add-Type -AssemblyName System.Web.Extensions
$json = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
$json.MaxJsonLength = [int]::MaxValue
$parsed = $json.DeserializeObject($raw)
$lifted = [System.Collections.Generic.Dictionary[string,object]]::new()
if ($parsed.ContainsKey('data') -and $parsed['data'] -is [System.Collections.Generic.IDictionary[string,object]]) {
  foreach ($key in @(${SECRET_DATA_KEYS.map((k) => `'${k}'`).join(", ")})) {
    if ($parsed['data'].ContainsKey($key)) {
      $lifted[$key] = $parsed['data'][$key]
      [void]$parsed['data'].Remove($key)
    }
  }
}
$request = ConvertFrom-Json -InputObject ($json.Serialize($parsed))
$Data = $request.data
foreach ($key in $lifted.Keys) {
  $Data.PSObject.Properties.Add([psnoteproperty]::new($key, $lifted[$key]))
}
& ([scriptblock]::Create($request.script))`;

type StdinRequest = { script: string; data: unknown };

/**
 * Serialize one request as a single line, without a byte order mark.
 *
 * The launcher reads one line, not to the end of input: Windows OpenSSH does
 * not always pass stdin's end to the remote PowerShell for requests of about
 * 6 KB and up, so a read to the end can wait forever. JSON.stringify escapes
 * every newline inside the request, so the only newline is the final one.
 */
export function stdinRequest(script: string, data: unknown): string {
  return JSON.stringify({ script, data }) + "\n";
}

/** Use the fixed command line for every stdin request. */
export function invocation(
  g: z.infer<typeof GlobalArgsSchema>,
  request: StdinRequest,
): { argv: string[]; stdin: string } {
  return {
    argv: sshArgs(g, encodeCommand(STDIN_LAUNCHER)),
    stdin: stdinRequest(request.script, request.data),
  };
}

/**
 * The longest remote command sent as an argument. cmd.exe's limit is 8191
 * characters for the whole line; the margin covers its own wrapping.
 */
export const MAX_ARGV_COMMAND = 8000;

/** Run a PowerShell command with optional JSON request data over SSH stdin. */
export async function runPowerShell(
  g: z.infer<typeof GlobalArgsSchema>,
  ps: string,
  signal: AbortSignal,
  input?: StdinRequest,
): Promise<string> {
  const request = input === undefined ? undefined : invocation(g, input);
  if (request === undefined) {
    // The Windows sshd hands the command to cmd.exe, which refuses anything
    // over 8191 characters with "The command line is too long." and never
    // starts PowerShell. delete with deleteDisks hit this (about 26,000
    // characters) and failed as "unclassified" without running a line. Refuse
    // here, before connecting, so a long script is moved to stdin rather than
    // discovered on a host.
    const length = sshArgs(g, encodeCommand(ps)).at(-1)!.length;
    if (length > MAX_ARGV_COMMAND) {
      throw new Error(
        `powershell command is ${length} characters, over the ` +
          `${MAX_ARGV_COMMAND} the Windows command line accepts; it must be ` +
          `sent over stdin`,
      );
    }
  }
  const timedOut = AbortSignal.timeout((g.timeoutSec + 10) * 1000);
  // swamp-quality-ignore deno-command: ssh is the only transport to the Hyper-V host; the argv comes from sshArgs (fixed options, no shell), and the program name is a literal
  const cmd = new Deno.Command("ssh", {
    args: request?.argv ?? sshArgs(g, encodeCommand(ps)),
    stdin: request ? "piped" : "null",
    stdout: "piped",
    stderr: "piped",
    signal: AbortSignal.any([signal, timedOut]),
  });

  // Read both streams with a hard byte cap instead of buffering to
  // completion. `.output()` accumulates whatever the far end sends, so a host
  // that is broken or hostile can exhaust this process's memory long before
  // the timeout has anything to say about it -- the timeout bounds how long
  // it runs, not how much it can hand over in that time.
  //
  // The child is killed at the point of overflow rather than after both
  // streams settle. Waiting for stderr to end cannot work when the process is
  // still producing: stderr does not reach EOF until the child exits, and the
  // child is exactly what is not exiting.
  const child = cmd.spawn();
  let killed = false;
  const kill = () => {
    if (killed) return;
    killed = true;
    try {
      child.kill("SIGKILL");
    } catch { /* already gone */ }
  };
  const writeInput = request
    ? new Blob([request.stdin]).stream().pipeTo(child.stdin).then(
      () => true,
      () => false,
    )
    : Promise.resolve(true);
  // Settle all four before judging any. With Promise.all, a stream read that
  // our own abort broke could reject first and be reported as a transport
  // failure, skipping the cancellation and timeout classification below.
  const [stdoutRes, stderrRes, statusRes, inputRes] = await Promise.allSettled([
    readCapped(child.stdout, kill, () => killed),
    readCapped(child.stderr, kill, () => killed),
    child.status,
    writeInput,
  ]);

  if (killed) {
    throw new Error(
      `powershell over ssh produced more than ${MAX_OUTPUT_BYTES} bytes and ` +
        `was terminated`,
    );
  }
  // Distinguish OUR abort from THEIR failure. Both arrive as a non-zero child
  // status, and reporting a caller cancellation or a local timeout as
  // "powershell over ssh failed" sends whoever is debugging to the wrong
  // machine entirely.
  //
  // But only when the command did NOT finish. Promise.all above resolves only
  // once child.status has, so by the time control reaches here the process has
  // already exited -- possibly cleanly, with a complete and valid response
  // sitting in stdoutRaw. A cancellation that fires in that same window says
  // nothing about the remote work, which demonstrably completed. Claiming
  // "cancelled before the remote command completed" would then be specifically
  // false, and for a mutation it would throw away the proof that it succeeded.
  //
  // A failed stream read or a failed wait also means the response is not
  // whole, and a failed stdin write means the host never got the whole
  // request, so our abort is checked for those too before any is reported.
  const status = statusRes.status === "fulfilled" ? statusRes.value : null;
  const readFailed = stdoutRes.status === "rejected" ||
    stderrRes.status === "rejected";
  const inputWritten = inputRes.status === "fulfilled" && inputRes.value;
  if (
    readFailed || !inputWritten || status === null || status.code !== 0
  ) {
    if (signal.aborted) {
      throw new Error("cancelled before the remote command completed");
    }
    if (timedOut.aborted) {
      throw new Error(
        `timed out locally after ${g.timeoutSec + 10}s waiting for the host`,
      );
    }
  }
  // Neither abort caused it: report the genuine failure. readCapped's errors
  // name only the error type; a failed wait is reported without its reason.
  if (stdoutRes.status === "rejected") throw stdoutRes.reason;
  if (stderrRes.status === "rejected") throw stderrRes.reason;
  if (status === null) throw new Error("waiting for ssh to exit failed");
  const stdoutRaw = stdoutRes.value;
  const stderrRaw = stderrRes.value;
  const stdout = new TextDecoder().decode(stdoutRaw).trim();
  if (status.code !== 0) {
    throw new Error(
      `powershell over ssh failed (exit ${status.code}): ${
        classifyRemote(new TextDecoder().decode(stderrRaw))
      }`,
    );
  }
  if (!inputWritten) {
    throw new Error("could not write the complete PowerShell request");
  }
  return stdout;
}

/** Nothing this model asks for is remotely this large. */
export const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;

/**
 * Drain a stream up to the cap, calling `onOverflow` the moment it is passed.
 * Returns what was read so far so a caller can still classify a failure.
 */
async function readCapped(
  stream: ReadableStream<Uint8Array>,
  onOverflow: () => void,
  overflowed: () => boolean,
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  const reader = stream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_OUTPUT_BYTES) {
        onOverflow();
        break;
      }
      chunks.push(value);
    }
  } catch (e) {
    // Swallow ONLY the error our own kill caused. Catching everything meant a
    // genuine pipe failure -- a broken transport, a truncated read -- ended
    // the loop quietly and handed back whatever had arrived so far, which the
    // caller then treated as a complete response. For a method that proves a
    // deletion by reading a response, a partial read accepted as whole is the
    // worst available outcome.
    if (!overflowed()) {
      throw new Error(
        `reading the remote response failed: ${
          e instanceof Error ? e.name : "unknown error"
        }`,
      );
    }
  } finally {
    try {
      reader.releaseLock();
    } catch { /* already released */ }
  }
  const out = new Uint8Array(total > MAX_OUTPUT_BYTES ? 0 : total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** The fixed verdicts the delete script can refuse with. */
export const DELETE_REFUSALS = [
  "vm-not-unique",
  "vm-running-unconfirmed",
  "power-off-failed",
  "disk-chain-too-deep",
  "disk-chain-unreadable",
  "disk-chain-cyclic",
  "base-disk-in-chain",
  "shared-disk",
  "disk-attached-twice",
  "disk-identity-unreadable",
  "disk-path-case-sensitive",
  "case-sensitivity-unreadable",
  "pre-check-failed",
  "remove-vm-failed",
] as const;

/**
 * Turn remote stderr into one of a fixed set of verdicts, and let nothing
 * else out.
 *
 * The matching reads the full text; only the verdict escapes. That split is
 * the whole point: stderr from a Windows host routinely carries the hostname,
 * an account name, a filesystem path, a VM name, or whatever a failing cmdlet
 * decided to print, and this text was previously copied verbatim into thrown
 * errors -- which are written into resources AND logs, so one unlucky failure
 * publishes infrastructure detail into the datastore permanently.
 *
 * An unrecognised failure returns "unclassified" rather than a sample of the
 * text. Losing detail on rare failures is the price; the alternative leaks by
 * default and is only safe by luck.
 */
export function classifyRemote(stderr: string): string {
  const stage = stderr.match(
    /win-image-stage:(mount-iso|resolve-media|select-edition|prepare-output|create-vhd|mount-vhd|partition-vhd|apply-image|install-boot-files|record-image)\b/,
  );
  if (stage) return "win-image-" + stage[1];
  // Every refusal in the delete script names its guard with this marker, so
  // the operator learns which check fired. The alternation is the fixed list
  // DELETE_REFUSALS; nothing else from the text is returned.
  const refusal = stderr.match(
    new RegExp(`hyperv-delete:(${DELETE_REFUSALS.join("|")})\\b`),
  );
  if (refusal) return refusal[1];
  // The update and restart scripts name their guards the same way.
  const update = stderr.match(
    new RegExp(`hyperv-updates:(${UPDATE_REFUSALS.join("|")})\\b`),
  );
  if (update) return update[1];
  const patterns: [RegExp, string][] = [
    [/base disk refused/i, "base-disk-refused"],
    [/command line is too long/i, "command-line-too-long"],
    [/disk is missing/i, "disk-missing"],
    [/disk remains present/i, "disk-remains-present"],
    [/disk chain too deep/i, "disk-chain-too-deep"],
    [/disk chain is cyclic/i, "disk-chain-cyclic"],
    [/disk chain unreadable/i, "disk-chain-unreadable"],
    [/VM already exists/i, "vm-already-exists"],
    [/disk is attached|image is attached/i, "disk-attached"],
    [/file identity unreadable/i, "disk-identity-unreadable"],
    [/path is under a case-sensitive folder/i, "path-case-sensitive"],
    [/case sensitivity unreadable/i, "case-sensitivity-unreadable"],
    [
      /host key verification failed|remote host identification/i,
      "host-key-refused",
    ],
    [
      /permission denied|access denied|authentication failed/i,
      "permission-denied",
    ],
    [
      /connection (refused|closed|timed out)|no route to host|network is unreachable/i,
      "connection-failed",
    ],
    [
      /could not resolve|name or service not known|nodename nor servname/i,
      "host-unresolved",
    ],
    [
      /is not recognized as|commandnotfound|term '.*' is not recognized/i,
      "powershell-or-cmdlet-missing",
    ],
    [
      /not authorized|requires elevation|access is denied/i,
      "insufficient-privilege",
    ],
  ];
  for (const [re, code] of patterns) if (re.test(stderr)) return code;
  return stderr.trim() ? "unclassified" : "no-stderr";
}

/** Parse JSON that may be a single object, an array, or empty. */
export function asArray(raw: string): Record<string, unknown>[] {
  if (!raw) return [];
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    // Deliberately no sample of `raw`. Malformed stdout is still remote
    // output and can carry the same infrastructure detail stderr does; the
    // byte count is enough to tell "empty" from "something came back wrong".
    throw new Error(
      `expected JSON from PowerShell, got ${raw.length} byte(s) that did not parse`,
    );
  }
  if (v === null) return [];
  // Narrowed, not asserted. A cast here would let a JSON array of numbers or
  // strings through as if it were a list of records, and every field read
  // downstream would then be undefined rather than an error.
  const rows = Array.isArray(v) ? v : [v];
  return rows.map((row, i) => {
    if (typeof row !== "object" || row === null || Array.isArray(row)) {
      throw new Error(
        `expected a JSON object at position ${i}, got ${
          row === null ? "null" : Array.isArray(row) ? "an array" : typeof row
        }`,
      );
    }
    return row as Record<string, unknown>;
  });
}

/**
 * Collapse an untrusted remote name into something safe to put in a resource
 * ID, and say how much was lost.
 *
 * VM, checkpoint, and switch names come from the host and are chosen by
 * whoever runs it. They can hold spaces, slashes, unicode, or nothing at all.
 * A raw name in an ID is two problems: characters a datastore may not accept,
 * and -- worse -- ambiguity, because `a-b` and `a` + `b` collapse to the same
 * string once you join with a dash.
 */
export function slugPart(raw: string): string {
  return raw
    // NFC first, for the READABLE part only: "café" with a combining accent
    // and with a precomposed one read the same, so they slug the same. The
    // digest (frameParts) keeps the raw forms apart, because Windows treats
    // them as two different names.
    .normalize("NFC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "unnamed";
}

/**
 * The separator between ID parts. Two dashes is unambiguous because
 * `slugPart` collapses every run of non-alphanumerics to a SINGLE dash, so a
 * doubled dash cannot occur inside a part and can only ever be the join.
 */
export const PART_SEP = "--";

/**
 * Build a resource ID that is scoped, collision-free, and readable.
 *
 * Three properties, each load-bearing. It is SCOPED by the CONFIGURED target
 * -- the address and port this model was pointed at -- so the same VM name on
 * two Hyper-V hosts does not overwrite one record with the other. Scoping by
 * the name the host REPORTS was the first attempt and is not sound: two
 * machines can answer to the same hostname (a rebuild, a clone, a naming
 * collision across sites), and then their VMs share IDs and silently
 * overwrite each other. The configured address is the thing the operator
 * actually distinguished when they wrote the model down. It is COLLISION-FREE because
 * the trailing digest is taken over the original parts with a delimiter that
 * cannot appear in them, so two different names cannot produce one ID even
 * after slugging flattens them. And it stays READABLE, because the slugs are
 * kept in front of the digest.
 */
export async function resourceId(
  target: string,
  kind: string,
  ...parts: string[]
): Promise<string> {
  const scoped = [target, ...parts];
  return [kind, ...scoped.map(slugPart)].join(PART_SEP) + "-" +
    await sha256Hex(frameParts(scoped));
}

/**
 * Frame parts so no input can forge a boundary, without using a byte that
 * inputs might contain.
 *
 * The first attempt joined with NUL, which is unambiguous only while every
 * part is guaranteed NUL-free. Caller-supplied names are, because `SafeName`
 * refuses control characters -- but names DISCOVERED on the host arrive from
 * PowerShell and were never held to that rule, so the guarantee did not
 * actually cover the inputs it needed to. Length-prefixing removes the
 * question: `["ab","c"]` frames as `2:ab1:c`, `["a","bc"]` as `1:a2:bc`, and
 * no choice of contents makes those collide, because the lengths are read
 * before the content rather than inferred from a delimiter inside it.
 *
 * It also takes a control character out of the published source, which the
 * identifier scan and any reader are entitled to be suspicious of.
 */
/**
 * Find the checkpoints a name would select ON THE HOST.
 *
 * PowerShell's `-Name` is CASE-INSENSITIVE. Comparing with `===` in
 * JavaScript therefore asked a different question from the one the host would
 * answer: a VM already holding "Nightly" passed a uniqueness precheck for
 * "nightly", and the subsequent Checkpoint-VM or Remove-VMSnapshot acted on
 * whichever one it matched. Ask the question the host will ask.
 */
/**
 * A name folded as the host's Test-SameName compares it: .NET's ordinal
 * ignore-case uppercases one UTF-16 code unit at a time. A unit whose
 * uppercase is more than one unit (U+00DF) is kept as it is, as .NET keeps
 * it. JavaScript's toLowerCase is not this rule: it maps U+0130 to two units,
 * so it called names equal that the host keeps apart.
 */
export function foldName(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const u = s[i].toUpperCase();
    out += u.length === 1 ? u : s[i];
  }
  return out;
}

/** Two names are one name by the host's rule (Test-SameName). */
export function sameName(a: string, b: string): boolean {
  return foldName(a) === foldName(b);
}

export function matchCheckpoints<T extends { Name: string }>(
  rows: T[],
  name: string,
): T[] {
  return rows.filter((c) => sameName(c.Name, name));
}

/**
 * Fold a Windows path's case for identity, one UTF-16 code unit at a time.
 * Windows compares names by uppercasing each code unit, so C:\X and c:\x are
 * one file. A whole-string toLowerCase is not the same rule: it turns U+0130
 * into two code units (i + U+0307), so two different files shared one ID. A
 * unit is folded only when its lowercase is one unit with the same uppercase;
 * otherwise it is kept. Two paths fold alike only if each unit has the same
 * uppercase, as Windows decides, and every ordinary path folds as before.
 */
export function foldWindowsPath(p: string): string {
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    const l = c.toLowerCase();
    out += l.length === 1 && l.toUpperCase() === c.toUpperCase() ? l : c;
  }
  return out;
}

export function frameParts(parts: string[]): string {
  // The raw code units, NOT normalised. Windows keeps "café" with a
  // precomposed é and "café" with e + U+0301 as two different files (and two
  // different VM names), so normalising here gave two real objects one ID
  // and one record overwrote the other. Only the readable slug is normalised;
  // the digest keeps them apart. Well-formed text is required: UTF-8 maps
  // every lone surrogate to one replacement character, which would merge
  // distinct parts again. (SafeName and RemoteText already refuse them.)
  return parts.map((p) => {
    if (!p.isWellFormed()) {
      throw new Error("a resource ID part is not well-formed text");
    }
    return `${p.length}:${p}`;
  }).join("");
}

/**
 * The stable identity of the connection this model was pointed at: user, host
 * and port.
 *
 * Host and port because two Hyper-V endpoints can live behind one address.
 * The USER because two accounts on one host do not see the same thing --
 * Hyper-V shows an unprivileged account a subset -- so two configurations
 * differing only by account expose different inventories and must not
 * overwrite each other's records.
 */
export function targetKey(
  g: { host: string; user: string; port: number },
): string {
  return `${g.user}@${g.host}:${g.port}`;
}

/** Hex SHA-256 via Web Crypto, so no dependency is added for one hash. */
export async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * The shapes PowerShell is expected to return, declared rather than assumed.
 *
 * These were previously read by casting -- `String(row.Name ?? "")`,
 * `num(row.MemoryCapacity) ?? 0` -- which cannot fail. A cmdlet that returned
 * nothing for a field produced an empty string or a zero, and a partially
 * collected host was then written down as a complete one. A host with 0 GB of
 * memory and a VM with an empty name are not plausible readings of reality;
 * they are the shape of a silent collection failure, and the schemas make
 * that failure loud.
 *
 * Unknown keys are refused too: every row is closed. The scripts select
 * exactly the columns these schemas declare (and project a TimeSpan to its
 * one used field), so a platform update that adds properties to the
 * underlying objects does not reach the reply; a reply that carries an
 * unexpected key is a broken or tampered response, and fails loudly.
 */
export const PsVmHostRow = z.object({
  Name: SafeName,
  // Positive, not merely non-negative. The comment above claimed a host with
  // zero memory is not a plausible reading of reality; the schema accepted it
  // anyway, which is the gap between saying a thing and enforcing it. A
  // hypervisor with no processors or no memory is a failed query.
  LogicalProcessorCount: z.number().int().positive().max(4096),
  MemoryCapacity: Measure(1, 1.2e15),
  VirtualMachinePath: RemoteText(4096).min(1),
  FreeMemoryBytes: Measure(0, 1.2e15),
  // Null when VirtualMachinePath is not on a drive letter (a UNC path).
  VmVolumeFreeBytes: Measure(0, 1.2e17).nullable(),
}).strict();

export const PsVmRow = z.object({
  // Remote names feed resource IDs, so they are held to the same rule as
  // caller-supplied ones. A host that reports a VM named with a control
  // character is either broken or hostile, and either way its name should not
  // reach an identifier.
  Name: SafeName,
  // The VM's GUID, as Guid.ToString() writes it.
  Id: z.string().regex(
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  ),
  DiskPaths: z.array(RemoteText(4096).min(1)).max(256),
  State: RemoteText(64).min(1),
  Status: RemoteText(256),
  // Hyper-V has exactly two generations. Anything else is not a VM record.
  Generation: z.union([z.literal(1), z.literal(2)]),
  NestedVirtualization: z.boolean(),
  SecureBoot: z.enum(["On", "Off"]).nullable(),
  ProcessorCount: z.number().int().positive().max(4096),
  MemoryAssigned: Measure(0, 1.2e15),
  // A .NET TimeSpan, serialised as an OBJECT carrying TotalSeconds -- not a
  // number and not a string. Typed, rather than left unknown and narrowed by
  // hand at the read, which is where a wrong assumption used to survive.
  // Required. `optional()` let a response that omitted uptime entirely read
  // as "uptime unknown" rather than "this response is incomplete", which is
  // the same class of lie as a zeroed memory capacity.
  Uptime: z.object({ TotalSeconds: Measure(0, 3.2e9) }).strict().nullable(),
}).strict().refine((v) => (v.Generation === 1) === (v.SecureBoot === null), {
  message: "Secure Boot must be null only for Generation 1",
});

export const PsSwitchRow = z.object({
  Name: SafeName,
  // The raw enum number. Kept numeric on purpose: SWITCH_TYPES maps it, and a
  // test asserts that map covers the enum rather than spot-checking it.
  // Only the enum Hyper-V defines. Accepting any integer and inventing
  // `Type${n}` for the rest stored malformed data under a plausible-looking
  // label instead of rejecting it.
  SwitchType: z.number().int().refine((v) => v in SWITCH_TYPES, {
    message: "SwitchType must be a known Hyper-V switch type",
  }),
}).strict();

/**
 * The discover response as a whole.
 *
 * `vms` and `switches` are REQUIRED. They were previously read as
 * `top.vms ?? []`, which turned a response that omitted the field entirely --
 * a truncated pipeline, a cmdlet that errored past $ErrorActionPreference --
 * into the confident claim that the host runs no virtual machines. An empty
 * array still means empty; a missing one now means broken.
 */
export const DiscoverEnvelope = z.object({
  host: PsVmHostRow,
  // Bounded. The only previous limit was the 4 MiB transcript cap, and a
  // minimal valid VM object is about 100 bytes -- so one response could carry
  // tens of thousands of individually-clean records, each one an awaited
  // write with its own resource ID. Every record valid, the aggregate a
  // datastore flood. A host with more than 2048 VMs or 512 switches is not
  // one this model should be quietly writing down.
  vms: z.array(PsVmRow).max(2048),
  switches: z.array(PsSwitchRow).max(512),
}).strict();

/** The state probe. `state` must be present; only its VALUE may be null. */
/**
 * The disk-deletion envelope, and it is REQUIRED rather than defaulted.
 *
 * The proof used to be read as `top?.results ?? []`, which meant a truncated
 * or malformed response produced an empty result list, counted zero failures,
 * and logged that every disk had been removed. A deletion whose evidence went
 * missing is not a deletion that succeeded. `diskCount` is carried alongside
 * so the count can be reconciled: a host that reported four disks and
 * returned three results has not accounted for the fourth.
 */
export const DiskDeleteEnvelope = z.object({
  diskCount: z.number().int().nonnegative(),
  results: z.array(
    z.object({
      index: z.number().int().nonnegative(),
      removed: z.boolean(),
    }).strict(),
  ),
}).strict();

/**
 * The states Hyper-V reports. Remote strings are interpolated into logs and
 * errors, so the set they can come from is closed rather than "whatever the
 * host said" -- an unrecognised value is rendered as a fixed token instead of
 * echoed. This governs messages, tags and the state that discover stores.
 */
export const KNOWN_VM_STATES = new Set([
  "Other",
  "Running",
  "Off",
  "Stopping",
  "Saved",
  "Paused",
  "Starting",
  "Reset",
  "Saving",
  "Pausing",
  "Resuming",
  "FastSaved",
  "FastSaving",
  "ForceShutdown",
  "ForceReboot",
  "Hibernated",
  "ComponentServicing",
  "RunningCritical",
  "OffCritical",
  "StoppingCritical",
  "SavedCritical",
  "PausedCritical",
  "StartingCritical",
  "ResetCritical",
  "SavingCritical",
  "PausingCritical",
  "ResumingCritical",
  "FastSavedCritical",
  "FastSavingCritical",
]);

/** Render a state for a human without letting the host choose the text. */
export function safeState(v: string | null): string {
  if (v === null) return "absent";
  return KNOWN_VM_STATES.has(v) ? v : "unrecognised-state";
}

export const PsStateRow = z.object({
  state: RemoteText(64).min(1).nullable(),
}).strict();

/**
 * ISO-8601 as PowerShell emits it, anchored so a prefix cannot pass -- and
 * with the zone REQUIRED.
 *
 * It was optional, and `new Date("2026-01-01T23:30:00")` parses a zone-less
 * string as the executing process's LOCAL time. The stored `createdAt` then
 * silently depended on where the sweep happened to run and whether it was
 * daylight saving, while reading like authoritative UTC to anyone looking at
 * the datastore. A five-hour shift that rolls the calendar day is not a
 * rounding difference.
 */
export const ISO_DATE =
  /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/;

/**
 * True only for an ISO_DATE string that names a real instant: month 1-12, a
 * day that exists in that month, hour 0-23, minute and second 0-59, and a
 * zone offset of at most 14:00. The regex alone accepts 2026-13-45T99:99:99Z.
 */
export function isRealInstant(v: string): boolean {
  const m =
    /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):?(\d{2}))$/
      .exec(v);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  const days = new Date(Date.UTC(y, mo, 0)).getUTCDate();
  if (mo < 1 || mo > 12 || d < 1 || d > days) return false;
  if (h > 23 || mi > 59 || s > 59) return false;
  if (m[7] !== undefined) {
    const oh = Number(m[7]);
    const om = Number(m[8]);
    if (om > 59 || oh > 14 || (oh === 14 && om > 0)) return false;
  }
  return Number.isFinite(Date.parse(v.replace(" ", "T")));
}

/** A host or caller date: ISO-8601 with a zone, and a real instant. */
export const RealInstant = z.string().regex(ISO_DATE).refine(isRealInstant, {
  message: "not a real date and time",
});

export const PsCheckpointRow = z.object({
  VMName: SafeName,
  Name: SafeName,
  CheckpointType: RemoteText(64),
  // Only the two forms PowerShell actually produces. Accepting any string and
  // letting dotNetDate return null for the rest meant a malformed timestamp
  // was written as "no creation time" -- a broken response wearing the shape
  // of missing data.
  // Shape AND value. `2026-13-45T99:99:99Z` matches the pattern and is not a
  // date; letting it through meant dotNetDate returned null and the record
  // said "no creation time" for a response that was actually malformed.
  CreationTime: z.string().refine((v) => {
    const iso = dotNetDate(v);
    if (iso === null) return false;
    // `/Date(8640000000000000)/` is a real instant -- the maximum JS can
    // represent -- and decodes to the year 275760. Real is not the same as
    // plausible for a checkpoint on a running hypervisor.
    const y = Number(iso.slice(0, 4));
    return y >= 2000 && y <= 2200;
  }, {
    message:
      "CreationTime must be a .NET /Date(ms)/ or ISO-8601 value that names a " +
      "real instant",
  }),
  // Required, nullable. A root checkpoint genuinely has no parent; a
  // response that omits the field has not told us either way.
  ParentSnapshotName: SafeName.nullable(),
}).strict();

/**
 * The checkpoint response. `checkpoints` is required for the same reason
 * `vms` is: removal and restore return this list as their proof, so a
 * response missing the field must not read as "none, therefore verified".
 */
export const CheckpointEnvelope = z.object({
  checkpoints: z.array(PsCheckpointRow).max(1024),
}).strict();

/**
 * Take the single top-level object a call is supposed to return.
 *
 * `asArray(raw)[0]` accepted an array of any length and silently used the
 * first element, so a response carrying extra objects -- a stray Write-Output,
 * a cmdlet that emitted more than intended -- was treated as valid and the
 * remainder discarded unseen. One envelope means one.
 */
export function oneEnvelope(
  raw: string,
  what: string,
): Record<string, unknown> {
  const rows = asArray(raw);
  if (rows.length !== 1) {
    throw new Error(
      `${what}: expected exactly one top-level object from the host, got ${rows.length}`,
    );
  }
  return rows[0];
}

/**
 * Parse one PowerShell row, and fail with the field path rather than the
 * value. A zod message would otherwise quote the offending input straight
 * into an error that gets written to a resource and a log.
 */
export function parseRow<T>(
  schema: z.ZodType<T>,
  row: unknown,
  what: string,
): T {
  const r = schema.safeParse(row);
  if (r.success) return r.data;
  const where = r.error.issues
    .map((i) => `${i.path.join(".") || "<root>"}: ${i.code}`)
    .join("; ");
  throw new Error(
    `${what} from the host did not match the expected shape (${where})`,
  );
}

/**
 * Virtual switch types, keyed by the number `Get-VMSwitch` actually returns.
 * Exported so the tests can assert the map covers the enum rather than
 * checking a couple of values by hand and missing one when Microsoft adds it.
 */
export const SWITCH_TYPES: Record<number, string> = {
  0: "Private",
  1: "Internal",
  2: "External",
};

/**
 * Narrow an unknown to a finite number, or null. PowerShell's JSON puts
 * nulls, strings, and occasionally NaN where a count belongs, and every one of
 * those coerces to something plausible if you let it. Null here means "not
 * measured", which the schemas distinguish from zero.
 */
export function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/**
 * Refuse, before any write, when two objects of one kind have the same
 * identity (the exact parts their resource ID is built from). Hyper-V allows
 * two VMs, switches or checkpoints with one name; both would get one ID, and
 * the second write would silently replace the first. The error gives the
 * kind and counts only: names are host data.
 */
export function assertUniqueIdentities(kind: string, ids: string[][]): void {
  const seen = new Map<string, number>();
  for (const id of ids) {
    const k = frameParts(id);
    seen.set(k, (seen.get(k) ?? 0) + 1);
  }
  const shared = [...seen.values()].filter((n) => n > 1);
  if (shared.length) {
    const objects = shared.reduce((a, b) => a + b, 0);
    throw new Error(
      `${objects} ${kind}(s) share a name with another ${kind} ` +
        `(${shared.length} name(s) used more than once), so they would get ` +
        `one record. Nothing was written. Rename one of each so every ` +
        `${kind} has its own name.`,
    );
  }
}

const GpuIdentity = RemoteText(2048).refine((v) => v.trim().length > 0);
// Hyper-V can report UInt64 values above Number.MAX_SAFE_INTEGER.
const GpuTotal = z.string().regex(/^(0|[1-9][0-9]{0,19})$/)
  .refine((v) => v.length < 20 || v <= "18446744073709551615").nullable();
const GpuDevice = z.object({
  InstanceId: GpuIdentity,
  LocationPath: GpuIdentity,
}).strict();

export const GpuEnvelope = z.object({
  partitionable: z.array(
    z.object({
      Name: GpuIdentity,
      PartitionCount: z.number().int().nonnegative(),
      ValidPartitionCounts: z.array(z.number().int().positive()).max(512),
      TotalVRAM: GpuTotal,
      TotalEncode: GpuTotal,
      TotalDecode: GpuTotal,
      TotalCompute: GpuTotal,
    }).strict(),
  ).max(512),
  hostDevices: z.array(GpuDevice).max(512),
  adapters: z.array(
    z.object({
      VMName: SafeName,
      Id: GpuIdentity,
      InstancePath: GpuIdentity.nullable(),
    }).strict(),
  ).max(2048),
  vmDevices: z.array(GpuDevice.extend({ VMName: SafeName })).max(2048),
}).strict();

async function gpuState(_args: unknown, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, GPU_STATE_PS, ctx.signal);
  const snapshot = parseRow(
    GpuEnvelope,
    oneEnvelope(raw, "gpuState"),
    "gpuState envelope",
  );
  const { partitionable, hostDevices, adapters, vmDevices } = snapshot;
  assertUniqueIdentities("GPU", partitionable.map((v) => [v.Name]));
  assertUniqueIdentities(
    "partition adapter",
    adapters.map((v) => [v.VMName, v.Id]),
  );
  assertUniqueIdentities(
    "DDA device",
    [...hostDevices, ...vmDevices].map((v) => [v.LocationPath]),
  );
  const handle = await ctx.writeResource(
    "gpu",
    await resourceId(targetKey(g), "gpu"),
    snapshot,
  );
  ctx.logger.info(
    `hyper-v: ${partitionable.length} partitionable GPU(s), ${hostDevices.length} host device(s), ` +
      `${adapters.length} partition adapter(s), ${vmDevices.length} VM device(s)`,
  );
  return [handle];
}

async function discover(_args: unknown, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const handles = [];

  // One round trip for all three collections. Each is wrapped in @() so a
  // single result still arrives as an array.
  const ps = `
$ErrorActionPreference='Stop'
# Progress records are written to stderr as CLIXML. Harmless on success, but
# it buries any real error message, so silence it rather than parse around it.
$ProgressPreference='SilentlyContinue'
$vmHost = Get-VMHost
# Free memory in bytes (the OS reports KiB). Free space of the volume that
# holds VirtualMachinePath: Get-Volume -FilePath follows a volume mounted in
# a folder, which the drive root does not. Local drive-letter paths only: a
# UNC path has no local volume to read, so it reports null, not a guess.
$freeKiB = [uint64](Get-CimInstance -ClassName Win32_OperatingSystem).FreePhysicalMemory
$vmFree = $null
if ([regex]::IsMatch([string]$vmHost.VirtualMachinePath, '^[A-Za-z]:\\\\')) {
  $vmVolume = @(Get-Volume -FilePath ([string]$vmHost.VirtualMachinePath))
  if ($vmVolume.Count -ne 1) { throw 'expected exactly one volume for the VM path' }
  # [uint64]$null is 0: a missing reading must fail, not read as a full volume.
  if ($null -eq $vmVolume[0].SizeRemaining) { throw 'VM volume free space unreadable' }
  $vmFree = [uint64]$vmVolume[0].SizeRemaining
}
$h = [pscustomobject]@{
  Name=$vmHost.Name; LogicalProcessorCount=$vmHost.LogicalProcessorCount
  MemoryCapacity=$vmHost.MemoryCapacity; VirtualMachinePath=$vmHost.VirtualMachinePath
  FreeMemoryBytes=$freeKiB * 1024; VmVolumeFreeBytes=$vmFree
}
# State is an enum and serialises as its NUMBER, not its name -- a VM that is
# off arrives as 3. Resolve it PowerShell-side with ToString() rather than
# keeping an enum table here that drifts the moment Microsoft adds a state.
# Uptime is a TimeSpan, which serialises with a dozen fields; send only the
# one the strict schema takes.
$vms = @(foreach ($vm in @(Get-VM)) {
  $cpu = Get-VMProcessor -VM $vm
  $boot = if ($vm.Generation -eq 2) { (Get-VMFirmware -VM $vm).SecureBoot.ToString() } else { $null }
  # The files the drives are attached to now. A pass-through disk has no
  # path and is left out; on a checkpointed VM these are the .avhdx files.
  $disks = @(foreach ($drive in @(Get-VMHardDiskDrive -VM $vm)) { if ($drive.Path) { [string]$drive.Path } })
  [pscustomobject]@{
    Name=$vm.Name; Id=$vm.Id.ToString(); DiskPaths=$disks
    Status=$vm.Status; Generation=$vm.Generation
    ProcessorCount=$vm.ProcessorCount; MemoryAssigned=$vm.MemoryAssigned
    NestedVirtualization=$cpu.ExposeVirtualizationExtensions; SecureBoot=$boot
    State=$vm.State.ToString()
    Uptime=if ($null -ne $vm.Uptime) { [pscustomobject]@{ TotalSeconds=$vm.Uptime.TotalSeconds } } else { $null }
  }
})
$sw = @(Get-VMSwitch | Select-Object Name,SwitchType)
[pscustomobject]@{ host=$h; vms=$vms; switches=$sw } | ConvertTo-Json -Depth 5 -Compress
`.trim();

  const raw = await runPowerShell(g, ps, ctx.signal);
  const top = parseRow(
    DiscoverEnvelope,
    oneEnvelope(raw, "discover"),
    "discover envelope",
  );

  // Parsed, not cast. A field the host failed to return is an error here
  // rather than an empty string or a zero written down as fact -- and the
  // envelope above requires `vms` and `switches` to be PRESENT, so a response
  // that omits them fails instead of reading as "zero found".
  const hostRec = top.host;
  const vms = top.vms;
  const switches = top.switches;
  // Before the first write: a sweep never keeps one of two same-named
  // objects and drops the other.
  assertUniqueIdentities("VM", vms.map((v) => [v.Name]));
  assertUniqueIdentities("virtual switch", switches.map((sw) => [sw.Name]));

  handles.push(
    await ctx.writeResource(
      "vmHost",
      await resourceId(targetKey(g), "vmhost", hostRec.Name),
      {
        name: hostRec.Name,
        logicalProcessorCount: hostRec.LogicalProcessorCount,
        memoryCapacityBytes: hostRec.MemoryCapacity,
        freeMemoryBytes: hostRec.FreeMemoryBytes,
        virtualMachinePath: hostRec.VirtualMachinePath,
        vmVolumeFreeBytes: hostRec.VmVolumeFreeBytes,
        vmCount: vms.length,
        switchCount: switches.length,
      },
      { tags: { vmCount: String(vms.length) } },
    ),
  );

  for (const v of vms) {
    // Uptime arrives as a .NET TimeSpan, serialised as an object with
    // TotalSeconds -- not a number, and not a string.
    const up = v.Uptime;
    handles.push(
      await ctx.writeResource(
        "vm",
        await resourceId(targetKey(g), "vm", v.Name),
        {
          name: v.Name,
          id: v.Id,
          diskPaths: v.DiskPaths,
          // One odd VM must not hide the rest of the inventory, so a state
          // Hyper-V does not define is stored as "unrecognised-state".
          state: safeState(v.State),
          status: v.Status,
          generation: v.Generation,
          cpuCount: v.ProcessorCount,
          nestedVirtualization: v.NestedVirtualization,
          secureBoot: v.SecureBoot,
          memoryAssignedBytes: v.MemoryAssigned,
          uptimeSeconds: up ? up.TotalSeconds : null,
        },
        // The tag gets the same screened form. A tag is a queryable index, and
        // RemoteText does not carry SafeName's wildcard refusal, so a state of
        // "*" or one full of glob metacharacters would otherwise land in it.
        { tags: { state: safeState(v.State) } },
      ),
    );
  }

  for (const sw of switches) {
    handles.push(
      await ctx.writeResource(
        "vmSwitch",
        await resourceId(targetKey(g), "vmswitch", sw.Name),
        {
          name: sw.Name,
          switchType: SWITCH_TYPES[sw.SwitchType],
        },
      ),
    );
  }

  // Counts only. The host name is remote-discovered rather than
  // caller-supplied, and it is already stored as a resource field and inside
  // the resource ID -- there is nothing a log line adds except one more place
  // it has to be scrubbed from later.
  ctx.logger.info(
    `hyper-v: ${vms.length} VM(s), ${switches.length} switch(es)`,
  );
  return handles;
}

/** PowerShell serialises DateTime as /Date(epochMillis)/. Nothing else does. */
export function dotNetDate(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const m = /^\/Date\((-?\d+)\)\/$/.exec(v);
  if (m) {
    const n = Number(m[1]);
    if (!Number.isFinite(n)) return null;
    const d = new Date(n);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  // Already ISO-8601? Accept it. The schema now rejects anything that is
  // neither form before this is reached, so a null from here means the value
  // was structurally a date and still unrepresentable -- not that the host
  // sent something else entirely.
  if (ISO_DATE.test(v)) {
    const d = new Date(v);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return null;
}

/** Read one VM's state by name, or null when it does not exist. */
async function vmState(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  signal: AbortSignal,
): Promise<string | null> {
  // Handle ONLY the not-found case; let everything else fail.
  //
  // This ran under $ErrorActionPreference='SilentlyContinue', which turned
  // every Get-VM failure -- no permission, provider not loaded, WMI broken --
  // into `state: null`, i.e. "that VM does not exist". `delete` verifies
  // itself by asking this exact question, so a host that had stopped
  // answering would have confirmed a deletion that never happened. Now any
  // error propagates, and only "no VM has that name" answers null.
  // List every VM and match by name here, with failures stopping. That
  // separates "no such VM" (no match) from "the host did not answer" (an
  // error), without depending on the text or identifier of a not-found error.
  // `-eq` is case-insensitive like Hyper-V, so two VMs whose names differ only
  // in case are refused instead of reporting whichever the host returned.
  const name = psQuote(vmName);
  const ps = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${name} })
if ($hits.Count -gt 1) {
  throw "expected at most one VM matching the given name, found $($hits.Count)"
}
if ($hits.Count -eq 0) { '{"state":null}' } else {
  [pscustomobject]@{ state = $hits[0].State.ToString() } | ConvertTo-Json -Compress
}`.trim();
  const raw = await runPowerShell(g, ps, signal);
  // Strict: `state` must be present, and only an explicit JSON null means
  // "no such VM". The old form returned null for a malformed response too,
  // which made a broken probe indistinguishable from an absent machine --
  // and `delete` verifies its own success by asking exactly this question.
  const o = parseRow(
    PsStateRow,
    oneEnvelope(raw, "VM state probe"),
    "VM state probe",
  );
  return o.state;
}

/**
 * Refuse a restore whose acknowledgement does not name the checkpoint.
 *
 * Extracted so the refusal is reachable without a live host. The check itself
 * is the safety property -- restoring discards every change made since the
 * checkpoint and Hyper-V keeps no undo point -- so it is exactly the logic
 * that must not be provable only by running it against a real machine.
 * Compared with `!==`, not case-folded or trimmed: a caller that cannot
 * reproduce the name exactly has not demonstrated it knows what it is
 * discarding.
 */
export function assertRestoreConfirmed(
  name: string,
  confirmDiscardSince: string,
): void {
  if (confirmDiscardSince !== name) {
    throw new Error(
      `refusing to restore: confirmDiscardSince ${
        JSON.stringify(confirmDiscardSince)
      } does not match the checkpoint ${JSON.stringify(name)}. ` +
        `Restoring discards everything since that checkpoint, silently.`,
    );
  }
}

/**
 * Refuse a delete whose confirmation does not equal the VM name. Same
 * reasoning as assertRestoreConfirmed: a vmName arriving from a workflow
 * input is not something to take on trust, and the refusal has to be testable
 * without destroying a machine to observe it.
 */
export function assertDeleteConfirmed(
  vmName: string,
  confirmName: string,
): void {
  if (confirmName !== vmName) {
    throw new Error(
      `refusing to delete: confirmName ${JSON.stringify(confirmName)} ` +
        `does not equal vmName ${JSON.stringify(vmName)}`,
    );
  }
}

/**
 * Every character PowerShell's tokenizer treats as a single quote: the ASCII
 * apostrophe and U+2018, U+2019, U+201A and U+201B. Any of them ends a
 * single-quoted string, so each must be escaped, not only the apostrophe.
 */
export const PS_SINGLE_QUOTES = /['\u2018\u2019\u201a\u201b]/g;

/**
 * Single-quote a value for PowerShell. Doubling a quote character is the
 * escape inside a single-quoted string, as PowerShell's own
 * EscapeSingleQuotedStringContent does for all five: the tokenizer keeps the
 * second of a pair, so doubling the same character keeps the value. Single-
 * quoted strings do not interpolate, so a VM name containing $( ) cannot
 * become code. SafeName allows these characters in names, so the escape is
 * what keeps a name from ending the string early.
 */
export function psQuote(v: string): string {
  return "'" + v.replace(PS_SINGLE_QUOTES, "$&$&") + "'";
}

/**
 * The one rule for comparing text in PowerShell. -eq, -ceq, -in, -like,
 * switch and the rest compare linguistically: they can call two different
 * strings equal (an ignorable character such as a soft hyphen, an
 * expansion such as ss and U+00DF). These helpers compare code units
 * ordinally. A null on either side is never equal. A unit test fails on any
 * other text comparison in the generated scripts (hyperv_ps_rules_test.ts).
 */
export const PsText = String.raw`
function Test-SameText($a, $b) {
  if ($null -eq $a -or $null -eq $b) { return $false }
  return [string]::Equals([string]$a, [string]$b, [StringComparison]::Ordinal)
}
function Test-SameName($a, $b) {
  # Ignoring case one code unit at a time, as Windows and Hyper-V compare names.
  if ($null -eq $a -or $null -eq $b) { return $false }
  return [string]::Equals([string]$a, [string]$b, [StringComparison]::OrdinalIgnoreCase)
}
function Test-TextIn($a, $list) {
  foreach ($x in @($list)) { if (Test-SameText $a $x) { return $true } }
  return $false
}
`;

// Load Hyper-V with a required read. Only an absent export skips a query.
// Pass VM objects so names never become wildcard selectors.
export const GPU_STATE_PS = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$vms = @(Get-VM)
$commands = @(Get-Command -Module Hyper-V -Name 'Get-*' | Select-Object -ExpandProperty Name)
function HasCommand($name) {
  foreach ($command in $commands) {
    if (Test-SameName $command $name) { return $true }
  }
  return $false
}
if (-not (HasCommand 'Get-VM')) { throw 'Cannot inspect Hyper-V commands' }
function Total($value) {
  if ($null -ne $value) { [string]$value }
}
[pscustomobject]@{
  partitionable = @(if (HasCommand 'Get-VMHostPartitionableGpu') {
    foreach ($gpu in @(Get-VMHostPartitionableGpu)) {
      [pscustomobject]@{
        Name=$gpu.Name
        PartitionCount=$gpu.PartitionCount
        ValidPartitionCounts=@($gpu.ValidPartitionCounts)
        TotalVRAM=(Total $gpu.TotalVRAM)
        TotalEncode=(Total $gpu.TotalEncode)
        TotalDecode=(Total $gpu.TotalDecode)
        TotalCompute=(Total $gpu.TotalCompute)
      }
    }
  })
  hostDevices = @(if (HasCommand 'Get-VMHostAssignableDevice') {
    Get-VMHostAssignableDevice | Select-Object InstanceId,LocationPath
  })
  adapters = @(if (HasCommand 'Get-VMGpuPartitionAdapter') {
    foreach ($vm in $vms) {
      Get-VMGpuPartitionAdapter -VM $vm | Select-Object VMName,Id,InstancePath
    }
  })
  vmDevices = @(if (HasCommand 'Get-VMAssignableDevice') {
    foreach ($vm in $vms) {
      Get-VMAssignableDevice -VM $vm | Select-Object VMName,InstanceId,LocationPath
    }
  })
} | ConvertTo-Json -Depth 5 -Compress
`.trim();

/**
 * PowerShell that resolves a VM name to exactly one machine, or refuses.
 *
 * Hyper-V matches names case-insensitively, so a host can legitimately hold
 * two VMs whose names differ only in case and a confirmed NAME is not a
 * confirmed TARGET. `delete` learned this first and the other verbs did not,
 * which left start, stop and the checkpoint methods acting on whichever match
 * the host picked. Every mutating verb now begins with this, and every one of
 * them then acts on `$vm` -- the resolved object -- rather than passing the
 * name a second time and inviting the host to resolve it again, differently.
 */
function resolveOneVm(vmName: string): string {
  // Every VM is listed (an error stops the script) and matched with the one
  // ordinal rule; Get-VM -Name with suppressed errors could miss VMs.
  return `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${PsText}
$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name ${
    psQuote(vmName)
  } })
if ($hits.Count -ne 1) {
  throw "expected exactly one VM matching the given name, found $($hits.Count)"
}
$vm = $hits[0]`;
}

/**
 * The same exactly-one-VM guard for scripts that read the name from `$Data`
 * (stdin requests). `-eq` compares case-insensitively, so two VMs whose names
 * differ only in case both match and the script refuses. The caller then acts
 * only on `$vm` or its immutable `$vm.Id`, never on the name again.
 */
export const RESOLVE_ONE_VM_FROM_DATA = PsText + String
  .raw`$hits = @(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.vmName })
if ($hits.Count -ne 1) {
  throw "expected exactly one VM matching the given name, found $($hits.Count)"
}
$vm = $hits[0]
`;

/**
 * Run a mutation whose effect a separate strict read-back proves, and parse
 * its own reply too: the script must end by emitting the done marker and
 * nothing else. Warnings are silenced because console warnings are written to
 * stdout, where they would corrupt the one-envelope reply; the read-back, not
 * the cmdlet's chatter, decides success.
 */
async function runMutation(
  g: z.infer<typeof GlobalArgsSchema>,
  ps: string,
  signal: AbortSignal,
  what: string,
): Promise<void> {
  const raw = await runPowerShell(
    g,
    `$WarningPreference = 'SilentlyContinue'
${ps}
[pscustomobject]@{ done = $true } | ConvertTo-Json -Compress`,
    signal,
  );
  parseRow(DoneEnvelope, oneEnvelope(raw, what), `${what} reply`);
}

/**
 * Read a VM's checkpoints, and let a failed read fail.
 *
 * This query previously carried `-ErrorAction SilentlyContinue`, which made
 * "the query broke" and "this VM has no checkpoints" the same answer: an
 * empty array. That is not a cosmetic difference. `restoreCheckpoint` and
 * `removeCheckpoint` both return this list as their proof of what happened,
 * so a suppressed failure let a mutation report success while having verified
 * nothing at all. `$ErrorActionPreference='Stop'` now governs it -- a VM with
 * genuinely no checkpoints still returns empty, because that is not an error
 * in PowerShell, so the two cases are finally distinguishable.
 */
async function listCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  signal: AbortSignal,
): Promise<z.infer<typeof PsCheckpointRow>[]> {
  const ps = `${resolveOneVm(vmName)}
$c = @(Get-VMSnapshot -VM $vm |
  Select-Object VMName,Name,CreationTime,ParentSnapshotName,
    @{n='CheckpointType';e={$_.SnapshotType.ToString()}})
[pscustomobject]@{ checkpoints=$c } | ConvertTo-Json -Depth 4 -Compress`
    .trim();
  const top = parseRow(
    CheckpointEnvelope,
    oneEnvelope(await runPowerShell(g, ps, signal), "checkpoints"),
    "checkpoint envelope",
  );
  return top.checkpoints;
}

async function collectCheckpoints(
  g: z.infer<typeof GlobalArgsSchema>,
  vmName: string,
  ctx: Ctx,
): Promise<unknown[]> {
  const rows = await listCheckpoints(g, vmName, ctx.signal);
  try {
    assertUniqueIdentities("checkpoint", rows.map((c) => [c.VMName, c.Name]));
  } catch (e) {
    // This runs after a checkpoint method has acted: say that it did.
    throw new Error(
      "the checkpoint change itself completed, but no checkpoint records " +
        `were written: ${e instanceof Error ? e.message : "duplicate names"}`,
    );
  }
  const handles = [];
  for (const c of rows) {
    handles.push(
      await ctx.writeResource(
        "checkpoint",
        await resourceId(targetKey(g), "checkpoint", c.VMName, c.Name),
        {
          vmName: c.VMName,
          name: c.Name,
          checkpointType: c.CheckpointType,
          createdAt: dotNetDate(c.CreationTime),
          parentName: c.ParentSnapshotName ?? null,
        },
        { tags: { vm: c.VMName } },
      ),
    );
  }
  return handles;
}

async function start(args: z.infer<typeof VmNameArgs>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Running") {
    ctx.logger.info(`${args.vmName} already running`);
    return [];
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
Start-VM -VM $vm`,
    ctx.signal,
    "start",
  );
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Running") {
    throw new Error(
      `start did not take: ${args.vmName} is ${safeState(after)}`,
    );
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

async function stop(args: z.infer<typeof StopArgsSchema>, ctx: Ctx) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);
  if (before === "Off") {
    ctx.logger.info(`${args.vmName} already off`);
    return [];
  }
  if (args.force) {
    ctx.logger.warning(
      `${args.vmName}: forcing power off -- the guest filesystem is at the ` +
        `same risk as pulling the plug`,
    );
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
Stop-VM -VM $vm${args.force ? " -TurnOff -Force" : ""}`,
    ctx.signal,
    "stop",
  );
  const after = await vmState(g, args.vmName, ctx.signal);
  if (after !== "Off") {
    throw new Error(`stop did not take: still ${safeState(after)}`);
  }
  ctx.logger.info(
    `${args.vmName}: ${safeState(before)} -> ${safeState(after)}`,
  );
  return [];
}

async function checkpoint(
  args: z.infer<typeof CheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }
  // Refuse a duplicate BEFORE mutating. The uniqueness rule used to live only
  // in the argument's description, which meant Hyper-V decided what to do
  // about a collision and the caller never learned which restore point they
  // ended up holding.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(before, args.name).length > 0) {
    throw new Error(
      `${args.vmName} already has a checkpoint named ${args.name}; ` +
        `remove it first or choose another name`,
    );
  }

  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
# Refuse a duplicate in the same call that creates, not one round trip earlier.
# Ask for the LIST and filter here, rather than asking for a name that by
# definition should not exist yet.
#
# Get-VMSnapshot -Name follows the same convention as Get-VM -Name, which this
# file already had to work around twice: it FAILS when nothing matches rather
# than returning empty. Combined with -ErrorAction Stop that made the normal
# case -- a genuinely new checkpoint name -- a terminating error, so every
# legitimate checkpoint would have failed and only an actual collision would
# have proceeded. Exactly backwards, and it would have failed on first real
# use rather than in review.
#
# Listing without -Name returns empty for a VM with no checkpoints without
# throwing, so a genuine failure still propagates while mere absence does not.
# That keeps the earlier requirement -- a suppressed error must never read as
# "no duplicate" -- without manufacturing the failure it was guarding against.
$all = @(Get-VMSnapshot -VM $vm)
$existing = @($all | Where-Object { Test-SameName $_.Name ${
      psQuote(args.name)
    } })
if ($existing.Count -ne 0) {
  throw "a checkpoint with that name already exists on this VM"
}
Checkpoint-VM -VM $vm -SnapshotName ${psQuote(args.name)}`,
    ctx.signal,
    "checkpoint",
  );

  // Read back, and look for THIS checkpoint. The old check was
  // `handles.length > 0`, which any pre-existing checkpoint satisfied -- so a
  // creation that silently did nothing reported success on the strength of
  // someone else's restore point.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length !== 1) {
    throw new Error(`checkpoint ${args.name} did not appear after creation`);
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} created`);
  return await collectCheckpoints(g, args.vmName, ctx);
}

async function restoreCheckpoint(
  args: z.infer<typeof RestoreArgsSchema>,
  ctx: Ctx,
) {
  assertRestoreConfirmed(args.name, args.confirmDiscardSince);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  if ((await vmState(g, args.vmName, ctx.signal)) === null) {
    throw new Error(`no VM named ${args.vmName}`);
  }

  // Restore is the least reversible verb here, so it gets the same
  // one-target requirement the other checkpoint methods have. Under
  // PowerShell's case-insensitive matching, "Nightly" and "nightly" are both
  // candidates; rolling back to whichever the host happened to pick would
  // discard a different span of work than the caller acknowledged.
  const candidates = matchCheckpoints(
    await listCheckpoints(g, args.vmName, ctx.signal),
    args.name,
  );
  if (candidates.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (candidates.length > 1) {
    throw new Error(
      `${args.vmName} has ${candidates.length} checkpoints matching ` +
        `${args.name} case-insensitively; refusing to guess which span of ` +
        `work to discard`,
    );
  }
  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
# Uniqueness is settled HERE, in the call that mutates. Deciding it in an
# earlier round trip left a window in which a second case-variant checkpoint
# could appear, and Restore-VMSnapshot would then roll back to whichever it
# matched -- discarding a different span of work than was acknowledged.
$all = @(Get-VMSnapshot -VM $vm)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Restore-VMSnapshot -VMSnapshot $snaps[0] -Confirm:$false`,
    ctx.signal,
    "restoreCheckpoint",
  );
  ctx.logger.info(`${args.vmName}: restored to ${args.name}`);
  ctx.logger.warning(
    `${args.vmName}: everything since ${args.name} is gone. Hyper-V does not ` +
      `keep an undo point for this.`,
  );
  return await collectCheckpoints(g, args.vmName, ctx);
}

async function removeCheckpoint(
  args: z.infer<typeof RemoveCheckpointArgsSchema>,
  ctx: Ctx,
) {
  const g = GlobalArgsSchema.parse(ctx.globalArgs);

  // Removing something that was never there is not success, it is a caller
  // working from a stale picture -- and staying quiet about it invites the
  // next call to assume the rest of that picture holds.
  // Match the way the host will. Refusing an ambiguous target matters more
  // here than anywhere else: Remove-VMSnapshot would act on whichever one it
  // picked, and the caller confirmed a name, not a choice.
  const before = await listCheckpoints(g, args.vmName, ctx.signal);
  const targets = matchCheckpoints(before, args.name);
  if (targets.length === 0) {
    throw new Error(`${args.vmName} has no checkpoint named ${args.name}`);
  }
  if (targets.length > 1) {
    throw new Error(
      `${args.vmName} has ${targets.length} checkpoints matching ${args.name} ` +
        `case-insensitively; PowerShell would pick one and this will not ` +
        `choose for you`,
    );
  }

  await runMutation(
    g,
    `${resolveOneVm(args.vmName)}
# Same reason as restore: the check and the deletion have to be one operation.
$all = @(Get-VMSnapshot -VM $vm)
$snaps = @($all | Where-Object { Test-SameName $_.Name ${psQuote(args.name)} })
if ($snaps.Count -ne 1) {
  throw "expected exactly one checkpoint matching the given name, found $($snaps.Count)"
}
Remove-VMSnapshot -VMSnapshot $snaps[0]`,
    ctx.signal,
    "removeCheckpoint",
  );

  // And confirm it actually went. Now that the query fails loudly instead of
  // returning empty, an absence here means absence rather than a broken read.
  const after = await listCheckpoints(g, args.vmName, ctx.signal);
  if (matchCheckpoints(after, args.name).length > 0) {
    throw new Error(
      `checkpoint ${args.name} is still present on ${args.vmName} after removal`,
    );
  }
  ctx.logger.info(`${args.vmName}: checkpoint ${args.name} removed`);
  return await collectCheckpoints(g, args.vmName, ctx);
}

/**
 * deleteDisk's reply. Get-VHD reports a disk with no parent as ParentPath "",
 * not null (seen on a dynamic base disk, Windows PowerShell 5.1). The script
 * already sends null for that, and the parser also reads "" as null, so an
 * older or hand-run script cannot turn a completed delete into a failure.
 */
export const DiskDeleteSchema = z.object({
  path: DeleteDiskPath,
  vhdType: RemoteText(64),
  parentPath: z.preprocess(
    (v) => v === "" ? null : v,
    WindowsPath.nullable(),
  ),
}).strict();

const ImageFields = {
  path: VhdxPath,
  sizeGb: z.number().int().min(32).max(2048),
  isoPath: WindowsPath,
  isoLength: z.number().int().positive(),
  isoLastWriteTime: z.iso.datetime(),
  edition: RemoteText(128),
  editionIndex: z.number().int().positive(),
  buildNumber: RemoteText(64),
  buildDurationMs: z.number().nonnegative(),
};
export const ImageSchema = z.object(ImageFields).strict();

/** The three replies buildWindowsImage can send; parsed whole, then branched. */
export const BuildImageResponse = z.union([
  z.object({ owner: SafeName }).strict(),
  z.object({ editions: z.array(RemoteText(128)).max(256) }).strict(),
  ImageSchema,
]);

/**
 * Methods whose effect is proven by a separate strict read-back end with this
 * marker, so even their own reply is parsed rather than discarded unread.
 */
export const DoneEnvelope = z.object({ done: z.literal(true) }).strict();

/** guestExec's reply, exactly as the guest-side script emits it. */
export const ExecReply = z.object({
  output: z.string().max(MAX_OUTPUT_BYTES),
  exitStatus: z.number().int().min(-2147483648).max(4294967295),
  truncated: z.boolean(),
}).strict();

export const ExecSchema = z.object({
  vmName: SafeName,
  output: z.string().max(MAX_OUTPUT_BYTES).optional(),
  // A Windows exit code is a 32-bit value, reported signed or unsigned.
  exitStatus: z.number().int().min(-2147483648).max(4294967295),
  truncated: z.boolean(),
}).strict();

/**
 * The one rule for whether two paths are the same disk: the volume serial and
 * file ID of the file each reaches. Path text is not enough: a junction, a
 * symbolic link, a hard link or a short name reaches one file by another
 * path. The Win32 call is defined in memory (no file written) and opens the
 * file for read-attributes only, with every share mode. Any failure throws,
 * and the caller refuses.
 */
export const FileIdentity = String.raw`
function Get-NativeFile {
  # kernel32 calls for file identity and folder case sensitivity, defined in
  # memory with Reflection.Emit: no file is compiled or written. SetLastError
  # is on, so a failed call's Win32 error can be read.
  $type = 'SwampNativeFile.Native' -as [type]
  if ($type) { return $type }
  $asm = [AppDomain]::CurrentDomain.DefineDynamicAssembly((New-Object Reflection.AssemblyName 'SwampNativeFile'), [Reflection.Emit.AssemblyBuilderAccess]::Run)
  $tb = $asm.DefineDynamicModule('SwampNativeFile').DefineType('SwampNativeFile.Native', 'Public, Class, Sealed')
  $import = [Runtime.InteropServices.DllImportAttribute]
  $fields = [Reflection.FieldInfo[]]@($import.GetField('SetLastError'), $import.GetField('CharSet'), $import.GetField('EntryPoint'))
  foreach ($s in @(
      @('CreateFileW', [IntPtr], @([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr])),
      @('GetFileInformationByHandleEx', [bool], @([IntPtr], [int], [byte[]], [uint32])),
      @('CloseHandle', [bool], @([IntPtr])))) {
    $m = $tb.DefineMethod($s[0], [Reflection.MethodAttributes]'Public, Static, PinvokeImpl', $s[1], [Type[]]$s[2])
    $m.SetCustomAttribute((New-Object Reflection.Emit.CustomAttributeBuilder($import.GetConstructor([Type[]]@([string])), [object[]]@('kernel32.dll'), $fields, [object[]]@($true, [Runtime.InteropServices.CharSet]::Unicode, $s[0]))))
  }
  return $tb.CreateType()
}
function Open-ForAttributes([string]$path) {
  # 0x80 FILE_READ_ATTRIBUTES; 7 share read, write and delete; 3 OPEN_EXISTING;
  # 0x02000000 FILE_FLAG_BACKUP_SEMANTICS (opens folders too). Links and
  # junctions are followed to the file or folder they reach.
  $handle = (Get-NativeFile)::CreateFileW([IO.Path]::GetFullPath($path), 0x80, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  if ($handle.ToInt64() -eq -1 -or $handle -eq [IntPtr]::Zero) { return $null }
  return $handle
}
function Get-FileIdentity([string]$path) {
  # Volume serial and 128-bit file ID of the file a path reaches. Opened for
  # read attributes only, with every share mode, so a disk in use can be
  # read. Any failure throws: no identity, no answer.
  $native = Get-NativeFile
  $handle = Open-ForAttributes $path
  if ($null -eq $handle) { throw 'file identity unreadable' }
  try {
    # 18 FileIdInfo: 8-byte volume serial, then a 16-byte file ID.
    $buffer = New-Object byte[] 24
    if (-not $native::GetFileInformationByHandleEx($handle, 18, $buffer, 24)) { throw 'file identity unreadable' }
    return ([BitConverter]::ToString($buffer) -replace '-', '')
  } finally { [void]$native::CloseHandle($handle) }
}
`;

/**
 * Whether a folder is case-sensitive (a per-folder Windows feature), read
 * with the same in-memory call. Errors that mean the feature does not exist
 * there read as not case-sensitive; any other failure refuses. Needs
 * FileIdentity's Get-NativeFile and Open-ForAttributes.
 */
export const FolderCase = String.raw`
function Get-CaseVerdict([bool]$ok, [uint32]$flags, [int]$err) {
  # A read: bit 1 (FILE_CS_FLAG_CASE_SENSITIVE_DIR) says case-sensitive. A
  # file system or Windows version without FileCaseSensitiveInfo answers 1
  # (invalid function), 50 (not supported), 87 (invalid parameter) or 124
  # (invalid level): there are no case-sensitive folders there. Any other
  # error is unknown, and unknown refuses.
  if ($ok) { return (($flags -band 1) -ne 0) }
  if (@(1, 50, 87, 124) -contains $err) { return $false }
  throw 'case sensitivity unreadable'
}
function Get-FolderCaseSensitive([string]$folder) {
  $native = Get-NativeFile
  $handle = Open-ForAttributes $folder
  if ($null -eq $handle) { throw 'case sensitivity unreadable' }
  try {
    # 23 FileCaseSensitiveInfo: one 4-byte Flags field.
    $buffer = New-Object byte[] 4
    $ok = $native::GetFileInformationByHandleEx($handle, 23, $buffer, 4)
    $err = if ($ok) { 0 } else { [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
    return (Get-CaseVerdict $ok ([BitConverter]::ToUInt32($buffer, 0)) $err)
  } finally { [void]$native::CloseHandle($handle) }
}
`;

/**
 * The one rule for paths this model takes, stores or compares: refuse a path
 * under a case-sensitive folder at any existing level up to the drive root.
 * Windows compares names without case everywhere else, and so do this
 * model's IDs and path checks; in a case-sensitive folder, A and a are two
 * different names, so every later compare would be wrong. A level not yet
 * made inherits from the folder above it, which is checked. A failed read
 * refuses. Needs PathPresence, PsText, FileIdentity and FolderCase.
 */
export const CasePath = String.raw`
function Assert-CaseInsensitivePath([string]$path) {
  $cur = [IO.Path]::GetFullPath($path)
  while ($cur) {
    if ((Test-Present $cur) -and (Get-Item -LiteralPath $cur -Force).PSIsContainer) {
      if (Get-FolderCaseSensitive $cur) { throw 'path is under a case-sensitive folder' }
    }
    $cur = [IO.Path]::GetDirectoryName($cur)
  }
}
`;

/**
 * The one rule for walking a disk chain: the disk, then each parent behind
 * it, as { path, id } with id the file identity. The walk ends only when a
 * disk has no parent: parent and child are never compared as text (a
 * linguistic compare can call two different files equal). A file identity
 * seen twice is a cycle and refuses, as does a chain longer than 32 disks or
 * any read that fails. Errors are fixed texts the callers map.
 */
export const DiskChain = String.raw`
function Get-DiskChain([string]$path) {
  $chain = @()
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  $cur = $path
  while ($true) {
    $id = Get-FileIdentity $cur
    if (-not $seen.Add($id)) { throw 'disk chain is cyclic' }
    $chain += [pscustomobject]@{ path = $cur; id = $id }
    if ($chain.Count -gt 32) { throw 'disk chain too deep' }
    $found = $null
    try { $found = @(Get-VHD -Path $cur -ErrorAction Stop) } catch { throw 'disk chain unreadable' }
    # Exactly one disk with a ParentPath property: an empty answer is not
    # "no parent".
    if ($found.Count -ne 1 -or $null -eq $found[0].PSObject.Properties['ParentPath']) { throw 'disk chain unreadable' }
    $vhd = $found[0]
    if ([string]::IsNullOrEmpty([string]$vhd.ParentPath)) { break }
    $cur = [string]$vhd.ParentPath
  }
  ,$chain
}
`;

/**
 * Whether an item exists, without turning a failed read into "absent".
 * Test-Path answers false when it cannot read a path (no access, a broken
 * volume), so a check like "is the disk gone?" or "is a restart pending?"
 * read a failure as the good answer. Test-Present is false only for a real
 * not-found error, and throws on any other.
 */
export const PathPresence = String.raw`
function Test-Present([string]$path) {
  try { $null = Get-Item -LiteralPath $path -Force -ErrorAction Stop; return $true }
  catch [System.Management.Automation.ItemNotFoundException] { return $false }
}
`;

/**
 * The one rule for which disks a VM uses: its current drives and the drives
 * of every checkpoint it has. A disk that only a checkpoint keeps is storage
 * that VM needs to restore the checkpoint. Any enumeration error stops the
 * caller; nothing is skipped. A pass-through disk has no Path and is left to
 * the caller to skip, as it has no file.
 */
export const VmDrivePaths = String.raw`
function Get-VmDrivePaths($vm) {
  @(
    Get-VMHardDiskDrive -VM $vm -ErrorAction Stop
    foreach ($snapshot in @(Get-VMSnapshot -VM $vm -ErrorAction Stop)) {
      Get-VMHardDiskDrive -VMSnapshot $snapshot -ErrorAction Stop
    }
  ) | ForEach-Object { $_.Path }
}
`;

// This walk uses the same drive rule, depth bound and fail-closed semantics
// as delete.
const FindAttachedDisk = PathPresence + PsText + VmDrivePaths + FileIdentity +
  FolderCase + CasePath + DiskChain + String.raw`
function Find-AttachedDisk([string]$path) {
  # Compared by file identity, not path text (see Get-FileIdentity).
  $target = Get-FileIdentity $path
  foreach ($vm in @(Get-VM -ErrorAction Stop)) {
    foreach ($drivePath in @(Get-VmDrivePaths $vm)) {
      # A pass-through disk has no file: nothing to compare.
      if (-not $drivePath) { continue }
      foreach ($link in (Get-DiskChain $drivePath)) {
        # Identities are fixed hex text: an ordinal compare.
        if (Test-SameText $link.id $target) { return $vm.Name }
      }
    }
  }
}
`;

async function deleteDisk(
  input: z.infer<typeof DeleteDiskArgsSchema>,
  ctx: Ctx,
) {
  const args = DeleteDiskArgsSchema.parse(input);
  assertDiskDeleteConfirmed(args.path, args.confirmPath);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = {
    data: { path: args.path, allowBaseDisk: args.allowBaseDisk },
    script: `${FindAttachedDisk}
$path = $Data.path
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'disk is missing' }
Assert-CaseInsensitivePath $path
$disk = Get-VHD -Path $path
if ($disk.Attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
if ($disk.VhdType -ne 'Differencing' -and -not $Data.allowBaseDisk) { throw 'base disk refused' }
if ((Get-VHD -Path $path).Attached -or (Find-AttachedDisk $path)) { throw 'disk is attached' }
Remove-Item -LiteralPath $path
if (Test-Present $path) { throw 'disk remains present' }
@{ path = $path; vhdType = $disk.VhdType.ToString(); parentPath = $(if ($disk.ParentPath) { [string]$disk.ParentPath } else { $null }) } |
  ConvertTo-Json -Compress
`,
  };
  const raw = await runPowerShell(g, "", ctx.signal, request);
  const record = parseRow(
    DiskDeleteSchema,
    oneEnvelope(raw, "deleteDisk"),
    "disk deletion",
  );
  if (record.path !== args.path) throw new Error("deleteDisk target mismatch");
  return [
    await ctx.writeResource(
      "diskDelete",
      await resourceId(targetKey(g), "diskdelete", args.path),
      record,
    ),
  ];
}

async function buildWindowsImage(
  input: z.infer<typeof BuildImageArgsSchema>,
  ctx: Ctx,
) {
  const args = BuildImageArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const id = await resourceId(
    targetKey(g),
    "image",
    foldWindowsPath(args.outputPath),
  );
  // Our own stored record, possibly from an earlier version: read leniently and
  // pass on only the declared fields. The host's reply is parsed strictly.
  const prior = z.object(ImageFields).safeParse(await ctx.readResource?.(id));
  const request = {
    data: { ...args, prior: prior.success ? prior.data : null },
    script: FindAttachedDisk + String.raw`
$ProgressPreference = 'SilentlyContinue'
$timer = [Diagnostics.Stopwatch]::StartNew()
$iso = Get-Item -LiteralPath $Data.isoPath
$output = $Data.outputPath
# Image IDs fold case, as Windows compares names. A case-sensitive folder can
# hold Base.vhdx and base.vhdx, which would share one ID, so it is refused
# before anything is read or written. A folder not yet made inherits the
# setting of the nearest folder above it, so that one is checked.
Assert-CaseInsensitivePath $output
Assert-CaseInsensitivePath $Data.isoPath
$stamp = $iso.LastWriteTimeUtc.ToString('o')
$exists = Test-Present $output
$prior = $Data.prior
if ($exists -and -not $Data.rebuild) {
  # Ignoring case, as the image ID does (the paths are not under a
  # case-sensitive folder: checked above).
  if ($prior -and (Test-SameName $prior.path $output) -and
      (Test-SameName $prior.isoPath $Data.isoPath) -and
      $prior.isoLength -eq $iso.Length -and (Test-SameText $prior.isoLastWriteTime $stamp) -and
      (Test-SameText $prior.edition $Data.edition) -and $prior.sizeGb -eq $Data.sizeGb -and
      (Get-VHD -Path $output).Size -eq ($Data.sizeGb * 1GB)) {
    $prior | ConvertTo-Json -Compress
    return
  }
  throw 'existing image does not match the request'
}
if ($exists) {
  $owner = Find-AttachedDisk $output
  if ($owner) { @{ owner = $owner } | ConvertTo-Json -Compress; return }
  if ((Get-VHD -Path $output).Attached) { throw 'image is attached' }
}
$mountedIso = $false
$mountedVhd = $false
$created = $false
$complete = $false
$stage = 'mount-iso'
try {
  try {
    $image = Get-DiskImage -ImagePath $iso.FullName
    if (-not $image.Attached) {
      $image = Mount-DiskImage -ImagePath $iso.FullName -PassThru
      $mountedIso = $true
    }
    $stage = 'resolve-media'
    $volume = $image | Get-Volume
    if (-not $volume.DriveLetter) { throw 'ISO has no drive letter' }
    $source = Join-Path ($volume.DriveLetter + ':\') 'sources\install.wim'
    if (-not (Test-Path -LiteralPath $source)) {
      $source = Join-Path ($volume.DriveLetter + ':\') 'sources\install.esd'
    }
    $stage = 'select-edition'
    $editions = @(Get-WindowsImage -ImagePath $source)
    $matching = @($editions | Where-Object { Test-SameText $_.ImageName $Data.edition })
    if ($matching.Count -ne 1) {
      @{ editions = @($editions | ForEach-Object { $_.ImageName }) } | ConvertTo-Json -Compress
      return
    }
    $entry = Get-WindowsImage -ImagePath $source -Index $matching[0].ImageIndex
    $stage = 'prepare-output'
    $folder = Split-Path -Parent $output
    [void][IO.Directory]::CreateDirectory($folder)
    if ($exists) {
      if ((Find-AttachedDisk $output) -or (Get-VHD -Path $output).Attached) { throw 'image is attached' }
      Remove-Item -LiteralPath $output
    }
    $stage = 'create-vhd'
    New-VHD -Path $output -Dynamic -SizeBytes ($Data.sizeGb * 1GB) | Out-Null
    $created = $true
    $stage = 'mount-vhd'
    $vhd = Mount-VHD -Path $output -PassThru
    $mountedVhd = $true
    $number = $vhd.DiskNumber
    $stage = 'partition-vhd'
    Initialize-Disk -Number $number -PartitionStyle GPT
    $efi = New-Partition -DiskNumber $number -Size 260MB -AssignDriveLetter -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
    $efi | Format-Volume -FileSystem FAT32 -Confirm:$false | Out-Null
    $efi = Get-Partition -DiskNumber $number -PartitionNumber $efi.PartitionNumber
    if ($efi.DriveLetter -notmatch '^[A-Z]$') {
      $efi | Add-PartitionAccessPath -AssignDriveLetter
      $efi = Get-Partition -DiskNumber $number -PartitionNumber $efi.PartitionNumber
    }
    if ($efi.DriveLetter -notmatch '^[A-Z]$') { throw 'EFI partition has no drive letter' }
    New-Partition -DiskNumber $number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
    $os = New-Partition -DiskNumber $number -UseMaximumSize -AssignDriveLetter -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
    $os | Format-Volume -FileSystem NTFS -Confirm:$false | Out-Null
    $root = $os.DriveLetter + ':\'
    $stage = 'apply-image'
    Expand-WindowsImage -ImagePath $source -Index $entry.ImageIndex -ApplyPath $root | Out-Null
    $stage = 'install-boot-files'
    $efiTarget = [string]$efi.DriveLetter + ':'
    $windowsPath = Join-Path $root 'Windows'
    $bootTool = Join-Path $env:WINDIR 'System32\bcdboot.exe'
    & $bootTool $windowsPath /s $efiTarget /f UEFI | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdboot failed' }
    $stage = 'record-image'
    $record = @{
      path = $output; sizeGb = $Data.sizeGb; isoPath = $Data.isoPath
      isoLength = $iso.Length; isoLastWriteTime = $stamp
      edition = $entry.ImageName; editionIndex = $entry.ImageIndex
      buildNumber = [string]$entry.Build; buildDurationMs = $timer.ElapsedMilliseconds
    }
  } finally {
    try {
      if ($mountedVhd) { Dismount-VHD -Path $output }
    } finally {
      if ($mountedIso) { Dismount-DiskImage -ImagePath $iso.FullName | Out-Null }
    }
  }
  $complete = $true
} catch {
  throw ('win-image-stage:' + $stage)
} finally {
  if ($created -and -not $complete) { Remove-Item -LiteralPath $output }
}
$record | ConvertTo-Json -Compress
`,
  };
  const raw = await runPowerShell(g, "", ctx.signal, request);
  // Parsed whole before any field is read. The owner and edition names are
  // validated but stay out of the messages: they are host-supplied.
  const result = parseRow(
    BuildImageResponse,
    oneEnvelope(raw, "buildWindowsImage"),
    "buildWindowsImage reply",
  );
  if ("owner" in result) throw new Error("image is in use by a VM");
  if ("editions" in result) {
    throw new Error(
      "edition must match exactly one edition in the ISO; list them on the " +
        "host with Get-WindowsImage",
    );
  }
  // Held to the request before it is written under the request's ID, as
  // deleteDisk does: a reply about another image is refused. Paths compare as
  // the ID does (case folded per code unit); the rest exactly.
  if (
    foldWindowsPath(result.path) !== foldWindowsPath(args.outputPath) ||
    foldWindowsPath(result.isoPath) !== foldWindowsPath(args.isoPath) ||
    result.edition !== args.edition || result.sizeGb !== args.sizeGb
  ) {
    throw new Error("buildWindowsImage target mismatch");
  }
  return [await ctx.writeResource("image", id, result)];
}

/**
 * A VM result from createVm, provisionWindows or waitReady, held to the same
 * rules as discovery: a safe name, a known state, bounded remote text, a real
 * generation and physical measurements. Every field is parsed before any ID,
 * tag or resource is built from it, and unknown fields are refused.
 */
/** Heartbeats that mean the guest is up; waitReady stops on these. */
export const READY_HEARTBEATS = [
  "OkApplicationsHealthy",
  "OkApplicationsUnknown",
] as const;
/** Heartbeats that waiting cannot fix; waitReady fails on these. */
export const FAILED_HEARTBEATS = [
  "OkApplicationsCritical",
  "Error",
  "Paused",
  "Disabled",
] as const;

export const VmResultRecord = z.object({
  name: SafeName,
  state: RemoteText(64).refine((v) => KNOWN_VM_STATES.has(v), {
    message: "unknown VM state",
  }),
  status: RemoteText(256),
  generation: z.union([z.literal(1), z.literal(2)]),
  cpuCount: z.number().int().positive().max(4096),
  memoryAssignedBytes: Measure(0, 1.2e15),
  uptimeSeconds: Measure(0, 3.2e9),
  diskPath: WindowsPath.nullable(),
  parentPath: WindowsPath.nullable(),
  ipv4: z.ipv4().optional(),
  heartbeat: z.enum(READY_HEARTBEATS).optional(),
  elapsedMs: Measure(0, 1e7).optional(),
  addressSource: z.literal("neighbor").optional(),
}).strict();

/** createVm's and provisionWindows's success reply: no readiness fields. */
export const VmCreatedRecord = VmResultRecord.omit({
  ipv4: true,
  heartbeat: true,
  elapsedMs: true,
  addressSource: true,
}).strict();

/** waitReady's ready reply: the readiness fields are all required. */
export const VmReadyRecord = VmResultRecord.extend({
  ipv4: z.ipv4(),
  heartbeat: z.enum(READY_HEARTBEATS),
  elapsedMs: Measure(0, 1e7),
}).strict();

const VmResultScript = String.raw`
@{
  name = $vm.Name; state = $vm.State.ToString(); status = [string]$vm.Status
  generation = $vm.Generation; cpuCount = $vm.ProcessorCount
  memoryAssignedBytes = $vm.MemoryAssigned; uptimeSeconds = $vm.Uptime.TotalSeconds
  # Get-VHD reports an empty ParentPath for a disk with no parent: null, not "".
  diskPath = if ($diskPath) { [string]$diskPath } else { $null }
  parentPath = if ($parentPath) { [string]$parentPath } else { $null }
} + $additional | ConvertTo-Json -Compress
`;

// Not strict: Swamp merges the model's global arguments into the method
// arguments before it validates them (see provisionLinux).
const ConfirmVmArgs = VmNameArgs.extend({
  confirmName: SafeName.describe("Repeat vmName exactly, including case."),
});

const SetProcessorArgs = ConfirmVmArgs.extend({
  cpuCount: z.number().int().min(1).max(64).optional(),
  nestedVirtualization: z.boolean().optional(),
}).refine(
  (v) => v.cpuCount !== undefined || v.nestedVirtualization !== undefined,
  {
    message: "Supply cpuCount or nestedVirtualization or both.",
  },
);

const SetMemoryArgs = ConfirmVmArgs.extend({
  memoryGb: z.number().int().min(1).max(256).describe(
    "Static startup memory in GiB.",
  ),
});

const OffVmScript = RESOLVE_ONE_VM_FROM_DATA + String.raw`
if (-not (Test-SameText $vm.State.ToString() 'Off')) { throw 'VM must be Off' }
`;

const StaticMemoryGuard = String.raw`
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled) {
  throw 'dynamic memory must be off'
}
`;

// A settings change does not depend on access to the VM's disks.
const SettingsResult = String.raw`
@{
  name = $vm.Name; state = $vm.State.ToString()
  cpuCount = $cpu.Count; startupBytes = $startupBytes
  nestedVirtualization = $cpu.ExposeVirtualizationExtensions
  automaticStopAction = $vm.AutomaticStopAction.ToString()
} | ConvertTo-Json -Compress
`;

const SetProcessorScript = OffVmScript + String.raw`
if ($Data.nestedVirtualization) {
` + StaticMemoryGuard + String.raw`
  if (@(Get-VMSnapshot -VM $vm).Count -gt 0) { throw 'VM must have no checkpoints' }
}
if ($Data.nestedVirtualization) { Set-VM -VM $vm -AutomaticStopAction ShutDown }
if ($null -eq $Data.nestedVirtualization) {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount
} elseif ($null -eq $Data.cpuCount) {
  Set-VMProcessor -VM $vm -ExposeVirtualizationExtensions $Data.nestedVirtualization
} else {
  Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions $Data.nestedVirtualization
}
$vm = Get-VM -Id $vm.Id
$cpu = Get-VMProcessor -VM $vm
if ($null -ne $Data.cpuCount -and $cpu.Count -ne $Data.cpuCount) { throw 'CPU count read-back differs' }
if ($null -ne $Data.nestedVirtualization -and ($cpu.ExposeVirtualizationExtensions -xor $Data.nestedVirtualization)) {
  throw 'nested virtualization read-back differs'
}
if ($Data.nestedVirtualization -and -not (Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown')) {
  throw 'automatic stop action read-back differs'
}
$startupBytes = $vm.MemoryStartup
` + SettingsResult;

const SetMemoryScript = OffVmScript + StaticMemoryGuard + String.raw`
$bytes = [long]$Data.memoryGb * 1GB
Set-VMMemory -VM $vm -StartupBytes $bytes -DynamicMemoryEnabled $false
$vm = Get-VM -Id $vm.Id
$memory = Get-VMMemory -VM $vm
if ($memory.DynamicMemoryEnabled -isnot [bool] -or $memory.DynamicMemoryEnabled -or $memory.Startup -ne $bytes) {
  throw 'static memory read-back differs'
}
$cpu = Get-VMProcessor -VM $vm
$startupBytes = $memory.Startup
` + SettingsResult;

const SettingsRecord = z.object({
  name: SafeName,
  state: z.literal("Off"),
  cpuCount: z.number().int().positive().max(4096),
  startupBytes: z.number().int().positive(),
  nestedVirtualization: z.boolean(),
  automaticStopAction: z.enum(["TurnOff", "Save", "ShutDown"]),
}).strict();

async function changeSettings(
  method: string,
  args: z.infer<typeof ConfirmVmArgs>,
  script: string,
  ctx: Ctx,
) {
  if (args.vmName !== args.confirmName) {
    throw new Error("confirmName must match vmName exactly");
  }
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, { script, data: args });
  return { g, reply: oneEnvelope(raw, method) };
}

async function setProcessor(input: z.infer<typeof SetProcessorArgs>, ctx: Ctx) {
  const args = SetProcessorArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setProcessor",
    args,
    SetProcessorScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setProcessor reply");
  if (args.cpuCount !== undefined && record.cpuCount !== args.cpuCount) {
    throw new Error("CPU count read-back differs");
  }
  if (
    args.nestedVirtualization !== undefined &&
    record.nestedVirtualization !== args.nestedVirtualization
  ) {
    throw new Error("nested virtualization read-back differs");
  }
  if (args.nestedVirtualization && record.automaticStopAction !== "ShutDown") {
    throw new Error("automatic stop action read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

async function setMemory(input: z.infer<typeof SetMemoryArgs>, ctx: Ctx) {
  const args = SetMemoryArgs.parse(input);
  const { g, reply } = await changeSettings(
    "setMemory",
    args,
    SetMemoryScript,
    ctx,
  );
  const record = parseRow(SettingsRecord, reply, "setMemory reply");
  if (record.startupBytes !== args.memoryGb * 2 ** 30) {
    throw new Error("static memory read-back differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

/**
 * The host request for createVm: a bare VM. Guest setup is refused here as in
 * the method, so no caller can put an administrator password in an answer
 * file through this helper; provisionWindows has its own request.
 */
export function createVmRequest(input: unknown): StdinRequest {
  const { guest: _guest, ...args } = CreateBareVmArgsSchema.parse(input);
  return {
    data: args,
    script: CreateVmScript + "\n$additional = @{}\n" + VmResultScript,
  };
}

/**
 * Create the VM and its disk, writing any first-boot files into the disk.
 * On failure it removes what it created and rethrows.
 */
const CreateVmScript = PathPresence + PsText + FileIdentity + FolderCase +
  CasePath + String.raw`
$ProgressPreference = 'SilentlyContinue'
$name = $Data.vmName
if (@(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $name }).Count -ne 0) { throw 'VM already exists' }
if (@(Get-VMSwitch -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.switchName }).Count -ne 1) {
  throw 'switch does not exist'
}
$root = (Get-VMHost).VirtualMachinePath
if ($name -match '[\\/:<>|"?*]' -or $name.EndsWith('.', [StringComparison]::Ordinal)) { throw 'VM name is not a safe directory component' }
$folder = Join-Path $root $name
Assert-CaseInsensitivePath $folder
Assert-CaseInsensitivePath $Data.baseImage
if (Test-Present $folder) { throw 'VM folder already exists' }
$diskPath = Join-Path $folder 'system.vhdx'
$parentPath = $null
$folderCreated = $false
$created = $false
$vm = $null
try {
  New-Item -Path $folder -ItemType Directory | Out-Null
  $folderCreated = $true
  if (Test-SameText $Data.diskMode 'differencing') {
    New-VHD -Path $diskPath -ParentPath $Data.baseImage -Differencing | Out-Null
    $parentPath = (Get-VHD -Path $diskPath).ParentPath
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
  }
  $created = $true
  if ($null -ne $Data.unattend) {
    $mounted = Mount-VHD -Path $diskPath -PassThru
    try {
      $windows = @(Get-Partition -DiskNumber $mounted.DiskNumber | Where-Object {
        $_.DriveLetter -and (Test-Path -LiteralPath ($_.DriveLetter + ':\Windows\System32\config\SYSTEM'))
      })
      if ($windows.Count -ne 1) { throw 'expected exactly one Windows partition' }
      $win = $windows[0].DriveLetter + ':\Windows'
      $panther = Join-Path $win 'Panther'
      $scripts = Join-Path $win 'Setup\Scripts'
      [void][IO.Directory]::CreateDirectory($panther)
      [void][IO.Directory]::CreateDirectory($scripts)
      $utf8 = [System.Text.UTF8Encoding]::new($false)
      [IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $Data.unattend, $utf8)
      [IO.File]::WriteAllText((Join-Path $scripts 'SetupComplete.ps1'), $Data.setupComplete, $utf8)
      [IO.File]::WriteAllText((Join-Path $scripts 'SetupComplete.cmd'), 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0SetupComplete.ps1"', $utf8)
    } finally { Dismount-VHD -Path $diskPath }
  }
  $vm = New-VM -Name $name -Path $root -Generation 2 -VHDPath $diskPath -SwitchName $Data.switchName -MemoryStartupBytes ($Data.memoryGb * 1GB)
  Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $Data.secureBootTemplate
  Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
  Set-VMProcessor -VM $vm -Count $Data.cpuCount
  Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface'
  $vm = Get-VM -Id $vm.Id
} catch {
  if ($vm) { Remove-VM -Force -VM $vm }
  if ($created) { Remove-Item -LiteralPath $diskPath }
  if ($folderCreated -and (Test-Path -LiteralPath $folder -PathType Container) -and
      @([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) {
    [IO.Directory]::Delete($folder, $false)
  }
  throw
}
`;

async function createVm(
  input: z.infer<typeof CreateBareVmArgsSchema>,
  ctx: Ctx,
) {
  const args = CreateBareVmArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(g, "", ctx.signal, createVmRequest(args));
  const record = parseRow(
    VmCreatedRecord,
    oneEnvelope(raw, "createVm"),
    "createVm reply",
  );
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

async function writeProvisionVm(
  g: z.infer<typeof GlobalArgsSchema>,
  name: string,
  record: z.infer<typeof VmResultRecord> | z.infer<typeof SettingsRecord>,
  ctx: Ctx,
) {
  if (!sameName(record.name, name)) {
    throw new Error("VM result target mismatch");
  }
  return [
    await ctx.writeResource(
      "vm",
      await resourceId(targetKey(g), "vm", record.name),
      record,
      { tags: { state: safeState(record.state) } },
    ),
  ];
}

/** Where a provisionWindows run stopped. Fixed names only. */
export const ProvisionStage = z.enum([
  "configure",
  "start",
  "oobe-signal",
  "otp-login",
  "auth-cap",
  "checkpoint-present",
  "rotate",
  "prove",
  "setup-complete",
]);

/** What a failed run did with the VM it created. */
export const ProvisionCleanup = z.enum([
  "none",
  "removed",
  "disk-left",
  "turned-off",
  "left-running",
]);

/**
 * A failed provisionWindows reply, held to the combinations the script can
 * make: the password is rotated only just before the setup-complete stage,
 * and then nothing is cleaned up (the VM is kept); before rotation, cleanup
 * starts at left-running, so "none" cannot occur. Any other combination is
 * refused, and the caller gives the unresolved-password warning.
 */
export const ProvisionFailure = z.object({
  failed: ProvisionStage,
  rotated: z.boolean(),
  cleanup: ProvisionCleanup,
}).strict().refine(
  (f) =>
    f.rotated
      ? f.failed === "setup-complete" && f.cleanup === "none"
      : f.failed !== "setup-complete" && f.cleanup !== "none",
  { message: "failure fields disagree with each other" },
);

/** provisionWindows's two replies: the created VM, or a closed failure. */
export const ProvisionResponse = z.union([ProvisionFailure, VmCreatedRecord]);

/**
 * The warning for a provisioning reply that proves neither a rotated
 * password nor a removed disk: no reply, an unusable reply, or one whose
 * fields disagree. The original reason comes first.
 */
export function provisionUnresolvedMessage(e: unknown): string {
  const msg = e instanceof Error ? e.message : "provisionWindows failed";
  // Refused before this run created anything: the VM is not this run's,
  // and holds no one-time password from it. No deletion advice.
  if (msg.endsWith(": vm-already-exists")) {
    return `${msg}. A VM with that name existed before this run; this run ` +
      "created nothing, so do not delete that VM for this reason.";
  }
  return `${msg}. If this run created the VM (it did not exist before), ` +
    "provisioning may have stopped before the administrator password's " +
    "rotation was verified, and the one-time password may still be valid. " +
    REMEDY;
}

/** The cap on failed one-time-password logons, well below any lockout threshold. */
export const AUTH_FAILURE_CAP = 3;

/**
 * The cap on failed logon attempts of any kind after the guest's signal.
 *
 * Recognising an authentication failure depends on error text, which is
 * localised and not exhaustive (a locked-out account matches none of the
 * words). So unrecognised failures count too: the cap fails closed whatever
 * the host's language, and stays below the usual lockout threshold of 10.
 */
export const LOGON_ATTEMPT_CAP = 5;

const OTP_CLASSES = [
  "ABCDEFGHJKLMNPQRSTUVWXYZ",
  "abcdefghijkmnopqrstuvwxyz",
  "23456789",
  "-_.!#%+=",
];

function randomIndex(n: number): number {
  // Rejection sampling, so every index is equally likely.
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

/**
 * A random one-time administrator password: 32 characters with every
 * Windows complexity class present. It lives only in this process and in the
 * host request, and is rotated away before provisionWindows succeeds.
 */
export function oneTimePassword(): string {
  const all = OTP_CLASSES.join("");
  const chars = OTP_CLASSES.map((c) => c[randomIndex(c.length)]);
  while (chars.length < 32) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/** A fresh per-run nonce binding the guest's signals to this run. */
export function provisionNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Everything after the VM exists: boot, wait for the guest's credential-free
 * signal, log in with the one-time password, rotate to the caller's password,
 * prove the one-time password is rejected, then wait for setup to finish.
 *
 * Secrets travel only in $Data and reach the guest only through -ArgumentList,
 * never in script text, so script-block logging cannot capture them. Until
 * rotation is proven, any failure removes the VM and its disk, because the
 * one-time password is valid on that disk; the outcome is reported as fixed
 * names, never as remote text.
 */
const ProvisionScript = String.raw`
$stage = 'configure'
$rotated = $false
function Invoke-Guest($cred, [scriptblock]$block, [object[]]$argList) {
  try {
    $value = Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock $block -ArgumentList $argList -ErrorAction Stop
    return @{ kind = 'ok'; value = @($value) }
  } catch {
    $text = [string]$_.FullyQualifiedErrorId + ' ' + [string]$_.Exception.Message
    if ($text -match '(?i)credential|password|logon failure|user name') { return @{ kind = 'auth' } }
    return @{ kind = 'transport' }
  }
}
try {
  $timer = [Diagnostics.Stopwatch]::StartNew()
  Set-VM -VM $vm -AutomaticCheckpointsEnabled $false
  Enable-VMIntegrationService -VM $vm -Name 'Key-Value Pair Exchange'
  $stage = 'start'
  Start-VM -VM $vm
  $stage = 'oobe-signal'
  $system = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter ("Name='" + $vm.Id.Guid + "'")
  $seen = $false
  while (-not $seen -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $exchange = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_KvpExchangeComponent
    foreach ($item in @($exchange.GuestExchangeItems)) {
      try {
        $props = ([xml]$item).INSTANCE.PROPERTY
        $itemName = ($props | Where-Object { Test-SameText $_.NAME 'Name' }).VALUE
        $itemData = ($props | Where-Object { Test-SameText $_.NAME 'Data' }).VALUE
        if ((Test-SameText $itemName $Data.kvpName) -and (Test-SameText $itemData $Data.nonce)) { $seen = $true }
      } catch { <# an item that does not parse is not the setup signal: the wait goes on #> }
    }
    if (-not $seen) { Start-Sleep -Seconds 5 }
  }
  if (-not $seen) { throw 'stage' }
  $stage = 'otp-login'
  $otp = [pscredential]::new('Administrator', [Net.NetworkCredential]::new('', [string]$Data.otp).SecurePassword)
  $authFailures = 0
  $failures = 0
  $loggedIn = $false
  while (-not $loggedIn -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $attempt = Invoke-Guest $otp { $true } @()
    if (Test-SameText $attempt.kind 'ok') { $loggedIn = $true; break }
    $failures++
    if (Test-SameText $attempt.kind 'auth') { $authFailures++ }
    if ($authFailures -ge $Data.authFailureCap -or $failures -ge $Data.logonAttemptCap) {
      $stage = 'auth-cap'; throw 'stage'
    }
    Start-Sleep -Seconds (15 * $failures)
  }
  if (-not $loggedIn) { throw 'stage' }
  $stage = 'checkpoint-present'
  if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'stage' }
  $stage = 'rotate'
  $current = [pscredential]::new('Administrator', [Net.NetworkCredential]::new('', [string]$Data.adminPassword).SecurePassword)
  # Only a SecureString crosses to the guest: PowerShell Direct encrypts it in
  # transit, and no cmdlet on either side is handed the plaintext.
  $set = Invoke-Guest $otp {
    param([securestring]$pw)
    $ErrorActionPreference = 'Stop'
    $admin = @(Get-LocalUser | Where-Object { $_.SID.Value -match '^S-1-5-21-.+-500$' })
    if ($admin.Count -ne 1) { throw 'administrator' }
    Set-LocalUser -SID $admin[0].SID -Password $pw
    $true
  } @($current.Password)
  if (-not (Test-SameText $set.kind 'ok')) { throw 'stage' }
  $stage = 'prove'
  $probe = Invoke-Guest $otp { $true } @()
  if (-not (Test-SameText $probe.kind 'auth')) { throw 'stage' }
  $check = Invoke-Guest $current { $true } @()
  if (-not (Test-SameText $check.kind 'ok')) { throw 'stage' }
  $rotated = $true
  $stage = 'setup-complete'
  $done = $false
  while (-not $done -and $timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
    $state = Invoke-Guest $current {
      param([string]$nonce, [string]$marker)
      $scripts = Join-Path $env:WINDIR 'Setup\Scripts'
      $path = Join-Path $scripts $marker
      # SetupComplete.ps1 counts as gone only on a real not-found error: a
      # read that fails is not "removed" (it throws, and the wait goes on).
      $gone = $false
      try { $null = Get-Item -LiteralPath (Join-Path $scripts 'SetupComplete.ps1') -Force -ErrorAction Stop }
      catch [System.Management.Automation.ItemNotFoundException] { $gone = $true }
      (Test-Path -LiteralPath $path) -and [string]::Equals([IO.File]::ReadAllText($path), [string]$nonce, [StringComparison]::Ordinal) -and $gone
    } @($Data.nonce, $Data.doneMarker)
    if (Test-SameText $state.kind 'auth') { throw 'stage' }
    if ((Test-SameText $state.kind 'ok') -and ($state.value | Select-Object -Last 1) -eq $true) { $done = $true }
    else { Start-Sleep -Seconds 5 }
  }
  if (-not $done) { throw 'stage' }
} catch {
  $cleanup = 'none'
  if (-not $rotated) {
    $cleanup = 'left-running'
    try { Stop-VM -VM $vm -TurnOff -Force -ErrorAction Stop; $cleanup = 'turned-off' } catch { <# cleanup stays left-running, which is reported #> }
    try {
      Remove-VM -Force -VM $vm -ErrorAction Stop
      $cleanup = 'disk-left'
      Remove-Item -LiteralPath $diskPath -ErrorAction Stop
      # A search that fails must not read as "nothing left": it stops here
      # and the cleanup stays 'disk-left'.
      $left = @(Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction Stop |
        Where-Object { (Test-SameName $_.Extension '.vhdx') -or (Test-SameName $_.Extension '.avhdx') })
      if ($left.Count -eq 0) {
        $cleanup = 'removed'
        if (@([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) { [IO.Directory]::Delete($folder, $false) }
      }
    } catch { <# cleanup stays at its last stage, which is reported #> }
  }
  @{ failed = $stage; rotated = $rotated; cleanup = $cleanup } | ConvertTo-Json -Compress
  return
}
$vm = Get-VM -Id $vm.Id
$additional = @{}
`;

/** Build the provisionWindows host request. Secrets go only in data. */
export function provisionWindowsRequest(
  input: unknown,
  otp: string,
  nonce: string,
): StdinRequest {
  const { guest, timeoutSec, ...vm } = ProvisionWindowsArgsSchema.parse(input);
  const run = { nonce: ProvisionNonce.parse(nonce) };
  const oneTime = AdminPassword.parse(otp);
  if (oneTime === guest.adminPassword) {
    throw new Error("one-time password must differ from adminPassword");
  }
  return {
    data: {
      ...vm,
      secureBootTemplate: "MicrosoftWindows",
      unattend: renderUnattend({ ...guest, adminPassword: oneTime }),
      setupComplete: renderSetupComplete(guest, run),
      timeoutSec,
      nonce: run.nonce,
      kvpName: KVP_NONCE_NAME,
      doneMarker: DONE_MARKER,
      authFailureCap: AUTH_FAILURE_CAP,
      logonAttemptCap: LOGON_ATTEMPT_CAP,
      otp: oneTime,
      adminPassword: guest.adminPassword,
    },
    script: CreateVmScript + ProvisionScript + VmResultScript,
  };
}

const STAGE_TEXT: Record<z.infer<typeof ProvisionStage>, string> = {
  "configure": "configuring the new VM",
  "start": "starting the VM",
  "oobe-signal": "waiting for the guest's setup signal",
  "otp-login": "logging in with the one-time password",
  "auth-cap":
    "logging in with the one-time password (failed-logon cap reached)",
  "checkpoint-present": "checking for checkpoints (one exists)",
  "rotate": "setting the administrator password",
  "prove": "proving the one-time password is rejected",
  "setup-complete": "waiting for first-boot setup to finish",
};

const REMEDY = "Delete that VM and its system.vhdx: the one-time password " +
  "set during setup may still be valid on that disk.";

/** The fixed error text for a failed provisionWindows result. */
export function provisionFailureMessage(
  stage: z.infer<typeof ProvisionStage>,
  cleanup: z.infer<typeof ProvisionCleanup>,
  rotated: boolean,
): string {
  const at = STAGE_TEXT[stage];
  if (rotated) {
    return `provisionWindows: the administrator password was rotated, but ` +
      `${at} did not complete. The VM is kept for inspection.`;
  }
  if (cleanup === "removed") {
    return `provisionWindows failed while ${at}, before the administrator ` +
      `password's rotation was verified. The VM and its disk were removed.`;
  }
  if (cleanup === "disk-left") {
    return `provisionWindows failed while ${at}, before the administrator ` +
      `password's rotation was verified. The VM was removed, but a virtual ` +
      `disk in its ` +
      `folder could not be. Delete that VM's system.vhdx and any .avhdx ` +
      `beside it: the one-time password set during setup may still be ` +
      `valid on that disk.`;
  }
  const state = cleanup === "turned-off"
    ? "The VM was turned off but could not be removed."
    : "The VM could not be turned off or removed.";
  return `provisionWindows failed while ${at}, before the administrator ` +
    `password's rotation was verified. ${state} ${REMEDY}`;
}

async function provisionWindows(
  input: z.infer<typeof ProvisionWindowsArgsSchema>,
  ctx: Ctx,
) {
  const args = ProvisionWindowsArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = provisionWindowsRequest(
    args,
    oneTimePassword(),
    provisionNonce(),
  );
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec + 300 },
      "",
      ctx.signal,
      request,
    );
  } catch (e) {
    throw new Error(provisionUnresolvedMessage(e));
  }
  // One rule: unless the reply proves that the password was rotated or the
  // disk was removed, the error gives the unresolved-password warning. Success
  // and failure are parsed whole, as one closed union, before any field is
  // read; a reply that does not parse, or whose fields disagree, proves
  // neither.
  let result: z.infer<typeof ProvisionResponse>;
  try {
    result = parseRow(
      ProvisionResponse,
      oneEnvelope(raw, "provisionWindows"),
      "provisionWindows reply",
    );
    // A success reply about another VM proves nothing about this one.
    if (!("failed" in result) && !sameName(result.name, args.vmName)) {
      throw new Error("VM result target mismatch");
    }
  } catch (e) {
    throw new Error(provisionUnresolvedMessage(e));
  }
  if ("failed" in result) {
    throw new Error(
      provisionFailureMessage(result.failed, result.cleanup, result.rotated),
    );
  }
  return await writeProvisionVm(g, args.vmName, result, ctx);
}

/** provisionLinux's success reply: the VM record and what was set. */
export const LinuxVmCreatedRecord = VmCreatedRecord.extend({
  secureBoot: z.enum(["On", "Off"]),
  secureBootTemplate: z.literal("MicrosoftUEFICertificateAuthority")
    .nullable(),
  nestedVirtualization: z.boolean(),
  automaticCheckpoints: z.literal(false),
  seedPath: WindowsPath,
}).strict();

/** The host request for provisionLinux. The seed travels only in $Data. */
export function provisionLinuxRequest(
  input: unknown,
  instanceId: string,
): StdinRequest {
  const args = ProvisionLinuxArgsSchema.parse(input);
  const seed = renderLinuxSeed(args.guest, instanceId);
  const { guest: _guest, ...rest } = args;
  return {
    data: { ...rest, metaData: seed.metaData, userData: seed.userData },
    script: ProvisionLinuxScript,
  };
}

/**
 * Create the VM, its system disk and its seed disk, then set firmware,
 * memory, processor and checkpoints. The VM stays Off. On any failure it
 * removes what it created (VM, system.vhdx, seed.vhdx, an empty folder) and
 * rethrows; the base image is never touched.
 *
 * The seed is a small FAT32 disk with the volume label CIDATA and the files
 * meta-data and user-data, which cloud-init's NoCloud source reads. It is
 * made with the host's own disk cmdlets: no ISO tool and no upload.
 */
const ProvisionLinuxScript = PathPresence + PsText + FileIdentity +
  FolderCase + CasePath + String.raw`
$ProgressPreference = 'SilentlyContinue'
$name = $Data.vmName
if (@(Get-VM -ErrorAction Stop | Where-Object { Test-SameName $_.Name $name }).Count -ne 0) { throw 'VM already exists' }
if (@(Get-VMSwitch -ErrorAction Stop | Where-Object { Test-SameName $_.Name $Data.switchName }).Count -ne 1) {
  throw 'switch does not exist'
}
$root = (Get-VMHost).VirtualMachinePath
if ($name -match '[\\/:<>|"?*]' -or $name.EndsWith('.', [StringComparison]::Ordinal)) { throw 'VM name is not a safe directory component' }
$folder = Join-Path $root $name
Assert-CaseInsensitivePath $folder
Assert-CaseInsensitivePath $Data.baseImage
if (Test-Present $folder) { throw 'VM folder already exists' }
# A copy of a differencing disk still needs its parent, so delete would
# refuse its disks (base-disk-in-chain). Copy mode takes a standalone disk only.
if ((Test-SameText $Data.diskMode 'copy') -and (Get-VHD -Path $Data.baseImage).ParentPath) {
  throw 'copy mode needs a base image without a parent disk'
}
$diskPath = Join-Path $folder 'system.vhdx'
$seedPath = Join-Path $folder 'seed.vhdx'
$parentPath = $null
$folderCreated = $false
$created = $false
$seedCreated = $false
$seedMounted = $false
$vm = $null
try {
  New-Item -Path $folder -ItemType Directory | Out-Null
  $folderCreated = $true
  # Set before each disk is made: the folder is new, so any file at these
  # paths is this run's, also a partial copy or a disk whose read failed.
  $created = $true
  if (Test-SameText $Data.diskMode 'differencing') {
    New-VHD -Path $diskPath -ParentPath $Data.baseImage -Differencing | Out-Null
    $parentPath = (Get-VHD -Path $diskPath).ParentPath
  } else {
    Copy-Item -LiteralPath $Data.baseImage -Destination $diskPath
    if ((Get-VHD -Path $diskPath).ParentPath) { throw 'copied system disk has a parent disk' }
  }
  $seedCreated = $true
  New-VHD -Path $seedPath -SizeBytes 256MB -Dynamic | Out-Null
  $mounted = Mount-VHD -Path $seedPath -NoDriveLetter -PassThru
  $seedMounted = $true
  Initialize-Disk -Number $mounted.DiskNumber -PartitionStyle MBR
  $partition = New-Partition -DiskNumber $mounted.DiskNumber -UseMaximumSize -AssignDriveLetter
  Format-Volume -Partition $partition -FileSystem FAT32 -NewFileSystemLabel 'CIDATA' -Confirm:$false -Force | Out-Null
  $letter = (Get-Partition -DiskNumber $mounted.DiskNumber -PartitionNumber $partition.PartitionNumber).DriveLetter
  if (-not $letter) { throw 'seed volume got no drive letter' }
  $utf8 = [System.Text.UTF8Encoding]::new($false)
  [IO.File]::WriteAllText(($letter + ':\meta-data'), $Data.metaData, $utf8)
  [IO.File]::WriteAllText(($letter + ':\user-data'), $Data.userData, $utf8)
  Dismount-VHD -Path $seedPath
  $seedMounted = $false
  $vm = New-VM -Name $name -Path $root -Generation 2 -VHDPath $diskPath -SwitchName $Data.switchName -MemoryStartupBytes ($Data.memoryGb * 1GB)
  Add-VMHardDiskDrive -VM $vm -Path $seedPath
  $systemDrive = @(Get-VMHardDiskDrive -VM $vm | Where-Object { Test-SameName $_.Path $diskPath })
  if ($systemDrive.Count -ne 1) { throw 'system disk drive not found' }
  if (Test-SameText $Data.secureBoot 'off') {
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $systemDrive[0]
  } else {
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate 'MicrosoftUEFICertificateAuthority' -FirstBootDevice $systemDrive[0]
  }
  Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
  Set-VMProcessor -VM $vm -Count $Data.cpuCount -ExposeVirtualizationExtensions ([bool]$Data.nestedVirtualization)
  if ([bool]$Data.nestedVirtualization) {
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
  } else {
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false
  }
  Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface'
  $vm = Get-VM -Id $vm.Id
  # Read back what was set: a zero exit is not proof.
  $firmware = Get-VMFirmware -VM $vm
  $secureBoot = $firmware.SecureBoot.ToString()
  $wantBoot = if (Test-SameText $Data.secureBoot 'off') { 'Off' } else { 'On' }
  if (-not (Test-SameName $secureBoot $wantBoot)) { throw 'Secure Boot read-back differs' }
  $nested = [bool](Get-VMProcessor -VM $vm).ExposeVirtualizationExtensions
  if ($nested -xor [bool]$Data.nestedVirtualization) { throw 'nested virtualization read-back differs' }
  if ((Get-VMMemory -VM $vm).DynamicMemoryEnabled) { throw 'dynamic memory read-back differs' }
  if ($vm.AutomaticCheckpointsEnabled) { throw 'automatic checkpoints read-back differs' }
  if (@(Get-VMSnapshot -VM $vm).Count -ne 0) { throw 'new VM has checkpoints' }
  $template = $null
  if (Test-SameText $wantBoot 'On') {
    $template = [string]$firmware.SecureBootTemplate
    if (-not (Test-SameName $template 'MicrosoftUEFICertificateAuthority')) { throw 'Secure Boot template read-back differs' }
    # Matched ignoring case, as Hyper-V names are; report the one spelling.
    $template = 'MicrosoftUEFICertificateAuthority'
  }
  $first = @($firmware.BootOrder)[0]
  if ($null -eq $first -or $null -eq $first.Device -or -not (Test-SameName ([string]$first.Device.Path) $diskPath)) {
    throw 'boot order read-back differs'
  }
  if ([bool]$Data.nestedVirtualization -and -not (Test-SameText $vm.AutomaticStopAction.ToString() 'ShutDown')) {
    throw 'automatic stop action read-back differs'
  }
} catch {
  if ($seedMounted) { try { Dismount-VHD -Path $seedPath } catch { <# cleanup goes on; the first error is rethrown #> } }
  if ($vm) { Remove-VM -Force -VM $vm }
  if ($seedCreated -and (Test-Present $seedPath)) { Remove-Item -LiteralPath $seedPath }
  if ($created -and (Test-Present $diskPath)) { Remove-Item -LiteralPath $diskPath }
  if ($folderCreated -and (Test-Path -LiteralPath $folder -PathType Container) -and
      @([IO.Directory]::EnumerateFileSystemEntries($folder)).Count -eq 0) {
    [IO.Directory]::Delete($folder, $false)
  }
  throw
}
$additional = @{
  secureBoot = $wantBoot; secureBootTemplate = $template
  nestedVirtualization = $nested; automaticCheckpoints = $false
  seedPath = [string]$seedPath
}
` + VmResultScript;

async function provisionLinux(
  input: z.infer<typeof ProvisionLinuxArgsSchema>,
  ctx: Ctx,
) {
  const args = ProvisionLinuxArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    g,
    "",
    ctx.signal,
    provisionLinuxRequest(args, provisionNonce()),
  );
  const record = parseRow(
    LinuxVmCreatedRecord,
    oneEnvelope(raw, "provisionLinux"),
    "provisionLinux reply",
  );
  if (record.secureBoot !== (args.secureBoot === "off" ? "Off" : "On")) {
    throw new Error("provisionLinux: Secure Boot differs from the request");
  }
  if ((record.secureBootTemplate === null) !== (args.secureBoot === "off")) {
    throw new Error("provisionLinux: Secure Boot template differs");
  }
  if (record.nestedVirtualization !== args.nestedVirtualization) {
    throw new Error("provisionLinux: nested virtualization differs");
  }
  return await writeProvisionVm(g, args.vmName, record, ctx);
}

/**
 * The IPv4 addresses the host's neighbour (ARP) table holds for the VM's MAC
 * addresses, each once. Only usable entries count (not Unreachable or
 * Incomplete), and link-local, loopback and zero addresses never do. The
 * table is listed whole with errors stopping, so a failed read is an error,
 * not "no address". The caller refuses more than one.
 */
export const FindNeighborAddress = String.raw`
function Format-Mac([string]$mac) {
  if (-not [regex]::IsMatch($mac, '^[0-9A-Fa-f]{12}$')) { return $null }
  $u = $mac.ToUpperInvariant()
  return [string]::Join('-', @(0, 2, 4, 6, 8, 10 | ForEach-Object { $u.Substring($_, 2) }))
}
function Find-NeighborAddress($vm) {
  $macs = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { Format-Mac ([string]$_.MacAddress) } |
    Where-Object { $_ -and -not (Test-SameText $_ '00-00-00-00-00-00') })
  if ($macs.Count -eq 0) { return @() }
  $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
  foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
    if (-not (Test-TextIn ([string]$n.LinkLayerAddress).ToUpperInvariant() $macs)) { continue }
    if (-not (Test-TextIn ([string]$n.State) @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent'))) { continue }
    $a = [string]$n.IPAddress
    if (-not [regex]::IsMatch($a, '^\d{1,3}(\.\d{1,3}){3}$') -or [regex]::IsMatch($a, '^(169\.254|127\.|0\.)')) { continue }
    [void]$seen.Add($a)
  }
  return @($seen)
}
`;

/**
 * waitReady's three replies. Each is closed, and their keys differ, so exactly
 * one can match: ready (a full VM record), a failed heartbeat (one of the
 * failure names only), or a timeout (which condition, and the last heartbeat
 * seen, which may be any bounded text or none).
 */
export const WaitReadyResponse = z.union([
  VmReadyRecord,
  z.object({
    failed: z.literal(true),
    heartbeat: z.enum(FAILED_HEARTBEATS),
  }).strict(),
  z.object({
    timeout: z.enum(["heartbeat", "ipv4", "tcp"]),
    heartbeat: RemoteText(64).nullable(),
  }).strict(),
  z.object({
    ambiguous: z.literal(true),
    heartbeat: RemoteText(64).nullable(),
  }).strict(),
]);

/**
 * Classify only exact Hyper-V heartbeat names, from the same lists the
 * waitReady script and its strict reply schema use.
 */
export function classifyHeartbeat(
  value: unknown,
): "ready" | "waiting" | "failed" {
  if ((READY_HEARTBEATS as readonly unknown[]).includes(value)) return "ready";
  if ((FAILED_HEARTBEATS as readonly unknown[]).includes(value)) {
    return "failed";
  }
  return "waiting";
}

async function waitReady(input: z.infer<typeof WaitReadyArgsSchema>, ctx: Ctx) {
  const args = WaitReadyArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const request = {
    data: {
      ...args,
      readyHeartbeats: READY_HEARTBEATS,
      failedHeartbeats: FAILED_HEARTBEATS,
    },
    script: String.raw`
$ProgressPreference = 'SilentlyContinue'
` + FindNeighborAddress + RESOLVE_ONE_VM_FROM_DATA + String.raw`$vmId = $vm.Id
$timer = [Diagnostics.Stopwatch]::StartNew()
$condition = 'heartbeat'
while ($timer.Elapsed.TotalSeconds -lt $Data.timeoutSec) {
  $vm = Get-VM -Id $vmId
  $heartbeat = [string]$vm.Heartbeat
  if (Test-TextIn $heartbeat $Data.failedHeartbeats) {
    @{ heartbeat = $heartbeat; failed = $true } | ConvertTo-Json -Compress
    return
  }
  if (Test-TextIn $heartbeat $Data.readyHeartbeats) {
    $condition = 'ipv4'
    $ip = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { $_.IPAddresses } |
      Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^(169\.254|127\.|0\.)' } |
      Select-Object -First 1)
    $source = 'kvp'
    if (-not $ip.Count -and (Test-SameText $Data.addressFrom 'kvp-or-neighbor')) {
      $found = @(Find-NeighborAddress $vm)
      if ($found.Count -gt 1) { @{ ambiguous = $true; heartbeat = $heartbeat } | ConvertTo-Json -Compress; return }
      $ip = $found
      $source = 'neighbor'
    }
    if ($ip.Count) {
      $condition = 'tcp'
      if (-not $Data.tcpPort -or (Test-NetConnection -ComputerName $ip[0] -Port $Data.tcpPort -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        $diskPath = Get-VMHardDiskDrive -VM $vm | Select-Object -First 1 -ExpandProperty Path
        $parentPath = if ($diskPath) { (Get-VHD -Path $diskPath).ParentPath } else { $null }
        $additional = @{ ipv4 = $ip[0]; heartbeat = $heartbeat; elapsedMs = $timer.ElapsedMilliseconds }
        if (Test-SameText $source 'neighbor') { $additional.addressSource = 'neighbor' }
        break
      }
    }
  } else { $condition = 'heartbeat' }
  Start-Sleep -Seconds 2
}
if (-not $additional) { @{ timeout = $condition; heartbeat = $heartbeat } | ConvertTo-Json -Compress; return }
` + VmResultScript,
  };
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec + 15 },
    "",
    ctx.signal,
    request,
  );
  // Parsed whole, as one closed union of mutually exclusive replies, before
  // anything is classified or written.
  const result = parseRow(
    WaitReadyResponse,
    oneEnvelope(raw, "waitReady"),
    "waitReady reply",
  );
  if ("failed" in result) {
    throw new Error(`waitReady failed on heartbeat ${result.heartbeat}`);
  }
  if ("timeout" in result) {
    throw new Error(`waitReady timed out waiting for ${result.timeout}`);
  }
  if ("ambiguous" in result) {
    throw new Error(
      "waitReady refused: the host's neighbour table holds more than one " +
        "IPv4 address for this VM's MAC address",
    );
  }
  return await writeProvisionVm(g, args.vmName, result, ctx);
}

/** Prepare the PowerShell Direct request, carrying credentials only in data. */
export function guestExecRequest(input: unknown): StdinRequest {
  const args = GuestExecArgsSchema.parse(input);
  return {
    data: args,
    script: RESOLVE_ONE_VM_FROM_DATA +
      String
        .raw`$secure = [Net.NetworkCredential]::new('', [string]$Data.password).SecurePassword
$cred = [pscredential]::new($Data.user, $secure)
Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $Data.script, $secure -ScriptBlock {
  param([string]$text, [Security.SecureString]$secret)
  # The password's forms, as the host scrubs them (shapeExecRecord), are
  # removed from each output line BEFORE the cap, so the cap cannot cut a
  # form in half and leave its start. They are made here from the
  # SecureString, so the password is never a plain cmdlet argument.
  # Built with .NET and a foreach statement only: a cmdlet such as
  # Where-Object would show the forms to module logging as pipeline input.
  $plain = [Net.NetworkCredential]::new('', $secret).Password
  $forms = [Collections.Generic.List[string]]::new()
  foreach ($f in @(
      $plain,
      [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain)),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain)),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain + 'AdministratorPassword')),
      [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain + 'Password')))) {
    if ($f.Length -gt 0) { $forms.Add($f) }
  }
  $status = 0
  $global:LASTEXITCODE = 0
  $limit = 524288
  $items = @()
  try {
    # No cmdlet and no function gets the raw output: an assignment collects
    # it (2>&1, so error records too) and a foreach statement walks it. A
    # pipeline into ForEach-Object would show each raw line to module
    # logging before the scrub. The whole output is in guest memory until
    # the script ends. A script that stops with a terminating error keeps
    # none of its output.
    $items = & ([scriptblock]::Create($text)) 2>&1
    if ($LASTEXITCODE) { $status = $LASTEXITCODE }
  } catch { $status = 1; $items = @() }
  $buffer = [Text.StringBuilder]::new()
  $truncated = $false
  foreach ($item in @($items)) {
    if ($item -is [Management.Automation.ErrorRecord]) { $status = 1 }
    # The scrub, with .NET only, BEFORE the cap.
    $line = [string]$item
    foreach ($f in $forms) { $line = $line.Replace($f, '[redacted]') }
    $remaining = $limit - $buffer.Length
    if ($line.Length + 1 -gt $remaining) { $truncated = $true }
    if ($remaining -gt 0) {
      $value = $line + [char]10
      [void]$buffer.Append($value, 0, [Math]::Min($remaining, $value.Length))
    }
  }
  # The cap keeps the head, never the tail, so only the end can hold a cut
  # form: after a cut, drop any tail that is the start of a form, of any
  # length (more than needed, never less).
  $output = $buffer.ToString()
  if ($truncated) {
    $changed = $true
    while ($changed) {
      $changed = $false
      foreach ($f in $forms) {
        for ($k = [Math]::Min($f.Length - 1, $output.Length); $k -ge 1; $k--) {
          if ($output.EndsWith($f.Substring(0, $k), [StringComparison]::Ordinal)) {
            $output = $output.Substring(0, $output.Length - $k)
            $changed = $true
            break
          }
        }
      }
    }
  }
  # A password can contain the replacement text, so a replacement can make
  # a form again: if any form remains, the whole output is dropped.
  foreach ($f in $forms) {
    if ($output.Contains($f)) { $output = ''; break }
  }
  @{ output = $output; exitStatus = $status; truncated = $truncated } | ConvertTo-Json -Compress
}
`,
  };
}

/** Every form of a password the scrub knows (the guest makes the same list). */
export function passwordForms(password: string): string[] {
  return [
    password,
    btoa(
      Array.from(
        new TextEncoder().encode(password),
        (byte) => String.fromCharCode(byte),
      ).join(""),
    ),
    encodeCommand(password),
    encodeUnattendPassword(password, "AdministratorPassword"),
    encodeUnattendPassword(password, "Password"),
  ].filter((f) => f.length > 0);
}

/**
 * Drop any tail of `text` that is the start of a form, of any length, until
 * none is left. Used after a cut: it drops more than needed, never less.
 */
export function dropTrailingPrefix(text: string, forms: string[]): string {
  let out = text;
  let changed = true;
  while (changed) {
    changed = false;
    for (const f of forms) {
      for (let k = Math.min(f.length - 1, out.length); k >= 1; k--) {
        if (out.endsWith(f.slice(0, k))) {
          out = out.slice(0, out.length - k);
          changed = true;
          break;
        }
      }
    }
  }
  return out;
}

/**
 * Prepare an exec record for storage: drop the output unless storeOutput is
 * set, and scrub every known form of the supplied password from it. The
 * guest already scrubbed before its cap; this repeats it, and after a cut
 * also drops a trailing start of a form, in case a guest did not.
 */
export function shapeExecRecord(
  record: { output?: string; truncated?: boolean },
  args: { password: string; storeOutput: boolean },
): void {
  if (!args.storeOutput) {
    delete record.output;
  }
  if (record.output === undefined) return;
  const forms = passwordForms(args.password);
  for (const value of forms) {
    record.output = record.output.replaceAll(value, "[redacted]");
  }
  if (record.truncated) {
    record.output = dropTrailingPrefix(record.output, forms);
  }
  // A password can contain "[redacted]", so a replacement can make a form
  // again: if any form remains, the whole output is dropped.
  if (forms.some((f) => record.output!.includes(f))) record.output = "";
}

async function guestExec(input: z.infer<typeof GuestExecArgsSchema>, ctx: Ctx) {
  const args = GuestExecArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec },
    "",
    ctx.signal,
    guestExecRequest(args),
  );
  const reply = parseRow(
    ExecReply,
    oneEnvelope(raw, "guestExec"),
    "guestExec reply",
  );
  const record = ExecSchema.parse({ ...reply, vmName: args.vmName });
  shapeExecRecord(record, args);
  return [
    await ctx.writeResource(
      "exec",
      await resourceId(targetKey(g), "exec", args.vmName, crypto.randomUUID()),
      record,
    ),
  ];
}

/** Render the VM deletion command after validating the requested target. */
export function renderDeleteScript(input: unknown): string {
  const args = DeleteArgsSchema.parse(input);
  assertDeleteConfirmed(args.vmName, args.confirmName);
  // Disk removal reports per file. It used to run with -ErrorAction
  // SilentlyContinue while the method logged "disks removed" and threw the
  // result object away, so a disk that could not be deleted -- locked, in use,
  // on a disconnected volume -- was indistinguishable from one that was.
  return `# Everything before Remove-VM runs in one try. Each guard throws a fixed
# verdict, hyperv-delete:<code>, and the catch below passes only that code on
# (any other failure becomes pre-check-failed), so classifyRemote can tell the
# operator which guard fired. Before this, every refusal here reached the
# caller as "unclassified".
try {
${resolveOneVm(args.vmName)}
$allowForce = ${args.confirmForcePowerOff ? "$true" : "$false"}
$allowBase = ${args.allowBaseDisk ? "$true" : "$false"}
${
    args.deleteDisks
      ? `${PathPresence}${VmDrivePaths}${FileIdentity}${FolderCase}${CasePath}${DiskChain}
# Disks are compared by file identity in every check below. A failure to read
# one is a refusal, never "not shared".
function Get-DiskIdentity([string]$p) {
  try { return Get-FileIdentity $p } catch { throw "hyperv-delete:disk-identity-unreadable" }
}
# Get-DiskChain with its fixed errors turned into this script's verdicts.
function Get-DeleteChain([string]$p) {
  try { return ,(Get-DiskChain $p) } catch {
    $why = [string]$_.Exception.Message
    if (Test-SameText $why 'disk chain too deep') { throw "hyperv-delete:disk-chain-too-deep" }
    if (Test-SameText $why 'disk chain is cyclic') { throw "hyperv-delete:disk-chain-cyclic" }
    if (Test-SameText $why 'file identity unreadable') { throw "hyperv-delete:disk-identity-unreadable" }
    throw "hyperv-delete:disk-chain-unreadable"
  }
}
# Get-VMHardDiskDrive reports the file the drive is CURRENTLY attached to.
# The moment a VM has a checkpoint, Hyper-V repoints that drive at an
# automatic differencing disk (.avhdx) and the base .vhdx -- the file holding
# the data anyone cares about -- becomes a read-only parent further up the
# chain. So on any checkpointed VM this list named the wrong files: the
# .avhdx, which Remove-VM was about to clean up anyway (reporting a false
# deletion failure for a file already gone), while the real disk was never in
# the set at all and would have survived, orphaned and unaccounted for, with
# the method still reporting success.
#
# Collect each attached disk AND every parent behind it, so the set is the
# storage this VM actually owns. Shared and self-duplicate checks below then
# apply to the whole chain, which is what stops a base disk another VM
# depends on from going with it.
#
# But a chain does not only lead to storage this VM owns. A differencing disk
# made from a golden image names that image as its parent, and when no other
# VM had the image attached, nothing here protected it: it joined the
# deletion set (seen live, 2026-12-06). So a parent counts as this VM's own
# only when Hyper-V made the child as a checkpoint disk (.avhdx) and it sits
# in the same folder. Any other parent is a base disk: the delete refuses,
# before anything is touched, unless allowBaseDisk was given.
function Normalise-Path([string]$p) {
  try { return [System.IO.Path]::GetFullPath($p) } catch { return $p }
}
function Test-OwnParent([string]$child, [string]$parent) {
  # Ordinal: a linguistic compare ignores characters such as a soft hyphen,
  # so another extension could pass as Hyper-V's own .avhdx.
  if (-not (Test-SameName ([System.IO.Path]::GetExtension($child)) '.avhdx')) { return $false }
  # The same folder by file identity, not by path text.
  $childDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $child))
  $parentDir = [System.IO.Path]::GetDirectoryName((Normalise-Path $parent))
  return (Test-SameText (Get-DiskIdentity $childDir) (Get-DiskIdentity $parentDir))
}
$disks = @()
foreach ($attached in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | Select-Object -ExpandProperty Path)) {
  if (-not $attached) { continue }
  $chain = Get-DeleteChain $attached
  # Every own disk: not under a case-sensitive folder (one rule for paths).
  foreach ($link in $chain) {
    try { Assert-CaseInsensitivePath $link.path } catch {
      if (Test-SameText ([string]$_.Exception.Message) 'path is under a case-sensitive folder') { throw "hyperv-delete:disk-path-case-sensitive" }
      throw "hyperv-delete:case-sensitivity-unreadable"
    }
  }
  for ($i = 0; $i -lt $chain.Count; $i++) {
    # Judge each parent before it joins the set: a base disk never does.
    if ($i -gt 0 -and -not $allowBase -and -not (Test-OwnParent $chain[$i - 1].path $chain[$i].path)) {
      throw "hyperv-delete:base-disk-in-chain"
    }
    $disks += $chain[$i].path
  }
}
# NOT deduplicated here. The self-duplicate guard below exists to notice the
# same file attached twice, and collapsing the list first made that guard
# structurally incapable of ever firing -- it would have been reading a list
# with the duplicates already removed.
# A VHDX can be attached to more than one VM -- shared disks, differencing
# chains, or simply the same file added twice. Deleting this VM's disks would
# then destroy storage another machine is still using, and Remove-Item has no
# idea it is doing that. Collect every path attached to any OTHER VM and treat
# those as untouchable.
function Get-OtherDiskSet {
  # Normalise before comparing. Two spellings of one file -- a relative
  # segment, a trailing slash, different case on a case-insensitive volume --
  # are the same storage, and a plain string compare calls them different and
  # deletes one of them.
  $set = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
  # Attached paths are not the whole story. A differencing disk names a
  # PARENT, and that parent is storage another VM depends on just as directly
  # -- deleting it destroys the child. Walk each chain to its root, with a
  # depth bound so a corrupt or circular chain cannot spin here forever.
  # Each other VM's disks follow Get-VmDrivePaths, the rule Find-AttachedDisk
  # uses: current drives AND every checkpoint's drives, since a disk only a
  # checkpoint keeps is what that VM needs to restore it. Other VMs are
  # selected by ID, not name: Hyper-V allows two VMs with one name, and a
  # name compare would skip the second one's disks. Any enumeration error
  # throws (fail closed); nothing is skipped silently.
  $paths = @(foreach ($other in @(Get-VM -ErrorAction Stop | Where-Object { $_.Id -ne $vm.Id })) {
    Get-VmDrivePaths $other
  })
  foreach ($p in $paths) {
    # A pass-through (physical) disk has no Path -- it is addressed by disk
    # number -- so there is no file to protect and nothing to walk. Skipping
    # it is correct; feeding $null to Get-VHD is a parameter-binding failure
    # that the fail-closed catch below would turn into a host-wide refusal to
    # delete ANY VM's disks, for a disk that was never a file.
    if (-not $p) { continue }
    # Get-DeleteChain fails CLOSED: a chain too long, cyclic or unreadable
    # refuses, because deleting from a set known to be incomplete is how a
    # base disk another VM depends on gets deleted.
    foreach ($link in (Get-DeleteChain $p)) { [void]$set.Add($link.id) }
  }
  # The unary comma is load-bearing. A bare return lets PowerShell ENUMERATE
  # the HashSet on the way out, so the caller receives null, a bare string, or
  # an array depending on how many items it held -- and Contains() on an
  # array is case-SENSITIVE, which silently undoes the normalisation this
  # function exists for. Wrapping in a single-element array suppresses that.
  return ,$set
}
$othersDisks = Get-OtherDiskSet
$shared = @($disks | Where-Object { $othersDisks.Contains((Get-DiskIdentity $_)) })
# The same file attached twice to THIS VM is the other half of the promise the
# README makes, and it was never implemented. Left undetected, the first pass
# deletes the file and the second reports a failure for a disk that is already
# gone -- after Remove-VM has run, so there is nothing left to abort into.
$selfSeen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::Ordinal)
$selfDup = @()
foreach ($d in $disks) {
  $n = Get-DiskIdentity $d
  if (-not $selfSeen.Add($n)) { $selfDup += $n }
}
# No collapse is needed: the guard above refuses any file seen twice (by
# identity, so two spellings of one file too), so each disk is in the list
# once.
# Each disk's identity, read now: after Remove-VM a file Hyper-V cleaned up
# is gone and has no identity to read.
$diskIds = @($disks | ForEach-Object { Get-DiskIdentity $_ })
# Order matters: once Remove-VM has run, the attachment information this
# check depends on no longer exists, so a shared disk would be undetectable
# at exactly the moment it is about to be deleted. It also runs before the
# power-off, so a refused delete no longer cuts a running VM's power first.
if ($shared.Count -gt 0) {
  throw "hyperv-delete:shared-disk"
}
if ($selfDup.Count -gt 0) {
  throw "hyperv-delete:disk-attached-twice"
}`
      : "# Disks are staying: no chain is walked and no ownership judged. An\n# unreadable VHD chain must not block an operation that never asked to\n# touch a disk."
  }
$state = $vm.State.ToString()
# The acknowledgement is enforced HERE, not only before the call. Checking
# state in one SSH round trip and powering off in a later one leaves a window
# where a VM starts in between -- and the old script then cut its power
# regardless of what the caller had agreed to. The host makes this decision
# with the state it has at that instant.
if (-not (Test-SameText $state 'Off')) {
  if (-not $allowForce) {
    throw "hyperv-delete:vm-running-unconfirmed"
  }
  try { Stop-VM -VM $vm -TurnOff -Force } catch { throw "hyperv-delete:power-off-failed" }
}
} catch {
  $why = [string]$_.Exception.Message
  if ($why -match '^hyperv-delete:([a-z-]+)$') { throw $why }
  if ($why.StartsWith('expected exactly one VM', [StringComparison]::Ordinal)) { throw "hyperv-delete:vm-not-unique" }
  throw "hyperv-delete:pre-check-failed"
}
try { Remove-VM -VM $vm -Force } catch { throw "hyperv-delete:remove-vm-failed" }
$results = @()
${
    args.deleteDisks
      ? `# Re-check ownership immediately before each delete, not once up front. The
# earlier snapshot cannot be atomic -- another VM can attach a disk in the
# window -- so the window is made as small as this transport allows rather
# than pretended away. A disk that became shared since the snapshot is
# refused here and reported, not removed.
for ($i = 0; $i -lt $disks.Count; $i++) {
  $d = $disks[$i]
  $ok = $false
  # Per iteration, not once before the loop. A single snapshot ahead of the
  # loop is the same non-atomic check this was supposed to replace, just
  # slightly later -- and the window grows with every disk deleted.
  # Past the point of no return, this loop must never THROW. Get-OtherDiskSet
  # fails closed by design -- an unreadable differencing chain refuses rather
  # than guesses -- which is right BEFORE Remove-VM and catastrophic after it:
  # a transient Get-VHD failure on some unrelated VM's storage would abort the
  # whole script with the VM already gone and disks already deleted, returning
  # nothing but a generic transport error. The caller would not learn the VM
  # was destroyed, nor which disks went with it. So here a failed re-check
  # means "do not delete this one", recorded and reported, not "abandon
  # everything mid-way".
  # One read decides: absent (already gone, as Hyper-V's own cleanup leaves
  # automatic differencing disks), or present and then checked. Only a
  # present file that passes both checks reaches Remove-Item; there is no
  # second presence read that could let an unchecked file through.
  $blocked = $false
  $gone = $false
  try {
    if (-not (Test-Present $d)) {
      $gone = $true
    } else {
      # The file at this path NOW, not the one read before Remove-VM: if the
      # path leads to another file, or another VM uses it, it is not removed.
      $now = Get-DiskIdentity $d
      if (-not (Test-SameText $now $diskIds[$i])) { $blocked = $true }
      $current = Get-OtherDiskSet
      if ($current.Contains($now)) { $blocked = $true }
    }
  } catch {
    # Any failure in the checks: this disk is not removed (and this loop,
    # past the point of no return, does not throw).
    $blocked = $true
  }
  if ($blocked) {
    $ok = $false
  } elseif ($gone) {
    $ok = $true
  } else {
    try { Remove-Item -LiteralPath $d -Force -ErrorAction Stop; $ok = $true } catch { $ok = $false }
    # Verify absence rather than trusting the call: this can only turn a
    # claimed success into a failure, never the reverse.
    try { if (Test-Present $d) { $ok = $false } } catch { $ok = $false }
  }
  $results += [pscustomobject]@{ index = $i; removed = $ok }
}`
      : ""
  }
[pscustomobject]@{ diskCount = ${
    args.deleteDisks ? "$disks.Count" : "0"
  }; results = @($results) } | ConvertTo-Json -Depth 4 -Compress`
    .trim();
}

async function deleteVm(args: z.infer<typeof DeleteArgsSchema>, ctx: Ctx) {
  assertDeleteConfirmed(args.vmName, args.confirmName);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const before = await vmState(g, args.vmName, ctx.signal);
  if (before === null) throw new Error(`no VM named ${args.vmName}`);

  // A courtesy pre-check: it fails fast with a clear message before anything
  // is touched. It is NOT the guard -- a VM can start between this call and
  // the delete script, so the binding refusal lives inside that script, on
  // the host, using the state it sees at the moment it acts.
  if (before !== "Off" && !args.confirmForcePowerOff) {
    throw new Error(
      `${args.vmName} is ${
        safeState(before)
      }. Deleting it cuts power with no graceful ` +
        `shutdown, risking the guest filesystem. Stop it first, or pass ` +
        `confirmForcePowerOff to accept that.`,
    );
  }

  // Over stdin, through the fixed launcher: with deleteDisks the script is
  // far longer than the Windows command line accepts. It carries no secrets,
  // so the request has no data.
  const ps = renderDeleteScript(args);
  const envelope = parseRow(
    DiskDeleteEnvelope,
    oneEnvelope(
      await runPowerShell(g, "", ctx.signal, { script: ps, data: {} }),
      "disk deletion",
    ),
    "disk deletion envelope",
  );

  // The disk results are reconciled FIRST, so no message below can claim an
  // accounting the reply does not support. diskProblem is the first thing
  // wrong with them, or null.
  let diskProblem: string | null = null;
  const results = envelope.results;
  if (
    !args.deleteDisks &&
    (envelope.diskCount !== 0 || envelope.results.length !== 0)
  ) {
    // Disks were not to be touched: a reply that reports disks contradicts
    // the request and is not trusted.
    diskProblem = "the host reported disk results for a delete that keeps " +
      "disks; check the VM's disks";
  } else if (args.deleteDisks) {
    // Reconcile before judging. Fewer results than disks means the loop did
    // not finish, and an all-`removed` list of the wrong length is not proof.
    // Count alone is not coverage: three results for three disks can still be
    // indices 0, 0, 1, leaving disk 2 unaccounted for while the totals agree.
    // Require exactly one result per index over 0..diskCount-1.
    const seen = new Set(results.map((r) => r.index));
    const covered = seen.size === envelope.diskCount &&
      results.length === envelope.diskCount &&
      [...Array(envelope.diskCount).keys()].every((i) => seen.has(i));
    if (!covered) {
      diskProblem = "disk removal is unaccounted for: the host reported " +
        `${envelope.diskCount} disk(s) and returned ${results.length} ` +
        `result(s) covering ${seen.size} distinct position(s)`;
    }
  }

  // Read back rather than trust the cmdlet -- but do not let the READ-BACK's
  // own failure erase what the envelope above already proved. It is a
  // separate SSH round trip and can fail on its own (a transport blip, a
  // timeout); both failures are kept in the message.
  let after: string | null;
  try {
    after = await vmState(g, args.vmName, ctx.signal);
  } catch (e) {
    const why = e instanceof Error ? e.message : "unknown error";
    throw new Error(
      diskProblem !== null
        ? `${args.vmName}: the host reported the delete, but ${diskProblem}; ` +
          `and the confirming read failed: ${why}.`
        : `${args.vmName} WAS deleted and its disks were accounted for ` +
          `(${results.filter((r) => r.removed).length}/` +
          `${envelope.diskCount} removed), but the confirming read failed: ` +
          `${why}. No further action is needed for the VM itself.`,
    );
  }
  if (after !== null) {
    throw new Error(
      `delete did not take: ${args.vmName} still present (${safeState(after)})`,
    );
  }
  if (diskProblem !== null) {
    throw new Error(`${args.vmName} was deleted, but ${diskProblem}`);
  }
  if (args.deleteDisks) {
    const failed = results.filter((r) => !r.removed).length;
    if (failed > 0) {
      // Positions, never paths: a disk path names a volume layout and often
      // the VM, and this message reaches logs and resources.
      throw new Error(
        `${args.vmName} was deleted, but ${failed} of ${results.length} ` +
          `disk(s) could not be removed and are still on disk ` +
          `(positions: ${
            results.filter((r) => !r.removed).map((r) => r.index).join(", ")
          })`,
      );
    }
    ctx.logger.info(
      `${args.vmName}: deleted, ${results.length} disk(s) removed and verified absent`,
    );
  } else {
    ctx.logger.info(`${args.vmName}: deleted (disks left in place)`);
  }
  return [];
}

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
// ---------------------------------------------------------------------------
// Windows updates and host restart
//
// Learned by hand on a real host (2026-12-23), and the reason for each shape:
//   - The Windows Update COM search works over the SSH session; the install
//     runs as SYSTEM in a one-time scheduled task. It takes about ten minutes.
//   - updatesInstall holds ONE SSH connection for the whole install. SSH uses
//     the key only to connect, so a short-lived agent key is enough however
//     long the install takes.
//   - After a restart, TrustedInstaller can restart the host a second time.
//     "It answers again" is not proof: waitHost waits until the boot time
//     stays the same and no restart is pending.
//   - The host can dual boot, so restartHost refuses unless Windows Boot
//     Manager is first in the UEFI boot order.
//   - SYSTEM runs no file: the task's script is in its own action arguments.
// ---------------------------------------------------------------------------

/** The fixed refusals the update and restart scripts can throw. */
export const UPDATE_REFUSALS = [
  "bad-request",
  "search-failed",
  "install-running",
  "leftover-untrusted",
  "work-folder-exists",
  "work-folder-acl",
  "task-no-result",
  "boot-order-unreadable",
  "boot-order-changed",
  "vm-not-unique",
  "vm-not-off",
  "vm-stop-failed",
  "restart-refused",
  "restart-requested",
  "update-field-missing",
] as const;

/** Task and work folder names start with this, so leftovers can be found. */
export const UPDATE_TASK_PREFIX = "swamp-hyperv-updates-";

/** Windows Boot Manager's fixed BCD object ID. */
export const WINDOWS_BOOT_MANAGER = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";

/** The UEFI firmware boot manager's fixed BCD object ID. */
export const FIRMWARE_BOOT_MANAGER = "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}";

/** The two SIDs the install work folder may grant: SYSTEM, Administrators. */
export const WORK_FOLDER_SIDS = ["S-1-5-18", "S-1-5-32-544"] as const;

/** The longest task action argument this model sends (Windows allows 32767). */
export const MAX_TASK_COMMAND = 30000;

const UpdateId = z.string().regex(
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  "updateId must be a lower-case GUID, as updatesScan reports it",
);

/** One update, named by its Windows Update ID and revision. */
export const UpdateRef = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0).max(100_000_000),
}).strict();

/** Arguments of updatesScan. */
export const UpdatesScanArgsSchema = z.object({
  timeoutSec: z.number().int().min(30).max(3600).default(300).describe(
    "Seconds the scan may take. A search just after boot can take minutes.",
  ),
});

/** Arguments of updatesInstall: the approved updates and the time limit. */
export const UpdatesInstallArgsSchema = z.object({
  updates: z.array(UpdateRef).min(1).max(40).refine(
    (list) => new Set(list.map((u) => u.updateId)).size === list.length,
    { message: "each updateId must appear once" },
  ).describe(
    "The approved updates, exactly as updatesScan lists them in approvable.",
  ),
  timeoutSec: z.number().int().min(300).max(3600).default(3600).describe(
    "Seconds the one SSH call may take. The install waits on the host for " +
      "up to this time less 60 seconds.",
  ),
});

/** Arguments of restartHost: the VMs to shut down and the time limit. */
export const RestartHostArgsSchema = z.object({
  shutdownVms: z.array(SafeName).max(32).default([]).refine(
    (list) => new Set(list.map(foldName)).size === list.length,
    { message: "each VM name must appear once" },
  ).describe(
    "VMs to shut down gracefully before the restart. Any other VM that is " +
      "not Off or Saved makes the method refuse.",
  ),
  timeoutSec: z.number().int().min(60).max(3600).default(900).describe(
    "Seconds the restart call may take, including VM shutdown.",
  ),
});

/** Arguments of waitHost: the old boot time and how long the new one must hold. */
export const WaitHostArgsSchema = z.object({
  sinceBootTime: RealInstant.describe(
    "The boot time before the restart, from restartHost's record.",
  ),
  timeoutSec: z.number().int().min(120).max(3600).default(1800),
  stableSec: z.number().int().min(30).max(1800).default(180).describe(
    "The boot time must stay the same, with no restart pending, this long.",
  ),
  pollSec: z.number().int().min(5).max(120).default(15),
});

/** Host facts every update method reads. */
export const PsHostState = z.object({
  osBuild: z.string().regex(/^\d{1,6}\.\d{1,8}$/),
  lastBootTime: RealInstant,
  restartPending: z.object({
    componentServicing: z.boolean(),
    windowsUpdate: z.boolean(),
    // Null only because Windows refuses the Microsoft.Update.SystemInfo COM
    // object to a remote session (seen live over SSH). Absent, not false:
    // the report shows it as unknown, and true still means pending.
    updateAgent: z.boolean().nullable(),
    restartRequested: z.boolean(),
  }).strict(),
}).strict();

/** True when any of the three restart signals is set. */
export function anyRestartPending(
  s: z.infer<typeof PsHostState>["restartPending"],
): boolean {
  return s.componentServicing || s.windowsUpdate || s.updateAgent === true ||
    s.restartRequested;
}

/**
 * The firmware boot order as the host reports it: 1 is BIOS, 2 is UEFI. The
 * nullable fields are null only in these shapes, as Get-BootOrder writes
 * them; any other combination is refused, so a missing field never reads as
 * an empty list or as BIOS:
 * - firmware type unreadable: firmwareType null, both lists null, error set;
 * - BIOS: firmwareType 1, both lists null, no error (nothing to read);
 * - UEFI, store unreadable: firmwareType 2, error set (lists as far as read);
 * - UEFI, read: firmwareType 2, both lists present, no error.
 */
export const PsBootOrder = z.object({
  firmwareType: z.union([z.literal(1), z.literal(2)]).nullable(),
  displayOrder: z.array(RemoteText(40)).max(64).nullable(),
  bootSequence: z.array(RemoteText(40)).max(64).nullable(),
  error: z.literal("unreadable").nullable(),
}).strict().refine(
  (b) =>
    b.firmwareType === null
      ? b.error !== null && b.displayOrder === null && b.bootSequence === null
      : b.firmwareType === 1
      ? b.error === null && b.displayOrder === null && b.bootSequence === null
      : b.error !== null ||
        (b.displayOrder !== null && b.bootSequence !== null),
  { message: "boot order fields disagree with the firmware type" },
);

/** One VM's name and state, as text. */
export const PsVmStateRow = z.object({
  name: SafeName,
  state: RemoteText(64),
}).strict();

/** What judgeBootOrder decided. */
export const BootOrderVerdict = z.enum([
  "windowsFirst",
  "notChecked",
  "otherFirst",
  "bootSequenceSet",
  "unreadable",
]);

/**
 * Judge the firmware boot order. Only a UEFI host (firmware type 2) has a
 * firmware boot manager; on a host that reports another type the order is
 * not checked and the restart goes on. A firmware type that cannot be read
 * is unreadable, because that host may be UEFI. A UEFI host passes only when
 * Windows Boot Manager is first and no one-time boot sequence is set.
 */
export function judgeBootOrder(
  b: z.infer<typeof PsBootOrder>,
): z.infer<typeof BootOrderVerdict> {
  // An unreadable firmware type may be a UEFI host: refuse, do not guess.
  // The type comes from the firmware_type environment value Windows sets;
  // some builds have no PEFirmwareType registry value (seen live).
  if (b.error !== null && b.firmwareType === null) return "unreadable";
  if (b.firmwareType !== 2) return "notChecked";
  if (b.error !== null || b.displayOrder === null || b.bootSequence === null) {
    return "unreadable";
  }
  if (b.bootSequence.length > 0) return "bootSequenceSet";
  if (b.displayOrder[0]?.toLowerCase() !== WINDOWS_BOOT_MANAGER) {
    return "otherFirst";
  }
  return "windowsFirst";
}

/** The VMs that would block a restart: not Off or Saved, and not named. */
export function blockingVms(
  vms: z.infer<typeof PsVmStateRow>[],
  shutdownVms: string[],
): string[] {
  const named = new Set(shutdownVms.map(foldName));
  return vms.filter((v) =>
    v.state !== "Off" && v.state !== "Saved" &&
    !(named.has(foldName(v.name)) && v.state === "Running")
  ).map((v) => v.name);
}

/** PowerShell functions shared by the update and restart scripts. */
export const UPDATE_FUNCTIONS = PathPresence + PsText + String.raw`
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$prefix = '${UPDATE_TASK_PREFIX}'
$ownName = '^swamp-hyperv-updates-[0-9a-f]{32}$'
# A volatile key: Windows removes it at the next boot. restartHost sets it
# before it requests the restart, and updatesInstall refuses while it exists.
$restartMarker = 'SOFTWARE\swamp-hyperv-restart-requested'
function Get-HostState {
  $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
  $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
  # Windows refuses this COM object to a remote session (seen live over SSH):
  # null means unknown, never "no restart". The report shows it as unknown.
  # A missing or non-boolean value is unknown too: never cast to false.
  $agent = $null
  try {
    $value = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
    if ($value -is [bool]) { $agent = $value }
  } catch { $agent = $null }
  [ordered]@{
    osBuild = '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR
    lastBootTime = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    restartPending = [ordered]@{
      # Test-Present: a key that cannot be read throws, never "no restart".
      componentServicing = (Test-Present 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
      windowsUpdate = (Test-Present 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
      updateAgent = $agent
      restartRequested = (Test-Present ('HKLM:\' + $restartMarker))
    }
  }
}
function Get-UpdateTasks {
  @(Get-ScheduledTask -ErrorAction Stop | Where-Object { (Test-SameText $_.TaskPath '\') -and $_.TaskName -cmatch $ownName })
}
function Get-UpdateFolders {
  @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction Stop | Where-Object { $_.Name -cmatch $ownName })
}
function Get-Leftovers {
  $found = @()
  foreach ($t in Get-UpdateTasks) {
    $found += [ordered]@{ kind = 'task'; name = [string]$t.TaskName; state = [string]$t.State }
  }
  foreach ($d in Get-UpdateFolders) {
    # Reported from the listing only: nothing inside a folder is read, so a
    # folder swapped for a link is never followed.
    $state = 'folder'
    if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { $state = 'link' }
    $found += [ordered]@{ kind = 'folder'; name = [string]$d.Name; state = $state }
  }
  ,$found
}
function Test-TaskActive($task) {
  # Only a known idle state is idle. Running, Queued, Unknown and anything
  # new count as active, so nothing is removed or restarted under them.
  $state = [string]$task.State
  return -not ((Test-SameText $state 'Ready') -or (Test-SameText $state 'Disabled'))
}
$lockName = 'Global\swamp-hyperv-updates'
function Enter-InstallLock {
  # One host-wide lock serialises install, its cleanup and restart. Windows
  # releases it when the holding session ends, also after a crash.
  $lock = New-Object System.Threading.Mutex($false, $lockName)
  $held = $false
  try { $held = $lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { $lock.Dispose(); throw "hyperv-updates:install-running" }
  $lock
}
function Exit-InstallLock($lock) {
  # Cleanup only: a release that fails changes no answer, and Windows frees
  # the lock when this session ends.
  try { $lock.ReleaseMutex() } catch { <# Windows frees the lock when the session ends #> }
  $lock.Dispose()
}
function Test-InstallLocked {
  # Any failure to take the lock reads as locked: the safe answer.
  try { $lock = Enter-InstallLock } catch { return $true }
  Exit-InstallLock $lock
  return $false
}
function Get-BootOrder {
  $order = [ordered]@{ firmwareType = $null; displayOrder = $null; bootSequence = $null; error = $null }
  # Not a switch: switch compares like -eq.
  if (Test-SameText $env:firmware_type 'UEFI') { $order.firmwareType = 2 }
  elseif (Test-SameText $env:firmware_type 'Legacy') { $order.firmwareType = 1 }
  else { $order.error = 'unreadable'; return $order }
  if ($order.firmwareType -ne 2) { return $order }
  try {
    $store = Invoke-CimMethod -Namespace root\wmi -ClassName BcdStore -MethodName OpenStore -Arguments @{ File = '' }
    if (-not $store.ReturnValue) { throw 'store' }
    $fw = Invoke-CimMethod -InputObject $store.Store -MethodName OpenObject -Arguments @{ Id = '${FIRMWARE_BOOT_MANAGER}' }
    if (-not $fw.ReturnValue) { throw 'fwbootmgr' }
    $types = Invoke-CimMethod -InputObject $fw.Object -MethodName EnumerateElementTypes
    if (-not $types.ReturnValue) { throw 'types' }
    # A missing list must not read as an empty one (no boot sequence, or an
    # empty display order): each is checked before it is used.
    if ($null -eq $types.Types) { throw 'types' }
    $display = Invoke-CimMethod -InputObject $fw.Object -MethodName GetElement -Arguments @{ Type = [uint32]0x24000001 }
    if (-not $display.ReturnValue -or $null -eq $display.Element -or $null -eq $display.Element.Ids) { throw 'displayorder' }
    $order.displayOrder = @($display.Element.Ids | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $order.bootSequence = @()
    if (@($types.Types) -contains [uint32]0x24000002) {
      $sequence = Invoke-CimMethod -InputObject $fw.Object -MethodName GetElement -Arguments @{ Type = [uint32]0x24000002 }
      if (-not $sequence.ReturnValue -or $null -eq $sequence.Element -or $null -eq $sequence.Element.Ids) { throw 'bootsequence' }
      $order.bootSequence = @($sequence.Element.Ids | ForEach-Object { ([string]$_).ToLowerInvariant() })
    }
  } catch { $order.error = 'unreadable' }
  $order
}
function Get-VmStates {
  ,@(Get-VM -ErrorAction Stop | ForEach-Object { [ordered]@{ name = [string]$_.Name; state = $_.State.ToString() } })
}
`;

// --- updatesScan -----------------------------------------------------------

/** Windows Update's reboot behaviour values, by number. */
export const REBOOT_BEHAVIOURS = ["never", "always", "canRequest"] as const;

/** One pending update, as the host reports it. */
export const PsUpdateRow = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0).max(100_000_000),
  title: RemoteText(512),
  kbs: z.array(z.string().regex(/^KB\d{1,10}$/)).max(16),
  severity: RemoteText(32).nullable(),
  rebootBehavior: z.number().int().min(0).max(2),
  eulaAccepted: z.boolean(),
  maxDownloadBytes: Measure(0, 1e12),
}).strict();

/**
 * An install task or work folder left by an earlier run. `state` is for the
 * reader only: nothing decides on it (Test-TaskActive reads the task again,
 * and treats an empty or unknown state as active).
 */
export const LeftoverRow = z.object({
  kind: z.enum(["task", "folder"]),
  name: RemoteText(120),
  state: RemoteText(32),
}).strict();

/** The whole updatesScan reply. */
export const ScanEnvelope = z.object({
  host: PsHostState,
  updates: z.array(PsUpdateRow).max(500),
  leftovers: z.array(LeftoverRow).max(64),
  bootOrder: PsBootOrder,
  vms: z.array(PsVmStateRow).max(1024),
}).strict();

/** Read-only: the COM search and host facts. It changes nothing. */
export const ScanScript = UPDATE_FUNCTIONS + String.raw`
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'swamp-hyperv'
$search = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
if ([int]$search.ResultCode -ne 2) { throw "hyperv-updates:search-failed" }
# A missing collection is not an empty one: a loop over it runs zero times.
if ($null -eq $search.Updates) { throw "hyperv-updates:search-failed" }
# A cast turns a missing value into 0, '' or false (a missing reboot
# behaviour would read as 'never'), so each field is checked before its cast.
function Get-Required($value) {
  if ($null -eq $value) { throw "hyperv-updates:update-field-missing" }
  $value
}
$updates = @(foreach ($u in $search.Updates) {
  # Only security updates carry a severity: null is a real answer here.
  $severity = $null
  if ($u.MsrcSeverity) { $severity = [string]$u.MsrcSeverity }
  [ordered]@{
    updateId = ([string](Get-Required $u.Identity.UpdateID)).ToLowerInvariant()
    revision = [int](Get-Required $u.Identity.RevisionNumber)
    title = [string](Get-Required $u.Title)
    # The collection must exist; it can be empty (an update with no KB).
    kbs = @(foreach ($k in (Get-Required $u.KBArticleIDs)) { 'KB' + [string](Get-Required $k) })
    severity = $severity
    rebootBehavior = [int](Get-Required (Get-Required $u.InstallationBehavior).RebootBehavior)
    eulaAccepted = [bool](Get-Required $u.EulaAccepted)
    maxDownloadBytes = [double](Get-Required $u.MaxDownloadSize)
  }
})
[ordered]@{
  host = Get-HostState
  updates = $updates
  leftovers = Get-Leftovers
  bootOrder = Get-BootOrder
  vms = Get-VmStates
} | ConvertTo-Json -Depth 6 -Compress
`;

/** Shape one scan reply into the stored record. */
export function shapeScanRecord(
  scan: z.infer<typeof ScanEnvelope>,
  scannedAt: string,
) {
  const updates = scan.updates.map((u) => ({
    updateId: u.updateId,
    revision: u.revision,
    title: u.title,
    kbs: u.kbs,
    severity: u.severity,
    rebootBehavior: REBOOT_BEHAVIOURS[u.rebootBehavior],
    eulaAccepted: u.eulaAccepted,
    maxDownloadBytes: u.maxDownloadBytes,
  }));
  return {
    scannedAt,
    osBuild: scan.host.osBuild,
    lastBootTime: scan.host.lastBootTime,
    restartPending: anyRestartPending(scan.host.restartPending),
    restartPendingDetail: scan.host.restartPending,
    pendingCount: updates.length,
    updates,
    approvable: updates.map((u) => ({
      updateId: u.updateId,
      revision: u.revision,
    })),
    leftovers: scan.leftovers,
    restartCheck: {
      bootOrder: judgeBootOrder(scan.bootOrder),
      vmsNotOff: blockingVms(scan.vms, []),
    },
  };
}

/** The stored updateScan record. */
export const UpdateScanSchema = z.object({
  scannedAt: z.string(),
  osBuild: z.string(),
  lastBootTime: z.string(),
  restartPending: z.boolean(),
  restartPendingDetail: PsHostState.shape.restartPending,
  pendingCount: z.number().int(),
  updates: z.array(
    z.object({
      updateId: UpdateId,
      revision: z.number().int(),
      title: RemoteText(512),
      kbs: z.array(z.string()),
      severity: RemoteText(32).nullable(),
      rebootBehavior: z.enum(REBOOT_BEHAVIOURS),
      eulaAccepted: z.boolean(),
      maxDownloadBytes: z.number(),
    }).strict(),
  ),
  approvable: z.array(UpdateRef),
  leftovers: z.array(LeftoverRow),
  restartCheck: z.object({
    bootOrder: BootOrderVerdict,
    vmsNotOff: z.array(SafeName),
  }).strict(),
}).strict();

async function updatesScan(
  input: z.infer<typeof UpdatesScanArgsSchema>,
  ctx: Ctx,
) {
  const args = UpdatesScanArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const raw = await runPowerShell(
    { ...g, timeoutSec: args.timeoutSec },
    "",
    ctx.signal,
    { script: ScanScript, data: {} },
  );
  const scan = parseRow(
    ScanEnvelope,
    oneEnvelope(raw, "updatesScan"),
    "updatesScan reply",
  );
  const record = UpdateScanSchema.parse(
    shapeScanRecord(scan, new Date().toISOString()),
  );
  ctx.logger.info("updatesScan: {count} pending update(s)", {
    count: record.pendingCount,
  });
  return [
    await ctx.writeResource("updateScan", "updates-scan", record, {
      tags: { pending: String(record.pendingCount) },
    }),
  ];
}

// --- updatesInstall --------------------------------------------------------

/** Every outcome one approved update can have. */
export const INSTALL_OUTCOMES = [
  // Not looked for: the search failed before it listed every update.
  "unchecked",
  // Install() began, but this update's result was not read: it may be
  // installed. Never counted as failed.
  "unknown",
  "notOffered",
  "revisionChanged",
  "selected",
  "installed",
  "installedWithErrors",
  "failed",
  "aborted",
] as const;

/** One approved update's outcome from the install task. */
export const InstallItem = z.object({
  updateId: UpdateId,
  revision: z.number().int().min(0),
  outcome: z.enum(INSTALL_OUTCOMES),
  offeredRevision: z.number().int().min(0).nullable(),
  resultCode: z.number().int().nullable(),
  hresult: z.number().int().nullable(),
  // Null only for an unknown item: its result, restart need included, was
  // never read. Every other item has a read value or the false it starts
  // with before the install.
  rebootRequired: z.boolean().nullable(),
}).strict();

/**
 * The result file the install task writes. The nullable fields are null only
 * where the outcome says nothing ran (installResultContradiction enforces
 * each combination), and hresult only when error is null.
 */
export const TaskResult = z.object({
  error: z.literal("install-failed").nullable(),
  hresult: z.number().int().nullable(),
  // Null: the install began and its result (with the restart need) was not
  // read.
  rebootRequired: z.boolean().nullable(),
  items: z.array(InstallItem).max(40),
}).strict();

/** The updatesInstall reply: still running, or finished with a result. */
export const InstallEnvelope = z.union([
  z.object({
    stillRunning: z.literal(true),
    taskName: RemoteText(120),
  }).strict(),
  z.object({
    stillRunning: z.literal(false),
    resultJson: z.string().max(1_000_000),
    host: PsHostState,
    cleaned: z.array(RemoteText(120)).max(64),
    cleanupComplete: z.boolean(),
    workFolderAcl: z.array(RemoteText(64)).max(16),
  }).strict(),
]);

/** A fresh task and folder name: the prefix and 128 random bits. */
export function installTaskName(): string {
  return UPDATE_TASK_PREFIX + crypto.randomUUID().replaceAll("-", "");
}

/**
 * The script SYSTEM runs, carried whole in the task's own action arguments,
 * so there is no file another user could change. Its only inputs are the
 * folder name and the approved list, both validated here and written as
 * literals. It installs only those updates, never restarts, and writes one
 * result file atomically.
 */
export function renderInstallTaskScript(
  taskName: string,
  updates: z.infer<typeof UpdateRef>[],
): string {
  if (!/^swamp-hyperv-updates-[0-9a-f]{32}$/.test(taskName)) {
    throw new Error("install task name is not a generated name");
  }
  const list = z.array(UpdateRef).min(1).max(40).parse(updates);
  const approved = list.map((u) =>
    `@{ id = '${u.updateId}'; rev = ${u.revision} }`
  ).join(", ");
  return String.raw`$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
` + PsText + String.raw`
$folder = Join-Path $env:ProgramData '${taskName}'
$approved = @(${approved})
# Keyed by update ID with an ordinal comparer: a PowerShell hashtable compares
# keys linguistically, so another ID could find an approved entry.
$items = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
foreach ($a in $approved) {
  $items[$a.id] = [ordered]@{ updateId = $a.id; revision = $a.rev; outcome = 'unchecked'; offeredRevision = $null; resultCode = $null; hresult = $null; rebootRequired = $false }
}
$reply = [ordered]@{ error = $null; hresult = $null; rebootRequired = $false; items = @() }
$installStarted = $false
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'swamp-hyperv'
  $search = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  if ([int]$search.ResultCode -ne 2) { throw 'search' }
  # A missing collection would leave every approved update notOffered.
  if ($null -eq $search.Updates) { throw 'search' }
  $selected = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $search.Updates) {
    # A missing ID would read as '' and skip a possibly approved update.
    if ($null -eq $u.Identity -or $null -eq $u.Identity.UpdateID) { throw 'identity' }
    $id = ([string]$u.Identity.UpdateID).ToLowerInvariant()
    if (-not $items.Contains($id)) { continue }
    $item = $items[$id]
    if (-not (Test-SameText $item.outcome 'unchecked')) { continue }
    # A cast turns a missing value into 0 or false: check before each cast.
    if ($null -eq $u.Identity.RevisionNumber) { throw 'revision' }
    $item.offeredRevision = [int]$u.Identity.RevisionNumber
    if ($item.offeredRevision -ne $item.revision) { $item.outcome = 'revisionChanged'; continue }
    # Selected (not installed) BEFORE the calls that can throw: a failure in
    # AcceptEula or Add leaves a consistent record, never a half-read item.
    $item.outcome = 'selected'
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$selected.Add($u)
  }
  # Only now, after the whole list was read, is an approved update that was
  # not seen known to be not offered. A failure above leaves it unchecked.
  foreach ($entry in @($items.Values)) {
    if (Test-SameText $entry.outcome 'unchecked') { $entry.outcome = 'notOffered' }
  }
  if ($selected.Count -gt 0) {
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $selected
    [void]$downloader.Download()
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $selected
    # From here Windows may install some of them: an approved update whose
    # result is not read is unknown, never failed.
    $installStarted = $true
    # Unknown until the installer's result is read.
    $reply.rebootRequired = $null
    $result = $installer.Install()
    if ($null -eq $result.RebootRequired) { throw 'result' }
    $reply.rebootRequired = [bool]$result.RebootRequired
    for ($i = 0; $i -lt $selected.Count; $i++) {
      $r = $result.GetUpdateResult($i)
      if ($null -eq $r.ResultCode -or $null -eq $r.HResult -or $null -eq $r.RebootRequired) { throw 'result' }
      $item = $items[([string]$selected.Item($i).Identity.UpdateID).ToLowerInvariant()]
      $item.resultCode = [int]$r.ResultCode
      $item.hresult = [int]$r.HResult
      $item.rebootRequired = [bool]$r.RebootRequired
      # Any code but 2, 3 and 5 (0 not started, 1 in progress, 4 failed, or
      # a new one) is a failure: never a success.
      $item.outcome = switch ($item.resultCode) { 2 { 'installed' } 3 { 'installedWithErrors' } 5 { 'aborted' } default { 'failed' } }
    }
  }
} catch {
  $reply.error = 'install-failed'
  $reply.hresult = [int]$_.Exception.HResult
  if ($installStarted) {
    foreach ($entry in @($items.Values)) {
      if (Test-SameText $entry.outcome 'selected') { $entry.outcome = 'unknown'; $entry.rebootRequired = $null }
    }
  }
}
$reply.items = @($items.Values)
$tmp = Join-Path $folder 'result.tmp'
[IO.File]::WriteAllText($tmp, ($reply | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tmp -Destination (Join-Path $folder 'result.json') -Force
`;
}

/**
 * The SSH side of an install, run in one session: clean leftovers that do
 * not run, make a new folder that only SYSTEM and Administrators can use,
 * register and start the task, wait for its result, then remove the task and
 * the folder, also after a failure. A task that still runs at the limit is
 * left alone and reported, never stopped.
 */
export const InstallScript = UPDATE_FUNCTIONS + String.raw`
if ($Data.taskName -cnotmatch '^swamp-hyperv-updates-[0-9a-f]{32}$') { throw "hyperv-updates:bad-request" }
if ($Data.taskCommand -cnotmatch '^[A-Za-z0-9+/=]+$') { throw "hyperv-updates:bad-request" }
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
function Get-GrantedSids([string]$path) {
  @((Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
}
function Test-WorkFolderAcl([string]$path) {
  # Trusted only when no other user can change it: not a link, owned by
  # Administrators or SYSTEM, inheritance off, no deny rule, and allow rules
  # for exactly SYSTEM and Administrators.
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
  $acl = Get-Acl -LiteralPath $path
  $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
  if (-not ($owner -eq $admins -or $owner -eq $system)) { return $false }
  if (-not $acl.AreAccessRulesProtected) { return $false }
  $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
  if (@($rules | Where-Object { [string]$_.AccessControlType -ne 'Allow' }).Count -ne 0) { return $false }
  return (Test-SameText ((Get-GrantedSids $path) -join ',') 'S-1-5-18,S-1-5-32-544')
}
function Remove-WorkFolder([string]$path) {
  if (-not (Test-WorkFolderAcl $path)) { throw "hyperv-updates:leftover-untrusted" }
  foreach ($f in @(Get-ChildItem -LiteralPath $path -Force)) {
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (-not (Test-TextIn $f.Name @('result.json', 'result.tmp')))) {
      throw "hyperv-updates:leftover-untrusted"
    }
    Remove-Item -LiteralPath $f.FullName -Force
  }
  Remove-Item -LiteralPath $path -Force
}
# 0. Hold the host-wide lock for the whole install, so no other install,
#    cleanup or restart can act at the same time.
$installLock = Enter-InstallLock
try {
if (Test-Present ('HKLM:\' + $restartMarker)) { throw "hyperv-updates:restart-requested" }
# 1. Leftovers from an earlier run: refuse while one runs, else remove them.
$cleaned = @()
$leftTasks = Get-UpdateTasks
foreach ($t in $leftTasks) {
  if (Test-TaskActive $t) { throw "hyperv-updates:install-running" }
}
foreach ($t in $leftTasks) {
  # Read again just before removal: removed only while still not active.
  if (Test-TaskActive (Get-ScheduledTask -TaskName $t.TaskName -TaskPath '\' -ErrorAction Stop)) { throw "hyperv-updates:install-running" }
  Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath '\' -Confirm:$false
  $cleaned += [string]$t.TaskName
}
foreach ($d in Get-UpdateFolders) {
  Remove-WorkFolder $d.FullName
  $cleaned += [string]$d.Name
}
# 2. A new folder, created with its access list: SYSTEM and Administrators only.
$folder = Join-Path $env:ProgramData $Data.taskName
if (Test-Present $folder) { throw "hyperv-updates:work-folder-exists" }
$security = New-Object System.Security.AccessControl.DirectorySecurity
$security.SetOwner($admins)
$security.SetAccessRuleProtection($true, $false)
foreach ($sid in @($system, $admins)) {
  $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
}
$resultPath = Join-Path $folder 'result.json'
$stillRunning = $false
$registered = $false
$cleanupComplete = $true
$resultJson = $null
$granted = @()
[void][IO.Directory]::CreateDirectory($folder, $security)
# From here on the folder exists: the finally below removes it on any failure.
try {
  $granted = Get-GrantedSids $folder
  if (-not (Test-WorkFolderAcl $folder) -or @(Get-ChildItem -LiteralPath $folder -Force).Count -ne 0) {
    Remove-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue
    throw "hyperv-updates:work-folder-acl"
  }
  # 3. Register, start and wait.
  $timer = [Diagnostics.Stopwatch]::StartNew()
  $action = New-ScheduledTaskAction -Execute (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument ('-NoProfile -NonInteractive -EncodedCommand ' + $Data.taskCommand)
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  [void](Register-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings)
  $registered = $true
  Start-ScheduledTask -TaskName $Data.taskName -TaskPath '\'
  while ($true) {
    if (Test-Path -LiteralPath $resultPath) { $resultJson = [IO.File]::ReadAllText($resultPath); break }
    $active = Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop)
    if (-not $active -and $timer.Elapsed.TotalSeconds -gt 30) {
      Start-Sleep -Seconds 2
      if (Test-Path -LiteralPath $resultPath) { continue }
      throw "hyperv-updates:task-no-result"
    }
    if ($timer.Elapsed.TotalSeconds -ge $Data.waitSec) {
      if ($active) { $stillRunning = $true; break }
    }
    Start-Sleep -Seconds $Data.pollSec
  }
  # The result can appear before the task process ends: let it end first.
  $settle = [Diagnostics.Stopwatch]::StartNew()
  while (-not $stillRunning -and $settle.Elapsed.TotalSeconds -lt 60 -and
         (Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop))) {
    Start-Sleep -Seconds 2
  }
} finally {
  # Clean up only a task known not to be active. An active task, or one
  # whose state cannot be read, keeps its task and folder for a later run.
  $removable = -not $registered
  if ($registered -and -not $stillRunning) {
    try { $removable = -not (Test-TaskActive (Get-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -ErrorAction Stop)) } catch { $removable = $false }
  }
  if ($removable) {
    if ($registered) {
      try { Unregister-ScheduledTask -TaskName $Data.taskName -TaskPath '\' -Confirm:$false -ErrorAction Stop } catch { $cleanupComplete = $false }
    }
    try { Remove-WorkFolder $folder } catch { $cleanupComplete = $false }
  } else {
    $cleanupComplete = $false
  }
}
if ($stillRunning) {
  [ordered]@{ stillRunning = $true; taskName = $Data.taskName } | ConvertTo-Json -Compress
} else {
  [ordered]@{
    stillRunning = $false
    resultJson = $resultJson
    host = Get-HostState
    cleaned = $cleaned
    cleanupComplete = $cleanupComplete
    workFolderAcl = $granted
  } | ConvertTo-Json -Depth 6 -Compress
}
} finally {
  Exit-InstallLock $installLock
}
`;

/** Build the install request; exported so tests can read what is sent. */
export function installRequest(
  input: unknown,
  taskName: string = installTaskName(),
): StdinRequest {
  const args = UpdatesInstallArgsSchema.parse(input);
  const taskCommand = encodeCommand(
    renderInstallTaskScript(taskName, args.updates),
  );
  if (taskCommand.length > MAX_TASK_COMMAND) {
    throw new Error(
      `install task command is ${taskCommand.length} characters, over the ` +
        `${MAX_TASK_COMMAND} this model sends`,
    );
  }
  return {
    script: InstallScript,
    data: {
      taskName,
      taskCommand,
      waitSec: args.timeoutSec - 60,
      pollSec: 15,
    },
  };
}

/** Sort the per-update outcomes into what the report and the assert read. */
export function summariseInstall(items: z.infer<typeof InstallItem>[]) {
  const pick = (...o: string[]) =>
    items.filter((i) => o.includes(i.outcome)).map((i) => ({
      updateId: i.updateId,
      revision: i.revision,
    }));
  return {
    installed: pick("installed"),
    // Windows says these installed, with errors. They are kept apart and
    // block a clean result, so the error is never hidden.
    installedWithErrors: pick("installedWithErrors"),
    failed: pick("failed", "aborted", "selected"),
    notOffered: pick("notOffered", "revisionChanged"),
    // The search failed before these were looked for: not a result.
    unchecked: pick("unchecked"),
    // The install began but their results were not read: maybe installed.
    unknown: pick("unknown"),
  };
}

/**
 * Check the task's result against what was approved: one item per approved
 * update, with the same ID and revision, and nothing else.
 */
export function checkInstallResult(
  approved: z.infer<typeof UpdateRef>[],
  resultJson: string,
): z.infer<typeof TaskResult> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(resultJson);
  } catch {
    throw new Error("updatesInstall: the task's result is not JSON");
  }
  const result = parseRow(TaskResult, parsed, "updatesInstall task result");
  const want = approved.map((u) => `${u.updateId}#${u.revision}`).sort();
  const got = result.items.map((u) => `${u.updateId}#${u.revision}`).sort();
  if (want.join(",") !== got.join(",")) {
    throw new Error(
      "updatesInstall: the task's result does not list exactly the approved updates",
    );
  }
  const bad = installResultContradiction(result);
  if (bad !== null) {
    throw new Error(
      `updatesInstall: the task's result contradicts itself: ${bad}`,
    );
  }
  return result;
}

/**
 * Check that each outcome agrees with its own fields, as the task script
 * sets them, and that the top-level fields agree with the items. Returns the
 * first contradiction found, or null. A result that fails this is not stored.
 */
export function installResultContradiction(
  r: z.infer<typeof TaskResult>,
): string | null {
  if ((r.error === null) !== (r.hresult === null)) {
    return "error and hresult disagree";
  }
  for (const [n, i] of r.items.entries()) {
    const at = `item ${n + 1}`;
    const offeredSame = i.offeredRevision === i.revision;
    // Nothing ran: no result, and the restart need still the false it
    // starts with. An unknown item's need is unread (null) instead.
    const notRun = i.resultCode === null && i.hresult === null &&
      i.rebootRequired === false;
    const unreadItem = i.resultCode === null && i.hresult === null &&
      i.rebootRequired === null;
    const ran = i.resultCode !== null && i.hresult !== null &&
      i.rebootRequired !== null;
    switch (i.outcome) {
      case "unchecked":
        // Not looked for: only when the search failed.
        if (i.offeredRevision !== null || !notRun || r.error === null) {
          return `${at} is unchecked`;
        }
        break;
      case "unknown":
        // Selected, install began, result not read: only with an error.
        if (!offeredSame || !unreadItem || r.error === null) {
          return `${at} is unknown`;
        }
        break;
      case "notOffered":
        if (i.offeredRevision !== null || !notRun) return `${at} is notOffered`;
        break;
      case "revisionChanged":
        if (i.offeredRevision === null || offeredSame || !notRun) {
          return `${at} is revisionChanged`;
        }
        break;
      case "selected":
        // Selected and never installed: only when the install step failed.
        if (!offeredSame || !notRun || r.error === null) {
          return `${at} is selected`;
        }
        break;
      case "installed":
        if (!offeredSame || !ran || i.resultCode !== 2 || i.hresult !== 0) {
          return `${at} is installed`;
        }
        break;
      case "installedWithErrors":
        if (!offeredSame || !ran || i.resultCode !== 3) {
          return `${at} is installedWithErrors`;
        }
        break;
      case "aborted":
        if (!offeredSame || !ran || i.resultCode !== 5) {
          return `${at} is aborted`;
        }
        break;
      case "failed":
        if (!offeredSame || !ran || [2, 3, 5].includes(i.resultCode ?? -1)) {
          return `${at} is failed`;
        }
        break;
    }
  }
  // Install() began and some result was not read: those items are unknown.
  const unread = r.error !== null &&
    r.items.some((i) => i.outcome === "unknown");
  // Once Install() began, every selected item became unknown: the two never
  // appear together.
  if (
    r.items.some((i) => i.outcome === "unknown") &&
    r.items.some((i) => i.outcome === "selected")
  ) {
    return "selected and unknown items together";
  }
  // The restart need is unread (null) only with such an unread install, and
  // never once a per-update result was read: the script reads the overall
  // need before any per-update result.
  if (r.rebootRequired === null && !unread) {
    return "the restart need is unread without an unread install";
  }
  if (r.rebootRequired === null && r.items.some((i) => i.resultCode !== null)) {
    return "the restart need is unread although a result was read";
  }
  if (
    r.items.some((i) => i.rebootRequired === true) &&
    r.rebootRequired === false
  ) {
    return "an item needs a restart and the result does not";
  }
  // The installer can report the restart need and then fail to give any
  // per-update result: then every selected item is unknown.
  if (
    r.rebootRequired && !unread && !r.items.some((i) => i.resultCode !== null)
  ) {
    return "the result needs a restart and no update ran";
  }
  return null;
}

/**
 * Refusals the install script throws before it starts the task: no update
 * can have changed.
 */
export const INSTALL_REFUSED_BEFORE_TASK = [
  "bad-request",
  "install-running",
  "leftover-untrusted",
  "work-folder-exists",
  "work-folder-acl",
  "restart-requested",
] as const;

/**
 * The error for an install with no reply. Unless the script refused before
 * it started the task, the task may have run, so it says to scan again.
 */
export function installFailureMessage(e: unknown): string {
  const msg = e instanceof Error ? e.message : "updatesInstall failed";
  const before = INSTALL_REFUSED_BEFORE_TASK.some((r) =>
    msg.endsWith(`: ${r}`)
  );
  return before ? msg : `${msg}. ${SCAN_AGAIN}`;
}

/** What every install failure after the task could have run tells the operator. */
export const SCAN_AGAIN = "The install task may have run and installed " +
  "some of the approved updates; run updatesScan before you try again.";

/** Run a check on the install's reply; a failure gets SCAN_AGAIN added. */
function afterTask<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    throw new Error(
      `${
        e instanceof Error ? e.message : "updatesInstall failed"
      }. ${SCAN_AGAIN}`,
    );
  }
}

/** The stored updateInstall record. */
export const UpdateInstallSchema = z.object({
  installedAt: z.string(),
  approved: z.array(UpdateRef),
  items: z.array(InstallItem),
  installed: z.array(UpdateRef),
  installedWithErrors: z.array(UpdateRef),
  failed: z.array(UpdateRef),
  notOffered: z.array(UpdateRef),
  unchecked: z.array(UpdateRef),
  unknown: z.array(UpdateRef),
  error: z.literal("install-failed").nullable(),
  hresult: z.number().int().nullable(),
  rebootRequired: z.boolean().nullable(),
  restartPending: z.boolean(),
  osBuild: z.string(),
  lastBootTime: z.string(),
  cleaned: z.array(RemoteText(120)),
  cleanupComplete: z.boolean(),
}).strict().refine(
  // The lists are made from the items (summariseInstall) and the items
  // cover exactly the approved pairs: a record where they disagree is not
  // trusted, so the report treats it as unreadable, never clean.
  (r) => {
    const keys = (l: { updateId: string; revision: number }[]) =>
      l.map((u) => `${u.updateId}#${u.revision}`).sort().join(",");
    const sum = summariseInstall(r.items);
    return keys(r.items) === keys(r.approved) &&
      keys(sum.installed) === keys(r.installed) &&
      keys(sum.installedWithErrors) === keys(r.installedWithErrors) &&
      keys(sum.failed) === keys(r.failed) &&
      keys(sum.notOffered) === keys(r.notOffered) &&
      keys(sum.unchecked) === keys(r.unchecked) &&
      keys(sum.unknown) === keys(r.unknown);
  },
  { message: "install record lists disagree with its items" },
);

async function updatesInstall(
  input: z.infer<typeof UpdatesInstallArgsSchema>,
  ctx: Ctx,
) {
  const args = UpdatesInstallArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      installRequest(args),
    );
  } catch (e) {
    throw new Error(installFailureMessage(e));
  }
  // Past this point the task may have run: every failure says to scan.
  const reply = afterTask(() =>
    parseRow(
      InstallEnvelope,
      oneEnvelope(raw, "updatesInstall"),
      "updatesInstall reply",
    )
  );
  if (reply.stillRunning) {
    throw new Error(
      "install-still-running: the install task still runs on the host. It " +
        "was left alone. Run updatesScan later; the next updatesInstall " +
        "removes it once it has stopped.",
    );
  }
  if (reply.workFolderAcl.join(",") !== WORK_FOLDER_SIDS.join(",")) {
    throw new Error(
      "updatesInstall: the work folder access list was wrong. " + SCAN_AGAIN,
    );
  }
  const result = afterTask(() =>
    checkInstallResult(args.updates, reply.resultJson)
  );
  const summary = summariseInstall(result.items);
  const record = UpdateInstallSchema.parse({
    installedAt: new Date().toISOString(),
    approved: args.updates,
    items: result.items,
    ...summary,
    error: result.error,
    hresult: result.hresult,
    rebootRequired: result.rebootRequired,
    // An unread restart need (null) counts as pending, so the restart gate
    // is offered rather than skipped.
    restartPending: result.rebootRequired !== false ||
      anyRestartPending(reply.host.restartPending),
    osBuild: reply.host.osBuild,
    lastBootTime: reply.host.lastBootTime,
    cleaned: reply.cleaned,
    cleanupComplete: reply.cleanupComplete,
  });
  let handle: Awaited<ReturnType<Ctx["writeResource"]>>;
  try {
    handle = await ctx.writeResource(
      "updateInstall",
      "updates-install",
      record,
      {
        tags: {
          installed: String(summary.installed.length),
          failed: String(summary.failed.length),
        },
      },
    );
  } catch (e) {
    // The updates are installed but not recorded: the scan is the record.
    throw new Error(
      `updatesInstall: the install record could not be written (${
        e instanceof Error ? e.message : "unknown failure"
      }). ${SCAN_AGAIN}`,
    );
  }
  if (!reply.cleanupComplete) {
    ctx.logger.warning(
      "updatesInstall: the task or work folder could not be removed",
    );
  }
  if (result.error !== null) {
    throw new Error(
      "updatesInstall: the install failed on the host; the record lists " +
        "each update's outcome. " + SCAN_AGAIN,
    );
  }
  ctx.logger.info(
    "updatesInstall: {installed} installed, {withErrors} with errors, {failed} failed, {notOffered} not offered",
    {
      installed: summary.installed.length,
      withErrors: summary.installedWithErrors.length,
      failed: summary.failed.length,
      notOffered: summary.notOffered.length,
    },
  );
  return [handle];
}

// --- restartHost -----------------------------------------------------------

/** The read-only facts restartHost judges before it changes anything. */
export const RestartPreflight = z.object({
  host: PsHostState,
  bootOrder: PsBootOrder,
  vms: z.array(PsVmStateRow).max(1024),
  installRunning: z.boolean(),
}).strict();

/** Read-only script for the restartHost preflight. */
export const RestartPreflightScript = UPDATE_FUNCTIONS + String.raw`
[ordered]@{
  host = Get-HostState
  bootOrder = Get-BootOrder
  vms = Get-VmStates
  installRunning = ((Test-InstallLocked) -or @(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0)
} | ConvertTo-Json -Depth 5 -Compress
`;

/**
 * The restart itself. It checks again what the preflight judged, in the same
 * order (boot order, install task, VM states), before it stops any VM. Only
 * then it stops the named VMs, proves every VM is Off or Saved, and asks
 * Windows to restart in 20 seconds, so this reply gets back first. A failure
 * after it has started to stop VMs does not throw: it replies with the
 * failure and the VMs that are now off, so the record can name them.
 */
export const RestartScript = UPDATE_FUNCTIONS + String.raw`
# Hold the install lock until the restart is requested: no install starts.
$installLock = Enter-InstallLock
# A restart already requested in this boot: refuse, and leave its marker.
if (Test-Present ('HKLM:\' + $restartMarker)) { throw "hyperv-updates:restart-requested" }
$order = Get-BootOrder
if ($order.error) { throw "hyperv-updates:boot-order-unreadable" }
if (-not (Test-SameText ([string]$order.firmwareType) $Data.firmwareType) -or
    -not (Test-SameText (@($order.displayOrder) -join ',') $Data.displayOrder) -or
    -not (Test-SameText (@($order.bootSequence) -join ',') $Data.bootSequence)) {
  throw "hyperv-updates:boot-order-changed"
}
if (@(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0) { throw "hyperv-updates:install-running" }
$named = @($Data.shutdownVms)
$all = @(Get-VM -ErrorAction Stop)
foreach ($n in $named) {
  if (@($all | Where-Object { Test-SameName $_.Name $n }).Count -ne 1) { throw "hyperv-updates:vm-not-unique" }
}
$toStop = @()
foreach ($vm in $all) {
  $state = $vm.State.ToString()
  if ((Test-SameText $state 'Off') -or (Test-SameText $state 'Saved')) { continue }
  $isNamed = @($named | Where-Object { Test-SameName $_ $vm.Name }).Count -gt 0
  if (-not $isNamed -or -not (Test-SameText $state 'Running')) { throw "hyperv-updates:vm-not-off" }
  $toStop += $vm
}
$stopped = @()
$reply = $null
$markerCreated = $false
try {
  foreach ($vm in $toStop) {
    Stop-VM -VM $vm
    $stopped += [string]$vm.Name
  }
  foreach ($vm in @(Get-VM -ErrorAction Stop)) {
    $state = $vm.State.ToString()
    if (-not (Test-SameText $state 'Off') -and -not (Test-SameText $state 'Saved')) { throw "hyperv-updates:vm-stop-failed" }
  }
  if (@(Get-UpdateTasks | Where-Object { Test-TaskActive $_ }).Count -gt 0) { throw "hyperv-updates:install-running" }
  $before = (Get-HostState).lastBootTime
  # The lock ends with this session, before Windows shuts down; the volatile
  # marker keeps installs out until the next boot removes it.
  $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
  $marker = $hklm.CreateSubKey($restartMarker, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)
  $markerCreated = $true
  $marker.Close()
  & shutdown.exe /r /t 20 /d p:2:17 /c 'Restart requested by swamp restartHost' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "hyperv-updates:restart-refused" }
} catch {
  # No restart was requested: remove the marker this run made (a marker
  # from an earlier run was refused above), so installs are not blocked.
  # Removal is attempted; if it fails, the reply says so (the key is
  # volatile, so installs are blocked only until the next boot).
  $markerRemains = $false
  if ($markerCreated) { try { $hklm.DeleteSubKey($restartMarker, $false) } catch { $markerRemains = $true } }
  # Nothing was to be stopped and no marker is left: nothing changed, so
  # fail as before.
  if ($toStop.Count -eq 0 -and -not $markerRemains) { throw }
  $failure = 'unclassified'
  if ([string]$_ -match 'hyperv-updates:([a-z-]+)') { $failure = $Matches[1] }
  # Name the VMs that are off now; a Stop-VM that threw may still have
  # stopped its VM. If the states cannot be read, name those Stop-VM
  # stopped, and say the states are not known: others may be off too.
  $off = $stopped
  $stateKnown = $true
  try {
    $off = @(foreach ($vm in $toStop) {
      $s = (Get-VM -Id $vm.Id -ErrorAction Stop).State.ToString()
      if ((Test-SameText $s 'Off') -or (Test-SameText $s 'Saved')) { [string]$vm.Name }
    })
  } catch { $off = $stopped; $stateKnown = $false }
  $reply = [ordered]@{ restartIssued = $false; failure = $failure; vmsStopped = @($off); vmStateKnown = $stateKnown; markerRemains = $markerRemains }
}
if ($null -eq $reply) { $reply = [ordered]@{ restartIssued = $true; lastBootTime = $before; vmsStopped = $stopped } }
$reply | ConvertTo-Json -Compress
`;

/** The restartHost reply: the restart requested, or a failure after VMs were stopped. */
export const RestartReply = z.discriminatedUnion("restartIssued", [
  z.object({
    restartIssued: z.literal(true),
    lastBootTime: RealInstant,
    vmsStopped: z.array(SafeName).max(32),
  }).strict(),
  z.object({
    restartIssued: z.literal(false),
    // Must be present and a string. A known refusal is kept; any other
    // present string (a new marker) becomes "unclassified", so the record
    // is still written. A missing or non-string failure is refused.
    failure: z.string().max(64).transform((v) =>
      (UPDATE_REFUSALS as readonly string[]).includes(v)
        ? v as typeof UPDATE_REFUSALS[number]
        : "unclassified" as const
    ),
    vmsStopped: z.array(SafeName).max(32),
    vmStateKnown: z.boolean(),
    markerRemains: z.boolean(),
  }).strict(),
]);

/**
 * The stored hostRestart record. With restartIssued false the host did not
 * restart, and vmsStopped names the VMs that were stopped and stay off. With
 * vmStateKnown false the VM states could not be read after the failure, so
 * other VMs named in shutdownVms may be off too.
 */
export const HostRestartSchema = z.object({
  requestedAt: z.string(),
  restartIssued: z.boolean(),
  vmStateKnown: z.boolean(),
  // True only after a failure whose restart marker could not be removed:
  // installs then refuse (restart-requested) until the next boot.
  markerRemains: z.boolean(),
  failure: z.enum([...UPDATE_REFUSALS, "unclassified"]).nullable(),
  lastBootTimeBefore: z.string().nullable(),
  bootOrder: BootOrderVerdict,
  vmsStopped: z.array(SafeName),
}).strict().refine(
  // failure and lastBootTimeBefore are null exactly by restartIssued: a
  // requested restart has a boot time and no failure, a failed one the
  // reverse, and only a failed one can have unknown VM states.
  (r) =>
    r.restartIssued
      ? r.failure === null && r.lastBootTimeBefore !== null &&
        r.vmStateKnown && !r.markerRemains
      : r.failure !== null && r.lastBootTimeBefore === null,
  { message: "hostRestart fields disagree with restartIssued" },
);

/**
 * Refuse a reply that names a stopped VM the caller did not name: restartHost
 * stops only VMs in shutdownVms.
 */
export function checkStoppedVms(
  stopped: string[],
  shutdownVms: string[],
): void {
  const named = new Set(shutdownVms.map(foldName));
  if (stopped.some((n) => !named.has(foldName(n)))) {
    throw new Error(
      "restartHost: the reply names a stopped VM that shutdownVms does not name",
    );
  }
}

/** Turn a preflight into a refusal, or null when the restart may go on. */
export function restartRefusal(
  pre: z.infer<typeof RestartPreflight>,
  shutdownVms: string[],
): string | null {
  const verdict = judgeBootOrder(pre.bootOrder);
  if (verdict !== "windowsFirst" && verdict !== "notChecked") {
    return `boot order is ${verdict}: Windows Boot Manager must be first in ` +
      "the UEFI boot order, with no one-time boot sequence";
  }
  if (pre.installRunning) return "an install task still runs";
  if (pre.host.restartPending.restartRequested) {
    return "a restart was already requested in this boot";
  }
  const known = new Set(pre.vms.map((v) => foldName(v.name)));
  const missing = shutdownVms.filter((n) => !known.has(foldName(n)));
  if (missing.length) {
    return `shutdownVms names ${missing.length} VM(s) the host does not have`;
  }
  // Counts only: VM names are host data and stay out of errors and logs.
  // updatesScan's restartCheck.vmsNotOff lists the blocking VMs.
  const blocking = blockingVms(pre.vms, shutdownVms);
  if (blocking.length) {
    return `${blocking.length} VM(s) are not Off or Saved and shutdownVms ` +
      "does not name them as running; updatesScan lists them in " +
      "restartCheck.vmsNotOff";
  }
  return null;
}

/**
 * The error for a restart whose reply is lost, unusable or not recorded:
 * the original reason, then what may have changed on the host.
 */
export function restartLostMessage(e: unknown, shutdownVms: string[]): string {
  return `${e instanceof Error ? e.message : "restartHost failed"}. ` +
    (shutdownVms.length
      ? "VMs named in shutdownVms may have been stopped; check their state. "
      : "") +
    "Run updatesScan to see whether a restart is pending.";
}

async function restartHost(
  input: z.infer<typeof RestartHostArgsSchema>,
  ctx: Ctx,
) {
  const args = RestartHostArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const pre = parseRow(
    RestartPreflight,
    oneEnvelope(
      await runPowerShell(
        { ...g, timeoutSec: Math.min(args.timeoutSec, 120) },
        "",
        ctx.signal,
        { script: RestartPreflightScript, data: {} },
      ),
      "restartHost preflight",
    ),
    "restartHost preflight",
  );
  const refusal = restartRefusal(pre, args.shutdownVms);
  if (refusal) {
    throw new Error(`restartHost refused, nothing changed: ${refusal}`);
  }
  let raw: string;
  try {
    raw = await runPowerShell(
      { ...g, timeoutSec: args.timeoutSec },
      "",
      ctx.signal,
      {
        script: RestartScript,
        data: {
          shutdownVms: args.shutdownVms,
          // Null only on BIOS here (restartRefusal let it through): the
          // script compares the same empty text it reads again.
          firmwareType: String(pre.bootOrder.firmwareType ?? ""),
          displayOrder: (pre.bootOrder.displayOrder ?? []).join(","),
          bootSequence: (pre.bootOrder.bootSequence ?? []).join(","),
        },
      },
    );
  } catch (e) {
    throw new Error(restartLostMessage(e, args.shutdownVms));
  }
  // A reply that cannot be used, or a record that cannot be written, is a
  // lost reply too: the script may have stopped VMs. Same warning.
  let reply: z.infer<typeof RestartReply>;
  let record: z.infer<typeof HostRestartSchema>;
  try {
    reply = parseRow(
      RestartReply,
      oneEnvelope(raw, "restartHost"),
      "restartHost reply",
    );
    checkStoppedVms(reply.vmsStopped, args.shutdownVms);
    record = HostRestartSchema.parse({
      requestedAt: new Date().toISOString(),
      restartIssued: reply.restartIssued,
      vmStateKnown: reply.restartIssued ? true : reply.vmStateKnown,
      markerRemains: reply.restartIssued ? false : reply.markerRemains,
      failure: reply.restartIssued ? null : reply.failure,
      lastBootTimeBefore: reply.restartIssued ? reply.lastBootTime : null,
      bootOrder: judgeBootOrder(pre.bootOrder),
      vmsStopped: reply.vmsStopped,
    });
    if (!reply.restartIssued) {
      // Counts only in the error and log; the record names the VMs.
      await ctx.writeResource("hostRestart", "host-restart", record);
    }
  } catch (e) {
    throw new Error(restartLostMessage(e, args.shutdownVms));
  }
  if (!reply.restartIssued) {
    throw new Error(
      `restartHost failed (${reply.failure}) after it began to stop VMs, ` +
        "and the host did not restart. " +
        (reply.vmStateKnown
          ? `${reply.vmsStopped.length} VM(s) are off and stay off; the ` +
            "host-restart record names them."
          : `The VM states could not be read: ${reply.vmsStopped.length} ` +
            "VM(s) are known to be off (the host-restart record names " +
            "them), and others named in shutdownVms may be off too. Check " +
            "every VM named in shutdownVms.") +
        (reply.markerRemains
          ? " The restart marker could not be removed, so updatesInstall " +
            "refuses (restart-requested) until the next boot."
          : ""),
    );
  }
  ctx.logger.info("restartHost: restart requested, {vms} VM(s) stopped", {
    vms: reply.vmsStopped.length,
  });
  try {
    return [await ctx.writeResource("hostRestart", "host-restart", record)];
  } catch (e) {
    throw new Error(
      `${e instanceof Error ? e.message : "restartHost failed"}. The ` +
        "restart was requested, but its record was not written. " +
        (args.shutdownVms.length
          ? `${reply.vmsStopped.length} VM(s) named in shutdownVms were ` +
            "stopped and stay off; check them. "
          : "") +
        // No host value in the message (remote output is never echoed):
        // the boot time is in the scan the operator ran before.
        "Run waitHost with sinceBootTime set to lastBootTime from the " +
        "updatesScan before the restart, then updatesScan.",
    );
  }
}

// --- waitHost --------------------------------------------------------------

/** A boot time this much later than the old one is a new boot. */
export const NEW_BOOT_MARGIN_MS = 30_000;
/** Boot times this close are the same boot (WMI's value can move a little). */
export const SAME_BOOT_MS = 5_000;

/** One waitHost poll: the host's boot time, or no answer. */
export type BootObservation =
  | { at: number; ok: true; bootTime: string; restartPending: boolean }
  | { at: number; ok: false };

/** What waitHost knows so far. */
export type BootWait = {
  since: number;
  current: number | null;
  boots: number;
  stableFrom: number | null;
};

/** Start a wait from the boot time before the restart. */
export function startBootWait(sinceBootTime: string): BootWait {
  const since = Date.parse(sinceBootTime);
  if (!Number.isFinite(since)) throw new Error("sinceBootTime is not a time");
  return { since, current: null, boots: 0, stableFrom: null };
}

/**
 * Fold one observation into the wait. The host is done only when it has
 * booted after `since`, has kept the same boot time for stableSec, and has
 * reported no pending restart through all of it. A failed poll, a new boot or
 * a pending restart starts the stable window again.
 */
export function observeBoot(
  w: BootWait,
  o: BootObservation,
  stableSec: number,
): { wait: BootWait; done: boolean } {
  if (!o.ok) return { wait: { ...w, stableFrom: null }, done: false };
  const boot = Date.parse(o.bootTime);
  if (!Number.isFinite(boot) || boot <= w.since + NEW_BOOT_MARGIN_MS) {
    return { wait: { ...w, stableFrom: null }, done: false };
  }
  let next = w;
  if (w.current === null || Math.abs(boot - w.current) > SAME_BOOT_MS) {
    next = { ...w, current: boot, boots: w.boots + 1, stableFrom: null };
  }
  if (o.restartPending) {
    return { wait: { ...next, stableFrom: null }, done: false };
  }
  const stableFrom = next.stableFrom ?? o.at;
  return {
    wait: { ...next, stableFrom },
    done: o.at - stableFrom >= stableSec * 1000,
  };
}

/**
 * A poll that did not get an answer from the host. Only this counts as "the
 * host is down"; a reply of the wrong shape is a failure, not a restart.
 */
export class PollTransportError extends Error {}

/** The clock and sleep waitHost uses; tests replace them. */
export const waitClock = {
  now: () => Date.now(),
  sleep: (ms: number, signal: AbortSignal) => abortableSleep(ms, signal),
};

/** Failures that end the wait at once: retrying cannot fix them. */
export const FATAL_POLL_FAILURES = ["host-key-refused", "permission-denied"];

/**
 * Poll until the host is stable after a new boot, or the time runs out. The
 * poll, clock and sleep are passed in so the logic is testable without a host.
 */
export async function waitForStableBoot(
  args: z.infer<typeof WaitHostArgsSchema>,
  poll: () => Promise<z.infer<typeof PsHostState>>,
  now: () => number,
  sleep: (ms: number) => Promise<void>,
): Promise<{ wait: BootWait; last: z.infer<typeof PsHostState> }> {
  let wait = startBootWait(args.sinceBootTime);
  const deadline = now() + args.timeoutSec * 1000;
  let last: z.infer<typeof PsHostState> | null = null;
  while (now() < deadline) {
    let o: BootObservation;
    try {
      const s = await poll();
      last = s;
      o = {
        at: now(),
        ok: true,
        bootTime: s.lastBootTime,
        restartPending: anyRestartPending(s.restartPending),
      };
    } catch (e) {
      if (!(e instanceof PollTransportError)) throw e;
      const msg = e.message;
      const fatal = FATAL_POLL_FAILURES.find((f) => msg.includes(f));
      if (fatal) {
        throw new Error(
          `waitHost stopped: ${fatal}. If the SSH key expired, run waitHost ` +
            "again with a new key; it changes nothing.",
        );
      }
      o = { at: now(), ok: false };
    }
    const step = observeBoot(wait, o, args.stableSec);
    wait = step.wait;
    // A poll that ends after the deadline does not count.
    if (step.done && last && now() <= deadline) return { wait, last };
    // Never sleep past the deadline.
    const left = deadline - now();
    if (left <= 0) break;
    await sleep(Math.min(args.pollSec * 1000, left));
  }
  throw new Error(
    `waitHost: the host was not stable within ${args.timeoutSec}s ` +
      `(new boots seen: ${wait.boots})`,
  );
}

/** Read-only script that returns the host state only. */
export const HostStateScript = UPDATE_FUNCTIONS + String.raw`
Get-HostState | ConvertTo-Json -Depth 4 -Compress
`;

/** The stored hostBoot record. */
export const HostBootSchema = z.object({
  checkedAt: z.string(),
  sinceBootTime: z.string(),
  lastBootTime: z.string(),
  bootsSeen: z.number().int().min(1),
  osBuild: z.string(),
  stableSec: z.number().int(),
}).strict();

function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new Error("cancelled"));
    const t = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(new Error("cancelled"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

async function waitHost(input: z.infer<typeof WaitHostArgsSchema>, ctx: Ctx) {
  const args = WaitHostArgsSchema.parse(input);
  const g = GlobalArgsSchema.parse(ctx.globalArgs);
  const poll = async () => {
    let raw: string;
    try {
      raw = await runPowerShell({ ...g, timeoutSec: 60 }, "", ctx.signal, {
        script: HostStateScript,
        data: {},
      });
    } catch (e) {
      // No reply, or a host-side failure while Windows starts its services:
      // both mean "not stable yet" and are retried; FATAL_POLL_FAILURES end
      // the wait. A reply of the wrong shape is not caught here: it fails.
      if (ctx.signal.aborted) throw e;
      throw new PollTransportError(
        e instanceof Error ? e.message : "unknown failure",
      );
    }
    return parseRow(
      PsHostState,
      oneEnvelope(raw, "waitHost"),
      "waitHost reply",
    );
  };
  const { wait, last } = await waitForStableBoot(
    args,
    poll,
    waitClock.now,
    (ms) => waitClock.sleep(ms, ctx.signal),
  );
  const record = HostBootSchema.parse({
    checkedAt: new Date().toISOString(),
    sinceBootTime: args.sinceBootTime,
    lastBootTime: last.lastBootTime,
    bootsSeen: wait.boots,
    osBuild: last.osBuild,
    stableSec: args.stableSec,
  });
  ctx.logger.info("waitHost: stable after {boots} boot(s)", {
    boots: wait.boots,
  });
  return [await ctx.writeResource("hostBoot", "host-boot", record)];
}

/** Methods that change the host or a guest; the live check runs before these. */
export const MUTATING_METHODS = [
  "buildWindowsImage",
  "createVm",
  "provisionWindows",
  "provisionLinux",
  "guestExec",
  "deleteDisk",
  "setProcessor",
  "setMemory",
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
 * The host-answers pre-flight check: one short, read-only call. A failure
 * reports the classified reason runPowerShell gives, which carries no host
 * text, and never the host or user.
 */
export async function hostAnswersCheck(
  globalArgs: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<{ pass: boolean; errors?: string[] }> {
  const g = GlobalArgsSchema.safeParse(globalArgs);
  if (!g.success) {
    return { pass: false, errors: ["global arguments are not valid"] };
  }
  try {
    const out = await runPowerShell(
      { ...g.data, timeoutSec: Math.min(g.data.timeoutSec, 30) },
      "@(Get-VMHost).Count",
      // Swamp's check context has no cancel signal today (globalArgs,
      // definition, methodName, repoDir, logger, dataRepository, modelType,
      // modelId). One is used if given; otherwise a cancel does not reach
      // this call, and its own timeout (at most 30 s) ends it.
      signal ?? new AbortController().signal,
    );
    if (out.trim() === "1") return { pass: true };
    return {
      pass: false,
      errors: ["the host did not report exactly one Hyper-V host"],
    };
  } catch (e) {
    const why = e instanceof Error ? e.message : "unknown failure";
    return { pass: false, errors: [`the Hyper-V host did not answer: ${why}`] };
  }
}

/**
 * Log a method's start, its end and a failure, at info and warning.
 *
 * Only the method name and a record count are logged: never arguments, names,
 * paths or remote text, which can identify private infrastructure or carry
 * secrets. A method that has more to say logs it itself.
 */
export function logged<A>(
  method: string,
  fn: (input: A, ctx: Ctx) => Promise<unknown[]>,
): (input: A, ctx: Ctx) => Promise<unknown[]> {
  return async (input, ctx) => {
    ctx.logger.info("{method}: starting", { method });
    let handles: unknown[];
    try {
      handles = await fn(input, ctx);
    } catch (e) {
      ctx.logger.warning("{method}: failed", { method });
      throw e;
    }
    ctx.logger.info("{method}: finished, {records} record(s) written", {
      method,
      records: handles.length,
    });
    return handles;
  };
}

/**
 * The model: read-only collection, plus lifecycle methods that mutate and are
 * guarded. Resource lifetimes are `infinite` with garbage collection rather
 * than a TTL, because a VM that stops being reported has usually been deleted
 * and that is worth keeping a record of, not expiring quietly.
 */
export const model = {
  type: "@jpisgeek/hyperv",
  version: "2026.12.26.2",
  globalArguments: GlobalArgsSchema,
  /**
   * Swamp runs these before the methods named in appliesTo. Checks receive
   * the global arguments but not a method's own arguments, so the guards on a
   * target (confirmName, exactly one match, no wildcard, no shared or base
   * disk) stay inside each method, before it changes anything.
   */
  checks: {
    "host-answers": {
      description: "The Hyper-V host answers over SSH and reports exactly " +
        "one Hyper-V host, before a method that changes it starts. Skip " +
        "with --skip-check-label live.",
      labels: ["live"],
      appliesTo: [...MUTATING_METHODS],
      execute: (
        context: { globalArgs: Record<string, unknown>; signal?: AbortSignal },
      ) => hostAnswersCheck(context.globalArgs, context.signal),
    },
  },

  /**
   * Migrations of stored global arguments, applied once per instance by Swamp.
   *
   * 2026.12.04.1 caps timeoutSec at 3600; 2026.11.25.1 accepted any positive
   * integer. A larger stored number is clamped to 3600, the most any SSH call
   * may now take. Anything else, including a value that is not a plain number,
   * is left exactly as it was. Later versions change no stored
   * argument.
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
  ],

  resources: {
    gpu: {
      description: "Host GPU partitions, VM adapters and assignable devices.",
      schema: GpuEnvelope,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    updateScan: {
      description: "Pending software updates and host restart facts, from " +
        "updatesScan.",
      schema: UpdateScanSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    updateInstall: {
      description: "Each approved update's outcome, from updatesInstall.",
      schema: UpdateInstallSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    hostRestart: {
      description: "A requested host restart: boot time before, boot order " +
        "verdict, VMs stopped.",
      schema: HostRestartSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    hostBoot: {
      description: "Proof of a stable boot after a restart, from waitHost.",
      schema: HostBootSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    image: {
      description: "Windows golden image metadata.",
      schema: ImageSchema,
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
    diskDelete: {
      description: "Verified removal of one virtual disk.",
      schema: DiskDeleteSchema,
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
    vmHost: {
      description: "The Hyper-V host itself: capacity and where it keeps VMs.",
      schema: VmHostSchema,
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
    vm: {
      description: "One record per virtual machine. Summary only -- no " +
        "device contents, no console credentials.",
      schema: VmSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    checkpoint: {
      description: "One record per checkpoint. createdAt is normalised to " +
        "ISO-8601 from the /Date(ms)/ form PowerShell emits.",
      schema: CheckpointSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    vmSwitch: {
      description: "One record per virtual switch, with its type resolved " +
        "from the numeric form PowerShell returns.",
      schema: VmSwitchSchema,
      lifetime: "infinite" as const,
      garbageCollection: 10,
    },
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
        "sinceBootTime, kept the same boot time for stableSec, and reports " +
        "no pending restart. Safe to run again.",
      arguments: WaitHostArgsSchema,
      execute: logged("waitHost", waitHost),
    },
    buildWindowsImage: {
      description: "Build a generic Windows image from an exact ISO edition.",
      arguments: BuildImageArgsSchema,
      execute: logged("buildWindowsImage", buildWindowsImage),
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
        "Create a stopped Generation 2 VM from a Linux disk image, with a cloud-init NoCloud seed disk (seed.vhdx, FAT32, label CIDATA) that holds the host name, one user with SSH public keys and no password, and optional packages. secureBoot is required: on uses the MicrosoftUEFICertificateAuthority template, off turns Secure Boot off for this VM. nestedVirtualization exposes the processor's virtualization extensions. Memory is static and automatic checkpoints are off. A failure removes the VM, its system disk and its seed disk. With diskMode copy (the default; the base image must have no parent), delete with deleteDisks removes both disks; with differencing, see the diskMode argument.",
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
        "A missing Hyper-V command leaves its list empty, as does a query with no results. " +
        "A command that fails stops the read. Capacity totals are decimal strings or null when unavailable.",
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
        "and use deleteDisk on its child.",
      arguments: DeleteArgsSchema,
      execute: logged("delete", deleteVm),
    },
  },
};
