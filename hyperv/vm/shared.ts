import { encodeCommand } from "../_lib/transport.ts";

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
