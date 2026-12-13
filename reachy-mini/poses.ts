/**
 * Fixed head and antenna poses for `look` and `antennas`.
 *
 * Frames (Pollen docs, world frame): x forward, y to the robot's left, z up,
 * right-handed. So a positive yaw turns the head to the robot's left, a
 * positive pitch tips the nose down, and a positive roll tilts the head
 * toward the robot's right. Head poses use the daemon's XYZRPY form
 * (metres, radians, extrinsic xyz). Every head preset keeps the body yaw at
 * 0 and stays well inside the documented limits (pitch and roll 40 degrees,
 * head-body yaw difference 65 degrees).
 *
 * Antennas are `[right, left]` in radians. `neutral` is the daemon's
 * wake-up position and `folded` its sleep position; `half` is midway.
 */
import { z } from "npm:zod@4";

const deg = (d: number) => Math.round(((d * Math.PI) / 180) * 1e4) / 1e4;

/** One head preset: angles in degrees (stored), sent in radians. */
export const LookPresets = Object.freeze(
  {
    neutral: { roll: 0, pitch: 0, yaw: 0 },
    left: { roll: 0, pitch: 0, yaw: 25 },
    right: { roll: 0, pitch: 0, yaw: -25 },
    up: { roll: 0, pitch: -15, yaw: 0 },
    down: { roll: 0, pitch: 15, yaw: 0 },
    tilt_left: { roll: -15, pitch: 0, yaw: 0 },
    tilt_right: { roll: 15, pitch: 0, yaw: 0 },
  } as const,
);

/** Antenna presets, `[right, left]` in radians. */
export const AntennaPresets = Object.freeze(
  {
    neutral: [-0.1745, 0.1745],
    half: [-1.6, 1.6],
    folded: [-3.05, 3.05],
  } as const,
);

export const LookPreset = z.enum(
  Object.keys(LookPresets) as [keyof typeof LookPresets],
);
export const AntennaPreset = z.enum(
  Object.keys(AntennaPresets) as [keyof typeof AntennaPresets],
);

/** Seconds for every pose goto. */
export const PoseGotoSeconds = 1.0;

/** The goto body for a head preset: head only, body yaw 0, antennas unchanged. */
export function lookGotoBody(preset: z.infer<typeof LookPreset>) {
  const p = LookPresets[preset];
  return {
    head_pose: {
      x: 0,
      y: 0,
      z: 0,
      roll: deg(p.roll),
      pitch: deg(p.pitch),
      yaw: deg(p.yaw),
    },
    body_yaw: 0,
    duration: PoseGotoSeconds,
  };
}

/** The goto body for an antenna preset: antennas only. */
export function antennasGotoBody(preset: z.infer<typeof AntennaPreset>) {
  return {
    antennas: [...AntennaPresets[preset]],
    duration: PoseGotoSeconds,
  };
}
