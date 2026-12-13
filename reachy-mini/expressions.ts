/**
 * Expressions: a fixed allowlist of Pollen recorded moves for `express`.
 *
 * Each entry comes from a public Pollen Robotics dataset (Apache-2.0) at a
 * pinned revision. The daemon's play route starts a move at its first frame
 * with no initial goto, so the head would jump there. `express` first sends a
 * 1-second goto to the recorded start pose below, then plays the move.
 *
 * Selection: at most 7 s long, start pose within 10 degrees and 25 mm of
 * neutral, body yaw within 10 degrees for the whole move, and no anger, fear,
 * sleep, shutdown or internal app moves.
 */
import { z } from "npm:zod@4";

/** Dataset ids and the revisions the start poses were taken from. */
export const ExpressionDatasets = Object.freeze(
  {
    emotions: {
      id: "pollen-robotics/reachy-mini-emotions-library",
      revision: "1e0cb80386adcd85b79bebe2e1c4fa7959a1a3f6",
    },
    dances: {
      id: "pollen-robotics/reachy-mini-dances-library",
      revision: "3564295e72d41c1271f46bf5540a3fcad9d5f669",
    },
  } as const,
);

/** One allowlisted move. `sha256` is of the move JSON at the pinned revision. */
export type Expression = {
  library: keyof typeof ExpressionDatasets;
  use: string;
  sound: boolean;
  durationS: number;
  /** Largest absolute body yaw over the whole move, in radians. */
  maxBodyYaw: number;
  sha256: string;
  start: {
    head: {
      x: number;
      y: number;
      z: number;
      roll: number;
      pitch: number;
      yaw: number;
    };
    antennas: [number, number];
    bodyYaw: number;
  };
};

export const Expressions: Readonly<Record<string, Expression>> = Object.freeze({
  // Generated from the pinned dataset revisions above; values in metres and radians.
  success1: {
    library: "emotions",
    use: "a task finished well",
    sound: true,
    durationS: 2.3,
    maxBodyYaw: 0.1459,
    sha256: "c319b0c13c867f13b5200621662034c482e3ad079193f4ba5478a793f4c1cf11",
    start: {
      head: {
        x: -0.0165,
        y: -0.004,
        z: 0.0103,
        roll: 0.0067,
        pitch: -0.0664,
        yaw: -0.0606,
      },
      antennas: [-0.1878, 0.2668],
      bodyYaw: -0.1459,
    },
  },
  yes1: {
    library: "emotions",
    use: "yes, agreement",
    sound: true,
    durationS: 3.4,
    maxBodyYaw: 0.0,
    sha256: "b355cabc9c7ef844055b2b3bb96ca914118fab1c842429e724f512852aa47568",
    start: {
      head: {
        x: -0.0013,
        y: -0.0069,
        z: 0.02,
        roll: 0.0508,
        pitch: 0.0578,
        yaw: -0.1307,
      },
      antennas: [-0.1692, 0.3677],
      bodyYaw: 0.0,
    },
  },
  welcoming1: {
    library: "emotions",
    use: "a greeting",
    sound: true,
    durationS: 3.5,
    maxBodyYaw: 0.0,
    sha256: "abeb5233b28118c66111875345d441e76ae54346a4e79a25914d07dcc1aedced",
    start: {
      head: {
        x: -0.0066,
        y: -0.0108,
        z: 0.01,
        roll: 0.0487,
        pitch: -0.0946,
        yaw: -0.0186,
      },
      antennas: [-0.1371, 0.0794],
      bodyYaw: 0.0,
    },
  },
  come1: {
    library: "emotions",
    use: "come here, someone is needed",
    sound: true,
    durationS: 3.2,
    maxBodyYaw: 0.0568,
    sha256: "b890f8eac865c8d78d97afb344717f31d9f1917e243d4e298c088fa2fb25bc71",
    start: {
      head: {
        x: -0.0118,
        y: 0.0006,
        z: 0.004,
        roll: 0.0178,
        pitch: -0.0349,
        yaw: -0.0694,
      },
      antennas: [0.0, 0.0],
      bodyYaw: -0.0568,
    },
  },
  inquiring2: {
    library: "emotions",
    use: "a light question, waiting for an answer",
    sound: true,
    durationS: 2.6,
    maxBodyYaw: 0.121,
    sha256: "835a8e49b0335788ab730d052eb2fc5d08d624c22947e9108acdaa93eb67ed2e",
    start: {
      head: {
        x: -0.0101,
        y: 0.0017,
        z: 0.0086,
        roll: 0.0821,
        pitch: -0.101,
        yaw: -0.0688,
      },
      antennas: [-0.0922, 0.2419],
      bodyYaw: 0.121,
    },
  },
  uncertain1: {
    library: "emotions",
    use: "unsure, stuck",
    sound: true,
    durationS: 6.1,
    maxBodyYaw: 0.0,
    sha256: "897f80471bd2eb3a073dd05dd82bbd428cca2d8051181cf5526bdbbe021dd0e9",
    start: {
      head: {
        x: -0.0033,
        y: 0.0009,
        z: 0.0115,
        roll: 0.0262,
        pitch: -0.0289,
        yaw: -0.0009,
      },
      antennas: [-0.0757, 0.1299],
      bodyYaw: 0.0,
    },
  },
  downcast1: {
    library: "emotions",
    use: "bad news, something failed",
    sound: true,
    durationS: 5.9,
    maxBodyYaw: 0.1619,
    sha256: "0079878a3dbd7be21192764ae9ac7aee5c4a3e472f8cf30995e9227d123bf808",
    start: {
      head: {
        x: -0.0075,
        y: -0.0045,
        z: -0.0011,
        roll: 0.0739,
        pitch: 0.0515,
        yaw: 0.0856,
      },
      antennas: [-0.0563, 0.2733],
      bodyYaw: 0.1619,
    },
  },
  understanding2: {
    library: "emotions",
    use: "understood",
    sound: true,
    durationS: 2.6,
    maxBodyYaw: 0.0,
    sha256: "78294e3e9b71a590d488e9578a0c1b123ad4c6236a3a4af8ef4a74707a2cf4e6",
    start: {
      head: {
        x: -0.0122,
        y: -0.0106,
        z: 0.016,
        roll: 0.0623,
        pitch: 0.0259,
        yaw: 0.0308,
      },
      antennas: [-0.1409, 0.2192],
      bodyYaw: 0.0,
    },
  },
  thoughtful2: {
    library: "emotions",
    use: "thinking",
    sound: true,
    durationS: 5.5,
    maxBodyYaw: 0.0,
    sha256: "fb07c774e2f52d098833e23ee43dece8adf7c85951bcdce5481d8e38fc2f0b0a",
    start: {
      head: {
        x: -0.0112,
        y: -0.0039,
        z: 0.0073,
        roll: 0.009,
        pitch: -0.0988,
        yaw: 0.0296,
      },
      antennas: [-0.2091, 0.1784],
      bodyYaw: 0.0,
    },
  },
  serenity1: {
    library: "emotions",
    use: "calm, almost still",
    sound: true,
    durationS: 4.6,
    maxBodyYaw: 0.0211,
    sha256: "759246affdd6c208be7606cb8fc7035906a6806845ba31ea81d3ced08eec8619",
    start: {
      head: {
        x: -0.0006,
        y: 0.0015,
        z: -0.001,
        roll: 0.0007,
        pitch: 0.0022,
        yaw: -0.001,
      },
      antennas: [0.0318, 0.3273],
      bodyYaw: -0.0211,
    },
  },
  relief1: {
    library: "emotions",
    use: "relief, a problem is solved",
    sound: true,
    durationS: 5.0,
    maxBodyYaw: 0.0,
    sha256: "5c409f15ac4a11e2baf760f4146146b84a2c3ab8a5efc97b2bc5014de20b138f",
    start: {
      head: {
        x: -0.0118,
        y: -0.0023,
        z: -0.0019,
        roll: 0.0366,
        pitch: 0.0081,
        yaw: -0.0161,
      },
      antennas: [0.0, 0.0],
      bodyYaw: 0.0,
    },
  },
  simple_nod: {
    library: "dances",
    use: "a silent nod",
    sound: false,
    durationS: 1.8,
    maxBodyYaw: 0.0,
    sha256: "3f4dd31fdcc48691386ae562bb0f53fbb7f7ec7e5969fdd0edb4d72a1ba19d50",
    start: {
      head: { x: 0.0, y: 0.0, z: 0.0, roll: 0.0, pitch: -0.0046, yaw: 0.0 },
      antennas: [0.0104, -0.0104],
      bodyYaw: 0.0,
    },
  },
  yeah_nod: {
    library: "dances",
    use: "a silent emphatic nod",
    sound: false,
    durationS: 1.9,
    maxBodyYaw: 0.0,
    sha256: "e646a1faf9e32b20bc159a8414cfcc8383a0b9a9d315b19fc61ec884eeeb308f",
    start: {
      head: { x: 0.0, y: 0.0, z: 0.0, roll: 0.0, pitch: -0.0, yaw: 0.0 },
      antennas: [-0.1285, -0.1285],
      bodyYaw: 0.0,
    },
  },
});

export const ExpressionName = z.enum(
  Object.keys(Expressions) as [string, ...string[]],
);

/** Seconds for the goto to the start pose (the official example uses 1.0). */
export const StartGotoSeconds = 1.0;

/** The fixed play path. Dataset and move come from the table, never input. */
export function expressionPlayPath(name: string): string {
  const entry = Expressions[name];
  if (!entry) throw new Error(`Unknown expression: ${name}`);
  return `/api/move/play/recorded-move-dataset/${
    ExpressionDatasets[entry.library].id
  }/${name}`;
}

/** The goto body that brings the robot to the move's first frame. */
export function expressionGotoBody(name: string) {
  const entry = Expressions[name];
  if (!entry) throw new Error(`Unknown expression: ${name}`);
  return {
    head_pose: { ...entry.start.head },
    antennas: [...entry.start.antennas],
    body_yaw: entry.start.bodyYaw,
    duration: StartGotoSeconds,
  };
}

/** The allowlist key: `express:<name>`, plus `:quiet-hours` in quiet hours. */
export function expressKey(name: string, quiet: boolean): string {
  return `express:${name}${quiet ? ":quiet-hours" : ""}`;
}
