// The laptop hero: Command at the hub, the
// other nine modules evenly round it. A module with an act item gets a red
// (--cc-bad) ring and a brighter mint path; the focused module (the worst act
// item's) also gets a static mint glow (a radial-gradient disc in CSS, no
// filter, no animation). Magenta stays reserved for "running". Planned modules
// show as "planned". The only continuous animation on the screen is the
// flow on the focused module's path, and it runs only while useMotionAllowed()
// (visible and not reduced motion).
import { useSwamp } from "@swamp-club/app-sdk/react";
import { type Level, LEVEL_LABEL } from "../../shared/attention.ts";
import { useMotionAllowed } from "../../shared/motion.ts";
import { buildPath, MODULES, type ModuleId } from "../../shared/routes.ts";

export interface NodeState { level: Level | null; count: number }

const W = 1000;
const H = 480;
const HUB = { x: W / 2, y: 240 };
const RX = 400;
const RY = 140;

export function SystemMap({ states, focus }: { states: Record<ModuleId, NodeState>; focus: ModuleId | null }) {
  const { navigate } = useSwamp();
  const motion = useMotionAllowed();
  const others = MODULES.filter((m) => m.id !== "command");
  const pos = others.map((m, i) => {
    // evenly spaced, starting at the top: n nodes over a full turn (divide by n)
    const a = -Math.PI / 2 + (i / others.length) * Math.PI * 2;
    return { m, x: HUB.x + RX * Math.cos(a), y: HUB.y + RY * Math.sin(a) };
  });
  return (
    <svg className="cc-sysmap" viewBox={`0 0 ${W} ${H}`} role="group" aria-label="System map">
      <defs>
        <radialGradient id="cc-glow-g">
          <stop offset="0%" className="cc-glow-in" />
          <stop offset="100%" className="cc-glow-out" />
        </radialGradient>
      </defs>
      {pos.map(({ m, x, y }) => {
        const s = states[m.id];
        const bad = s.level === "act";
        const cx = (HUB.x + x) / 2;
        const cy = (HUB.y + y) / 2 + (y < HUB.y ? -40 : 40);
        const cls = ["cc-edge", bad ? "cc-edge-bad" : "", s.level === null ? "cc-edge-idle" : "",
          bad && m.id === focus && motion ? "cc-edge-flow" : ""].join(" ");
        return <path key={`e-${m.id}`} className={cls} d={`M${HUB.x} ${HUB.y} Q${cx} ${cy} ${x} ${y}`} />;
      })}
      <g className="cc-node cc-node-hub" transform={`translate(${HUB.x} ${HUB.y})`}>
        <circle r="40" />
        <text className="cc-node-title" y="5">Command</text>
      </g>
      {pos.map(({ m, x, y }) => {
        const s = states[m.id];
        const label = s.level === null ? "planned" : `${LEVEL_LABEL[s.level]}${s.count ? `, ${s.count}` : ""}`;
        return (
          <g
            key={m.id}
            className={`cc-node cc-node-${s.level ?? "idle"}`}
            transform={`translate(${x} ${y})`}
            role="button"
            tabIndex={0}
            aria-label={`${m.title}: ${label}`}
            onClick={() => navigate(buildPath(m.id))}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                navigate(buildPath(m.id));
              }
            }}
          >
            <circle className="cc-node-hit" r="44" />
            {m.id === focus && <circle className="cc-node-glow" r="46" />}
            <circle className="cc-node-ring" r="28" />
            <text className="cc-node-n" y="5">{m.n}</text>
            {/* labels sit on the side away from the hub, so they never cross the node's own path */}
            <text className="cc-node-title" y={y < HUB.y ? -60 : 50}>{m.title}</text>
            <text className="cc-node-state" y={y < HUB.y ? -42 : 68}>{label}</text>
          </g>
        );
      })}
    </svg>
  );
}
