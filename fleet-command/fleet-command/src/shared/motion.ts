// Motion guards: every loop, CSS animation and timer stops when
// the viewer prefers reduced motion or the app is not visible.
import { useEffect, useState } from "react";
import { useSwamp } from "@swamp-club/app-sdk/react";

const QUERY = "(prefers-reduced-motion: reduce)";

export function usePrefersReducedMotion(): boolean {
  const [reduce, setReduce] = useState(
    () => typeof matchMedia === "function" && matchMedia(QUERY).matches,
  );
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const mq = matchMedia(QUERY);
    const on = () => setReduce(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return reduce;
}

/** True only when continuous motion is allowed right now. */
export function useMotionAllowed(): boolean {
  const { visible } = useSwamp();
  return visible && !usePrefersReducedMotion();
}

/**
 * setInterval that runs only while motion is allowed (or, with
 * essential=true, only while visible: for data refresh, not decoration).
 */
export function useGuardedInterval(fn: () => void, ms: number, essential = false): void {
  const { visible } = useSwamp();
  const motion = useMotionAllowed();
  const run = essential ? visible : motion;
  useEffect(() => {
    if (!run) return;
    const t = setInterval(fn, ms);
    return () => clearInterval(t);
  }, [run, fn, ms]);
}
