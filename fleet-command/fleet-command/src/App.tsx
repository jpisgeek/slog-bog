import { type ComponentType, lazy, type LazyExoticComponent, useCallback, useState } from "react";
import { useSwamp } from "@swamp-club/app-sdk/react";
import { type ModuleId, type ModuleProps, parseRoute } from "./shared/routes.ts";
import { Shell } from "./shell/Shell.tsx";
import { Stub } from "./shell/Stub.tsx";

type Loader = () => Promise<{ default: ComponentType<ModuleProps> }>;

// Each built module is its own lazy chunk; planned modules render the stub,
// which makes no reads.
const LOADERS: Partial<Record<ModuleId, Loader>> = {
  command: () => import("./modules/command/index.tsx"),
  hosts: () => import("./modules/hosts/index.tsx"),
  quest: () => import("./modules/quest/index.tsx"),
};

// React caches a rejected lazy(), so retrying a module needs a fresh lazy();
// only the failed module is rebuilt, so loaded modules don't suspend again.
type Lazies = Partial<Record<ModuleId, LazyExoticComponent<ComponentType<ModuleProps>>>>;

function makeLazies(): Lazies {
  return Object.fromEntries(
    (Object.entries(LOADERS) as [ModuleId, Loader][]).map(([id, load]) => [id, lazy(load)]),
  ) as Lazies;
}

export function App() {
  const { path } = useSwamp();
  const route = parseRoute(path);
  const [gen, setGen] = useState(0);
  const [modules, setModules] = useState(makeLazies);
  const retry = useCallback((id: ModuleId) => {
    const load = LOADERS[id];
    if (load) setModules((m) => ({ ...m, [id]: lazy(load) }));
    setGen((g) => g + 1);
  }, []);
  const Module = modules[route.module];
  return (
    <Shell route={route} onRetry={() => retry(route.module)} retryKey={gen}>
      {Module ? <Module rest={route.rest} query={route.query} /> : <Stub id={route.module} />}
    </Shell>
  );
}
