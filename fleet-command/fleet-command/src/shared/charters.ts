// One-line charters and boundaries per module. The boundary between modules
// is this folder layout plus reads.ts ALLOW. Planned modules show their
// charter as the one-line description of what a later version adds.
import type { ModuleId } from "./routes.ts";

export const CHARTERS: Record<ModuleId, { charter: string; boundary: string }> = {
  command: {
    charter: "Tell you what needs you, across every domain, at a glance.",
    boundary: "Summarises and routes only; every item opens in its owning module.",
  },
  hosts: {
    charter: "Keep every machine up and within capacity, and show its events.",
    boundary: "Installed software is Software; posture and patches are Security; services are Services.",
  },
  runs: {
    charter: "Prove the automation ran, and keep every schedule's state in view.",
    boundary: "Whether a service answers is Services; whether Swamp is current is Security.",
  },
  agents: {
    charter: "Show what each agent is doing, and catch the stuck ones.",
    boundary: "Read-only; never types into a terminal. Workflows agents start are Runs.",
  },
  security: {
    charter: "Keep posture on and patches current.",
    boundary: "What is installed is Software; the fix itself is an operator window.",
  },
  services: {
    charter: "Know what you run and whether it answers.",
    boundary: "Machines underneath are Hosts; the router and certificates are Network.",
  },
  software: {
    charter: "Control what is installed on each machine.",
    boundary: "Security-relevant versions are judged in Security.",
  },
  quest: {
    charter: "Show your Swamp Club Quest standing, polled on schedule.",
    boundary: "Quest board data only, for the user set in your @jpisgeek/quest-board behavior.",
  },
  network: {
    charter: "Watch the edge: internet, router, tunnel and certificates.",
    boundary: "Service probes are Services.",
  },
  inventory: {
    charter: "Record what you own and where it is.",
    boundary: "Live state is Hosts. This is the record, not the monitor.",
  },
};
