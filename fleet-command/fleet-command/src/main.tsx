import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { SwampAppProvider } from "@swamp-club/app-sdk/react";
import { Toaster, TooltipProvider } from "@swamp-club/ui";
import { App } from "./App.tsx";
import { forceDark } from "./shared/ui.tsx";
import "./index.css";
// Empty unless built with FLEET_COMMAND_FONTS=1 (see vite.config.ts and README).
import "virtual:fleet-command-fonts";

forceDark();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <SwampAppProvider
      fallback={<p className="p-6 text-muted-foreground">Connecting…</p>}
    >
      <TooltipProvider>
        <App />
        <Toaster />
      </TooltipProvider>
    </SwampAppProvider>
  </StrictMode>,
);
