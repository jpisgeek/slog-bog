// A planned module: its title and one-line description. No reads.
import { CHARTERS } from "../shared/charters.ts";
import { MODULES, type ModuleId } from "../shared/routes.ts";

export function Stub({ id }: { id: ModuleId }) {
  const m = MODULES.find((x) => x.id === id)!;
  const c = CHARTERS[id];
  return (
    <section className="cc-card">
      <p className="cc-kicker">Planned</p>
      <h1 className="cc-h1">{m.title}</h1>
      <p>{c.charter}</p>
      <p className="cc-dim">This module is planned for a later version. It reads no data in this release.</p>
    </section>
  );
}
