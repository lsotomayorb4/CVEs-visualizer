import React from 'react';
import { NODE_COLORS, NODE_ICONS, LINK_COLORS } from 'shared';

const NODE_ENTRIES: { type: string; label: string }[] = [
  { type: 'actor', label: 'Actor' },
  { type: 'cve', label: 'CVE' },
  { type: 'attack', label: 'Attack' },
  { type: 'target', label: 'Target' },
  { type: 'campaign', label: 'Campaign' },
];

const LINK_ENTRIES: { type: string; label: string }[] = [
  { type: 'exploits', label: 'Exploits' },
  { type: 'uses', label: 'Uses' },
  { type: 'targets', label: 'Targets' },
  { type: 'includes', label: 'Includes' },
  { type: 'affects', label: 'Affects' },
];

const GraphLegend: React.FC = () => {
  return (
    <div
      className="
        absolute bottom-3 left-3 z-20
        p-3 rounded-lg border border-zinc-800
        bg-[#0d1420]/95 backdrop-blur-sm shadow-xl shadow-black/40
      "
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      {/* Node types */}
      <span className="text-[9px] uppercase tracking-widest text-zinc-600 block mb-1.5">
        Nodes
      </span>
      <div className="flex flex-col gap-1 mb-3">
        {NODE_ENTRIES.map(({ type, label }) => (
          <div key={type} className="flex items-center gap-2">
            <span
              className="inline-flex items-center justify-center w-5 h-5 rounded-full text-[11px] border"
              style={{
                borderColor: NODE_COLORS[type],
                color: NODE_COLORS[type],
                backgroundColor: `${NODE_COLORS[type]}10`,
              }}
            >
              {NODE_ICONS[type]}
            </span>
            <span className="text-[10px] text-zinc-400">{label}</span>
          </div>
        ))}
      </div>

      {/* Link types */}
      <span className="text-[9px] uppercase tracking-widest text-zinc-600 block mb-1.5">
        Links
      </span>
      <div className="flex flex-col gap-1">
        {LINK_ENTRIES.map(({ type, label }) => (
          <div key={type} className="flex items-center gap-2">
            <span
              className="inline-block w-5 h-0.5 rounded-full"
              style={{ backgroundColor: LINK_COLORS[type] }}
            />
            <span className="text-[10px] text-zinc-400">{label}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default GraphLegend;
