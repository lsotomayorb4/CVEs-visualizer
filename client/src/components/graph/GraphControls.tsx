import React from 'react';
import { NODE_COLORS, NODE_ICONS } from 'shared';

// ── Props ──────────────────────────────────────────────────
interface Props {
  filterTypes: string[];
  onFilterChange: (types: string[]) => void;
  onZoomReset?: () => void;
  nodeCounts?: Record<string, number>;
}

const ALL_TYPES = ['actor', 'cve', 'attack', 'target', 'campaign'] as const;

const TYPE_LABELS: Record<string, string> = {
  actor: 'Actors',
  cve: 'CVEs',
  attack: 'Attacks',
  target: 'Targets',
  campaign: 'Campaigns',
};

const GraphControls: React.FC<Props> = ({
  filterTypes,
  onFilterChange,
  onZoomReset,
  nodeCounts,
}) => {
  const handleToggle = (type: string) => {
    const isActive = filterTypes.includes(type);
    if (isActive) {
      // Removing a filter type
      const next = filterTypes.filter((t) => t !== type);
      onFilterChange(next);
    } else {
      onFilterChange([...filterTypes, type]);
    }
  };

  return (
    <div
      className="absolute top-3 right-3 z-20 flex flex-col gap-2 p-3 rounded-lg border border-zinc-800 bg-[#0d1420]/95 backdrop-blur-sm shadow-xl shadow-black/40"
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      <span className="text-[10px] uppercase tracking-widest text-zinc-500 mb-0.5">
        Filter Nodes
      </span>

      <div className="flex flex-col gap-1.5">
        {ALL_TYPES.map((type) => {
          const active = filterTypes.length === 0 || filterTypes.includes(type);
          const color = NODE_COLORS[type] ?? '#6b7280';
          const icon = NODE_ICONS[type] ?? '?';
          const count = nodeCounts?.[type];

          return (
            <button
              key={type}
              onClick={() => handleToggle(type)}
              className={`
                flex items-center gap-2 px-2.5 py-1.5 rounded text-xs transition-all duration-150
                ${
                  active
                    ? 'border bg-white/5'
                    : 'border border-transparent bg-transparent opacity-40 hover:opacity-70'
                }
              `}
              style={{
                borderColor: active ? color : 'transparent',
                fontFamily: "'JetBrains Mono', monospace",
              }}
            >
              <span
                className="text-sm"
                style={{ color: active ? color : '#6b7280' }}
              >
                {icon}
              </span>
              <span
                className="text-zinc-300"
                style={{ color: active ? '#d4d4d8' : '#6b7280' }}
              >
                {TYPE_LABELS[type] ?? type}
              </span>
              {count != null && (
                <span
                  className="ml-auto text-[10px] tabular-nums"
                  style={{ color: active ? color : '#52525b' }}
                >
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="border-t border-zinc-800 mt-1 pt-2">
        <button
          onClick={onZoomReset}
          className="
            w-full flex items-center justify-center gap-1.5 px-2.5 py-1.5
            rounded text-xs text-zinc-400 border border-zinc-800
            hover:border-zinc-600 hover:text-zinc-200
            transition-all duration-150 bg-transparent
          "
          style={{ fontFamily: "'JetBrains Mono', monospace" }}
        >
          <svg
            className="w-3.5 h-3.5"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth={2}
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z"
            />
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M11 8v6M8 11h6"
            />
          </svg>
          Reset Zoom
        </button>
      </div>
    </div>
  );
};

export default GraphControls;
