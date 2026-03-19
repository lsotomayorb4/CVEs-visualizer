import React from 'react';
import type { GeoEvent } from 'shared';
import SeverityBadge from '../shared/SeverityBadge';
import { formatDate } from '../../lib/format';

interface Props {
  event: GeoEvent | null;
  x: number;
  y: number;
}

const MapTooltip: React.FC<Props> = ({ event, x, y }) => {
  if (!event) return null;

  return (
    <div
      className="absolute z-50 pointer-events-none"
      style={{
        left: x + 12,
        top: y - 8,
        maxWidth: 280,
      }}
    >
      <div className="bg-[#0d1420] border border-zinc-800 rounded-md p-3 shadow-xl shadow-black/50">
        <div className="flex items-center gap-2 mb-2">
          <span className="text-sm font-semibold text-zinc-100 font-mono truncate">
            {event.label}
          </span>
          <SeverityBadge severity={event.severity} small />
        </div>

        <p className="text-xs text-zinc-500 font-mono mb-2">
          {formatDate(event.date)}
        </p>

        <p className="text-xs text-zinc-400 font-mono mb-3 line-clamp-2">
          {event.detail}
        </p>

        {event.actors.length > 0 && (
          <div className="mb-2">
            <span className="text-[10px] uppercase tracking-wider text-zinc-600 font-mono">
              Actors
            </span>
            <div className="flex flex-wrap gap-1 mt-1">
              {event.actors.map((actor) => (
                <span
                  key={actor}
                  className="px-1.5 py-0.5 bg-red-500/10 border border-red-500/20 rounded text-[10px] text-red-400 font-mono"
                >
                  {actor}
                </span>
              ))}
            </div>
          </div>
        )}

        {event.cves.length > 0 && (
          <div>
            <span className="text-[10px] uppercase tracking-wider text-zinc-600 font-mono">
              CVEs
            </span>
            <div className="flex flex-wrap gap-1 mt-1">
              {event.cves.map((cve) => (
                <span
                  key={cve}
                  className="px-1.5 py-0.5 bg-orange-500/10 border border-orange-500/20 rounded text-[10px] text-orange-400 font-mono"
                >
                  {cve}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default MapTooltip;
