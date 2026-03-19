import React from 'react';
import type { TimelineEvent as TimelineEventType } from 'shared';
import { severityColor } from '../../lib/colors';
import SeverityBadge from '../shared/SeverityBadge';
import { formatDate } from '../../lib/format';

interface Props {
  event: TimelineEventType;
}

const TimelineEventCard: React.FC<Props> = ({ event }) => {
  const dotColor = severityColor(event.severity);

  return (
    <div className="relative flex gap-4 pb-8 last:pb-0">
      {/* Date label (left side) */}
      <div className="flex-shrink-0 w-20 text-right pt-1">
        <span className="text-[10px] text-zinc-500 font-mono leading-tight">
          {formatDate(event.date)}
        </span>
      </div>

      {/* Vertical line connector + severity dot */}
      <div className="relative flex flex-col items-center flex-shrink-0">
        {/* Dot */}
        <div
          className="w-3.5 h-3.5 rounded-full border-2 flex-shrink-0 mt-1.5 z-10"
          style={{
            backgroundColor: dotColor,
            borderColor: dotColor,
            boxShadow: `0 0 8px ${dotColor}60`,
          }}
        />
        {/* Connecting line segment (hidden on last item via CSS) */}
        <div className="w-px flex-1 bg-gradient-to-b from-zinc-700 to-zinc-800/30 mt-1" />
      </div>

      {/* Event card (right side) */}
      <div className="flex-1 bg-[#0d1420] border border-zinc-800 rounded-lg p-4 card-hover min-w-0">
        {/* Title + severity badge */}
        <div className="flex items-start justify-between gap-2 mb-2">
          <h4 className="text-sm font-semibold text-zinc-100 font-mono leading-snug">
            {event.title}
          </h4>
          <SeverityBadge severity={event.severity} small />
        </div>

        {/* Description */}
        <p className="text-xs text-zinc-400 leading-relaxed mb-3">
          {event.description}
        </p>

        {/* Category badge */}
        <div className="flex items-center gap-2 mb-3">
          <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
            {event.category}
          </span>
        </div>

        {/* Related CVEs */}
        {event.relatedCVEs.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap mb-2">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-1">
              CVEs:
            </span>
            {event.relatedCVEs.map((cveId) => (
              <span
                key={cveId}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-orange-500/10 text-orange-400 border border-orange-500/20"
              >
                {cveId}
              </span>
            ))}
          </div>
        )}

        {/* Related Actors */}
        {event.relatedActors.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-1">
              Actores:
            </span>
            {event.relatedActors.map((actor) => (
              <span
                key={actor}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/10 text-red-400 border border-red-500/20"
              >
                {actor}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default TimelineEventCard;
