import React, { useState, useMemo } from 'react';
import type { Severity } from 'shared';
import { useTimeline } from '../../hooks/useData';
import EmptyState from '../shared/EmptyState';
import TimelineEventCard from './TimelineEvent';

const SEVERITIES: Array<Severity | 'ALL'> = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const Timeline: React.FC = () => {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const { data, isLoading, error } = useTimeline();

  const events = useMemo(() => {
    if (!data) return [];
    let list = [...(data.data ?? [])];

    // Severity filter
    if (severityFilter !== 'ALL') {
      list = list.filter((evt) => evt.severity === severityFilter);
    }

    // Sort by date descending (most recent first)
    list.sort(
      (a, b) => new Date(b.date).getTime() - new Date(a.date).getTime()
    );

    return list;
  }, [data, severityFilter]);

  if (error) {
    return (
      <div className="p-6">
        <EmptyState message="Error al cargar la timeline" icon="!" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-display font-bold text-zinc-100 uppercase tracking-wider">
          Timeline
        </h2>
      </div>

      {/* Severity filter buttons */}
      <div className="flex items-center gap-1.5 flex-wrap">
        {SEVERITIES.map((s) => {
          const isActive = severityFilter === s;
          let btnColor = '';
          if (isActive) {
            switch (s) {
              case 'CRITICAL':
                btnColor = 'bg-red-500/20 text-red-400 border-red-500/40';
                break;
              case 'HIGH':
                btnColor = 'bg-orange-500/20 text-orange-400 border-orange-500/40';
                break;
              case 'MEDIUM':
                btnColor = 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40';
                break;
              case 'LOW':
                btnColor = 'bg-green-500/20 text-green-400 border-green-500/40';
                break;
              default:
                btnColor = 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40';
            }
          }

          return (
            <button
              key={s}
              onClick={() => setSeverityFilter(s)}
              className={`
                px-2.5 py-1 text-[11px] font-mono font-semibold uppercase tracking-wider rounded border
                transition-colors
                ${
                  isActive
                    ? btnColor
                    : 'bg-transparent text-zinc-500 border-zinc-700 hover:border-zinc-600 hover:text-zinc-400'
                }
              `}
            >
              {s}
            </button>
          );
        })}
      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="flex items-center justify-center py-16">
          <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        </div>
      )}

      {/* Empty state */}
      {!isLoading && events.length === 0 && (
        <EmptyState
          message={severityFilter !== 'ALL' ? 'Sin eventos para este filtro' : 'No hay eventos en la timeline'}
          icon="?"
        />
      )}

      {/* Timeline scroll area */}
      {!isLoading && events.length > 0 && (
        <div className="relative max-h-[calc(100vh-240px)] overflow-y-auto pr-2">
          {/* Left vertical gradient line */}
          <div
            className="absolute left-[5.75rem] top-0 bottom-0 w-px pointer-events-none"
            style={{
              background: 'linear-gradient(to bottom, #ef4444 0%, #f97316 25%, #eab308 50%, #3f3f46 100%)',
            }}
          />

          {/* Events */}
          <div className="relative">
            {events.map((event) => (
              <TimelineEventCard key={event.id} event={event} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default Timeline;
