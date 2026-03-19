import React from 'react';
import { useUpdateHistory } from '../../hooks/useData';
import { formatRelative, formatNumber } from '../../lib/format';
import EmptyState from '../shared/EmptyState';

const UpdateHistory: React.FC = () => {
  const { data: history, isLoading, error } = useUpdateHistory();

  if (error) {
    return (
      <div className="p-6">
        <EmptyState message="Error al cargar el historial" icon="!" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      {/* Header */}
      <h2 className="text-lg font-display font-bold text-zinc-100 uppercase tracking-wider">
        Historial de Actualizaciones
      </h2>

      {/* Loading state */}
      {isLoading && (
        <div className="flex items-center justify-center py-16">
          <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        </div>
      )}

      {/* Empty state */}
      {!isLoading && (!history || history.length === 0) && (
        <EmptyState message="No hay historial de actualizaciones" icon="?" />
      )}

      {/* History table */}
      {!isLoading && history && history.length > 0 && (
        <div className="bg-[#0d1420] border border-zinc-800 rounded-lg overflow-hidden">
          {/* Table header */}
          <div className="grid grid-cols-[auto_1fr_auto_auto_auto_auto_auto] gap-3 px-4 py-2.5 border-b border-zinc-800 bg-[#060a12]">
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider w-5">
              &nbsp;
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
              Timestamp
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider text-center">
              Fuente
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider text-center">
              CVEs
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider text-center">
              Eventos
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider text-center">
              Actores
            </span>
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider text-right">
              Duracion
            </span>
          </div>

          {/* Table rows */}
          <div className="max-h-[calc(100vh-320px)] overflow-y-auto">
            {history.map((entry) => (
              <div
                key={entry.id}
                className="grid grid-cols-[auto_1fr_auto_auto_auto_auto_auto] gap-3 px-4 py-3 border-b border-zinc-800/50 hover:bg-[#111827] transition-colors items-center"
              >
                {/* Success/Fail icon */}
                <div className="w-5 flex items-center justify-center">
                  {entry.success ? (
                    <svg
                      className="w-4 h-4 text-green-400"
                      fill="none"
                      viewBox="0 0 24 24"
                      stroke="currentColor"
                      strokeWidth={2}
                    >
                      <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                    </svg>
                  ) : (
                    <svg
                      className="w-4 h-4 text-red-400"
                      fill="none"
                      viewBox="0 0 24 24"
                      stroke="currentColor"
                      strokeWidth={2}
                    >
                      <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                    </svg>
                  )}
                </div>

                {/* Timestamp */}
                <div className="flex flex-col gap-0.5 min-w-0">
                  <span className="text-xs text-zinc-300 font-mono truncate">
                    {formatRelative(entry.timestamp)}
                  </span>
                  <span className="text-[10px] text-zinc-600 font-mono truncate">
                    {entry.summary}
                  </span>
                </div>

                {/* Source */}
                <span className="text-[10px] text-zinc-400 font-mono uppercase text-center px-1.5 py-0.5 rounded bg-zinc-800/50">
                  {entry.source}
                </span>

                {/* New CVEs count */}
                <span className={`text-xs font-mono text-center min-w-[2rem] ${entry.newCVEs > 0 ? 'text-cyan-400' : 'text-zinc-600'}`}>
                  {formatNumber(entry.newCVEs)}
                </span>

                {/* New Events count */}
                <span className={`text-xs font-mono text-center min-w-[2rem] ${entry.newEvents > 0 ? 'text-cyan-400' : 'text-zinc-600'}`}>
                  {formatNumber(entry.newEvents)}
                </span>

                {/* New Actors count */}
                <span className={`text-xs font-mono text-center min-w-[2rem] ${entry.newActors > 0 ? 'text-cyan-400' : 'text-zinc-600'}`}>
                  {formatNumber(entry.newActors)}
                </span>

                {/* Duration */}
                <span className="text-[10px] text-zinc-500 font-mono text-right whitespace-nowrap">
                  {(entry.durationMs / 1000).toFixed(1)}s
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default UpdateHistory;
