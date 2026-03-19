import React, { useState, useCallback } from 'react';
import type { UpdateResult } from 'shared';
import { useUpdateStatus } from '../../hooks/useData';
import { triggerUpdate } from '../../api/client';
import { formatRelative, formatNumber } from '../../lib/format';

const UpdatePanel: React.FC = () => {
  const { data: lastUpdate, refetch } = useUpdateStatus();
  const [isUpdating, setIsUpdating] = useState(false);
  const [result, setResult] = useState<UpdateResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Determine if data is stale (> 24h old)
  const isStale = (() => {
    if (!lastUpdate?.timestamp) return true;
    const lastTime = new Date(lastUpdate.timestamp).getTime();
    const now = Date.now();
    return now - lastTime > 24 * 60 * 60 * 1000;
  })();

  const handleUpdate = useCallback(async () => {
    setIsUpdating(true);
    setResult(null);
    setError(null);

    try {
      const updateResult = await triggerUpdate();
      setResult(updateResult);
      await refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error desconocido durante la actualizacion');
    } finally {
      setIsUpdating(false);
    }
  }, [refetch]);

  return (
    <div className="flex flex-col gap-4 p-4">
      {/* Header */}
      <h2 className="text-lg font-display font-bold text-zinc-100 uppercase tracking-wider">
        Actualizacion de Datos
      </h2>

      {/* Data freshness indicator */}
      <div className="bg-[#0d1420] border border-zinc-800 rounded-lg p-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div className="flex flex-col gap-1">
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
              Ultima actualizacion
            </span>
            <span className="text-sm text-zinc-300 font-mono">
              {lastUpdate?.timestamp
                ? formatRelative(lastUpdate.timestamp)
                : 'Nunca'}
            </span>
          </div>

          {/* Freshness dot indicator */}
          <div className="flex items-center gap-2">
            <div
              className={`w-2.5 h-2.5 rounded-full ${
                isStale
                  ? 'bg-orange-500 shadow-[0_0_6px_rgba(249,115,22,0.5)]'
                  : 'bg-green-500 shadow-[0_0_6px_rgba(34,197,94,0.5)]'
              }`}
            />
            <span className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
              {isStale ? 'Datos desactualizados' : 'Datos frescos'}
            </span>
          </div>
        </div>
      </div>

      {/* Run Update button */}
      <button
        onClick={handleUpdate}
        disabled={isUpdating}
        className={`
          flex items-center justify-center gap-2
          px-6 py-3 rounded-lg font-mono font-semibold text-sm uppercase tracking-wider
          border transition-all
          disabled:cursor-not-allowed
          ${
            isUpdating
              ? 'bg-zinc-800/50 text-zinc-500 border-zinc-700'
              : isStale
                ? 'bg-orange-500/20 text-orange-400 border-orange-500/40 hover:bg-orange-500/30 hover:border-orange-500/60'
                : 'bg-zinc-800/50 text-zinc-400 border-zinc-700 hover:bg-zinc-700/50 hover:text-zinc-300'
          }
        `}
      >
        {isUpdating ? (
          <>
            <div className="w-4 h-4 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
            Actualizando...
          </>
        ) : (
          <>
            <svg
              className="w-4 h-4"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"
              />
            </svg>
            Ejecutar Actualizacion
          </>
        )}
      </button>

      {/* Progress bar during update */}
      {isUpdating && (
        <div className="bg-[#0d1420] border border-zinc-800 rounded-lg p-4">
          <div className="flex flex-col gap-2">
            <span className="text-xs text-zinc-400 font-mono">
              Consultando fuentes de inteligencia...
            </span>
            <div className="w-full h-1.5 bg-zinc-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full animate-pulse"
                style={{
                  width: '100%',
                  animation: 'indeterminate 1.5s ease-in-out infinite',
                }}
              />
            </div>
            <style>{`
              @keyframes indeterminate {
                0% { transform: translateX(-100%); }
                50% { transform: translateX(0%); }
                100% { transform: translateX(100%); }
              }
            `}</style>
          </div>
        </div>
      )}

      {/* Error display */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
          <div className="flex items-start gap-2">
            <svg
              className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-2.5L13.732 4c-.77-.833-1.964-.833-2.732 0L4.082 16.5c-.77.833.192 2.5 1.732 2.5z"
              />
            </svg>
            <div className="flex flex-col gap-1">
              <span className="text-xs font-mono font-semibold text-red-400 uppercase">
                Error
              </span>
              <span className="text-xs text-red-300/80 font-mono">
                {error}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Result summary */}
      {result && !isUpdating && (
        <div
          className={`border rounded-lg p-4 ${
            result.success
              ? 'bg-green-500/10 border-green-500/30'
              : 'bg-red-500/10 border-red-500/30'
          }`}
        >
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              {result.success ? (
                <svg
                  className="w-5 h-5 text-green-400"
                  fill="none"
                  viewBox="0 0 24 24"
                  stroke="currentColor"
                  strokeWidth={2}
                >
                  <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                </svg>
              ) : (
                <svg
                  className="w-5 h-5 text-red-400"
                  fill="none"
                  viewBox="0 0 24 24"
                  stroke="currentColor"
                  strokeWidth={2}
                >
                  <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              )}
              <span
                className={`text-sm font-mono font-semibold ${
                  result.success ? 'text-green-400' : 'text-red-400'
                }`}
              >
                {result.success ? 'Actualizacion completada' : 'Actualizacion con errores'}
              </span>
            </div>

            <p className="text-xs text-zinc-400 font-mono">{result.summary}</p>

            {/* Counts */}
            <div className="grid grid-cols-3 gap-3">
              <div className="flex flex-col items-center gap-1 bg-[#060a12] rounded-lg py-2">
                <span className="text-lg font-display font-bold text-cyan-400">
                  {formatNumber(result.newCVEs)}
                </span>
                <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
                  Nuevos CVEs
                </span>
              </div>
              <div className="flex flex-col items-center gap-1 bg-[#060a12] rounded-lg py-2">
                <span className="text-lg font-display font-bold text-cyan-400">
                  {formatNumber(result.newEvents)}
                </span>
                <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
                  Nuevos Eventos
                </span>
              </div>
              <div className="flex flex-col items-center gap-1 bg-[#060a12] rounded-lg py-2">
                <span className="text-lg font-display font-bold text-cyan-400">
                  {formatNumber(result.newActors)}
                </span>
                <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
                  Nuevos Actores
                </span>
              </div>
            </div>

            {/* Duration */}
            <span className="text-[10px] text-zinc-500 font-mono text-right">
              Duracion: {(result.durationMs / 1000).toFixed(1)}s
            </span>

            {/* Errors list */}
            {result.errors.length > 0 && (
              <div className="flex flex-col gap-1 mt-1">
                <span className="text-[10px] text-red-400 font-mono uppercase tracking-wider">
                  Errores:
                </span>
                {result.errors.map((err, idx) => (
                  <span key={idx} className="text-[10px] text-red-300/70 font-mono pl-2">
                    - {err}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default UpdatePanel;
