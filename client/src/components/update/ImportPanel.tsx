import React, { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { importCVEs } from '../../api/client';
import type { ImportResult } from '../../api/client';

const SEVERITY_OPTIONS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const ImportPanel: React.FC = () => {
  const queryClient = useQueryClient();
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [keyword, setKeyword] = useState('');
  const [vendor, setVendor] = useState('');
  const [minCvss, setMinCvss] = useState('');
  const [severity, setSeverity] = useState('');
  const [maxResults, setMaxResults] = useState('200');
  const [isImporting, setIsImporting] = useState(false);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [error, setError] = useState('');

  const handleImport = async () => {
    if (!startDate || !endDate) {
      setError('Selecciona fecha de inicio y fin');
      return;
    }

    setIsImporting(true);
    setError('');
    setResult(null);

    try {
      const res = await importCVEs({
        startDate,
        endDate,
        keyword: keyword || undefined,
        vendor: vendor || undefined,
        minCvss: minCvss ? parseFloat(minCvss) : undefined,
        severity: severity || undefined,
        maxResults: parseInt(maxResults) || 200,
      });
      setResult(res);
      queryClient.invalidateQueries({ queryKey: ['cves'] });
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['graph'] });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Error en la importacion');
    } finally {
      setIsImporting(false);
    }
  };

  // Quick presets
  const setPreset = (days: number) => {
    const end = new Date();
    const start = new Date(end.getTime() - days * 24 * 60 * 60 * 1000);
    setStartDate(start.toISOString().split('T')[0]);
    setEndDate(end.toISOString().split('T')[0]);
  };

  return (
    <div
      className="bg-[#0d1420] border border-zinc-800 rounded-lg p-5"
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      <h3
        className="text-base font-bold text-zinc-200 mb-4"
        style={{ fontFamily: "'Orbitron', sans-serif" }}
      >
        Importar CVEs Historicos
      </h3>
      <p className="text-xs text-zinc-500 mb-4">
        Importa CVEs desde la NVD con filtros de fecha, vendor, severidad y CVSS minimo.
      </p>

      {/* Date presets */}
      <div className="flex items-center gap-2 mb-4">
        <span className="text-[10px] uppercase tracking-wider text-zinc-600">Presets:</span>
        {[
          { label: '7 dias', days: 7 },
          { label: '30 dias', days: 30 },
          { label: '90 dias', days: 90 },
          { label: '1 ano', days: 365 },
        ].map(({ label, days }) => (
          <button
            key={days}
            onClick={() => setPreset(days)}
            className="px-2 py-1 text-[10px] rounded border border-zinc-700 text-zinc-400 hover:border-cyan-700 hover:text-cyan-400 transition-colors"
          >
            {label}
          </button>
        ))}
      </div>

      {/* Filter grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
        {/* Start date */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Fecha inicio
          </label>
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-700"
          />
        </div>

        {/* End date */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Fecha fin
          </label>
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-700"
          />
        </div>

        {/* Keyword */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Keyword (NVD search)
          </label>
          <input
            type="text"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder="ej: Microsoft, Linux..."
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 placeholder-zinc-600 focus:outline-none focus:border-cyan-700"
          />
        </div>

        {/* Vendor */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Vendor (filtro local)
          </label>
          <input
            type="text"
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            placeholder="ej: Google, Cisco..."
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 placeholder-zinc-600 focus:outline-none focus:border-cyan-700"
          />
        </div>

        {/* Min CVSS */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            CVSS minimo
          </label>
          <input
            type="number"
            value={minCvss}
            onChange={(e) => setMinCvss(e.target.value)}
            placeholder="0.0 - 10.0"
            min="0"
            max="10"
            step="0.1"
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 placeholder-zinc-600 focus:outline-none focus:border-cyan-700"
          />
        </div>

        {/* Severity */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Severidad
          </label>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-700 appearance-none cursor-pointer"
          >
            <option value="">Todas</option>
            {SEVERITY_OPTIONS.filter(Boolean).map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        {/* Max results */}
        <div>
          <label className="text-[10px] uppercase tracking-wider text-zinc-600 block mb-1">
            Max resultados
          </label>
          <input
            type="number"
            value={maxResults}
            onChange={(e) => setMaxResults(e.target.value)}
            min="10"
            max="2000"
            className="w-full bg-[#060a12] border border-zinc-800 rounded px-3 py-2 text-xs text-zinc-300 focus:outline-none focus:border-cyan-700"
          />
        </div>
      </div>

      {/* Import button */}
      <button
        onClick={handleImport}
        disabled={isImporting || !startDate || !endDate}
        className="
          px-4 py-2.5 rounded text-sm font-semibold
          bg-cyan-600 hover:bg-cyan-500 text-white
          disabled:opacity-40 disabled:cursor-not-allowed
          transition-colors
        "
      >
        {isImporting ? (
          <span className="flex items-center gap-2">
            <span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            Importando...
          </span>
        ) : (
          'Importar CVEs'
        )}
      </button>

      {/* Progress */}
      {isImporting && (
        <div className="mt-3">
          <div className="w-full h-1.5 rounded-full bg-zinc-800 overflow-hidden">
            <div className="h-full rounded-full bg-cyan-500 animate-pulse" style={{ width: '60%' }} />
          </div>
          <p className="text-[10px] text-zinc-500 mt-1">Consultando NVD API...</p>
        </div>
      )}

      {/* Result */}
      {result && (
        <div className="mt-4 p-3 rounded border border-zinc-800 bg-[#060a12]">
          <p className="text-sm text-zinc-200 mb-2">
            {result.success ? 'Importacion completada' : 'Error en importacion'}
          </p>
          <div className="grid grid-cols-3 gap-2 text-center">
            <div>
              <p className="text-lg font-bold text-cyan-400" style={{ fontFamily: "'Orbitron', sans-serif" }}>
                {result.totalAvailable}
              </p>
              <p className="text-[10px] text-zinc-500 uppercase">Disponibles en NVD</p>
            </div>
            <div>
              <p className="text-lg font-bold text-orange-400" style={{ fontFamily: "'Orbitron', sans-serif" }}>
                {result.fetched}
              </p>
              <p className="text-[10px] text-zinc-500 uppercase">Filtrados</p>
            </div>
            <div>
              <p className="text-lg font-bold text-green-400" style={{ fontFamily: "'Orbitron', sans-serif" }}>
                {result.inserted}
              </p>
              <p className="text-[10px] text-zinc-500 uppercase">Insertados</p>
            </div>
          </div>
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="mt-3 p-3 rounded border border-red-500/30 bg-red-500/10 text-xs text-red-400">
          {error}
        </div>
      )}
    </div>
  );
};

export default ImportPanel;
