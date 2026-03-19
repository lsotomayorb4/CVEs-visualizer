import React, { useState, useMemo } from 'react';
import type { CVE, Severity } from 'shared';
import { useCVEs } from '../../hooks/useData';
import SearchInput from '../shared/SearchInput';
import EmptyState from '../shared/EmptyState';
import CVECard from './CVECard';
import CVEDetail from './CVEDetail';

const SEVERITIES: Array<Severity | 'ALL'> = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

type SortOption = 'cvss' | 'date' | 'severity';

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const PAGE_SIZE = 12;

const CVEExplorer: React.FC = () => {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [sort, setSort] = useState<SortOption>('cvss');
  const [page, setPage] = useState(1);
  const [selectedCVE, setSelectedCVE] = useState<CVE | null>(null);
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');

  const { data, isLoading, error } = useCVEs();

  const cves = useMemo(() => {
    if (!data) return [];
    let list = [...(data.data ?? [])];

    // Search filter
    if (search.trim()) {
      const q = search.toLowerCase();
      list = list.filter(
        (cve) =>
          cve.id.toLowerCase().includes(q) ||
          cve.product.toLowerCase().includes(q) ||
          cve.vendor.toLowerCase().includes(q)
      );
    }

    // Severity filter
    if (severityFilter !== 'ALL') {
      list = list.filter((cve) => cve.severity === severityFilter);
    }

    // Date range filter
    if (dateFrom) {
      const from = new Date(dateFrom).getTime();
      list = list.filter((cve) => new Date(cve.datePublished).getTime() >= from);
    }
    if (dateTo) {
      const to = new Date(dateTo).getTime() + 86400000; // include end date
      list = list.filter((cve) => new Date(cve.datePublished).getTime() <= to);
    }

    // Sort
    if (sort === 'cvss') {
      list.sort((a, b) => b.cvss - a.cvss);
    } else if (sort === 'date') {
      list.sort(
        (a, b) =>
          new Date(b.datePublished).getTime() - new Date(a.datePublished).getTime()
      );
    } else if (sort === 'severity') {
      list.sort(
        (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
      );
    }

    return list;
  }, [data, search, severityFilter, sort, dateFrom, dateTo]);

  const totalPages = Math.max(1, Math.ceil(cves.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const paginatedCves = cves.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  // Reset page when filters change
  const handleSearchChange = (value: string) => {
    setSearch(value);
    setPage(1);
  };

  const handleSeverityChange = (s: Severity | 'ALL') => {
    setSeverityFilter(s);
    setPage(1);
  };

  if (error) {
    return (
      <div className="p-6">
        <EmptyState message="Error loading CVEs" icon="!" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      {/* Search bar */}
      <SearchInput
        value={search}
        onChange={handleSearchChange}
        placeholder="Buscar por CVE ID, producto o vendor..."
      />

      {/* Filter + Sort row */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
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
                onClick={() => handleSeverityChange(s)}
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

        {/* Date range + Sort */}
        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-1.5">
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">Desde:</span>
            <input
              type="date"
              value={dateFrom}
              onChange={(e) => { setDateFrom(e.target.value); setPage(1); }}
              className="bg-[#0d1420] border border-zinc-800 rounded text-xs text-zinc-300 font-mono px-2 py-1 focus:outline-none focus:border-cyan-700"
            />
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">Hasta:</span>
            <input
              type="date"
              value={dateTo}
              onChange={(e) => { setDateTo(e.target.value); setPage(1); }}
              className="bg-[#0d1420] border border-zinc-800 rounded text-xs text-zinc-300 font-mono px-2 py-1 focus:outline-none focus:border-cyan-700"
            />
          </div>
          {(dateFrom || dateTo) && (
            <button
              onClick={() => { setDateFrom(''); setDateTo(''); setPage(1); }}
              className="text-[10px] text-zinc-500 hover:text-cyan-400 font-mono"
            >
              Limpiar fechas
            </button>
          )}
          <div className="flex items-center gap-2">
            <span className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
              Ordenar:
            </span>
            <select
              value={sort}
              onChange={(e) => setSort(e.target.value as SortOption)}
              className="bg-[#0d1420] border border-zinc-800 rounded text-xs text-zinc-300 font-mono px-2 py-1 focus:outline-none focus:border-cyan-700 appearance-none cursor-pointer"
            >
              <option value="cvss">CVSS &#8595;</option>
              <option value="date">Fecha</option>
              <option value="severity">Severidad</option>
            </select>
          </div>
        </div>
      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="flex items-center justify-center py-16">
          <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        </div>
      )}

      {/* Results grid */}
      {!isLoading && paginatedCves.length === 0 && (
        <EmptyState
          message={search || severityFilter !== 'ALL' ? 'Sin resultados para los filtros actuales' : 'No hay CVEs registrados'}
          icon="?"
        />
      )}

      {!isLoading && paginatedCves.length > 0 && (
        <>
          {/* Results count */}
          <p className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
            {cves.length} resultado{cves.length !== 1 ? 's' : ''}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
            {paginatedCves.map((cve) => (
              <CVECard key={cve.id} cve={cve} onClick={setSelectedCVE} />
            ))}
          </div>

          {/* CVE Detail Modal */}
          {selectedCVE && (
            <CVEDetail cve={selectedCVE} onClose={() => setSelectedCVE(null)} />
          )}

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-center gap-2 pt-4">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={safePage <= 1}
                className="
                  px-3 py-1.5 text-xs font-mono rounded border border-zinc-800
                  bg-[#0d1420] text-zinc-400
                  hover:border-zinc-600 hover:text-zinc-200
                  disabled:opacity-30 disabled:cursor-not-allowed
                  transition-colors
                "
              >
                Anterior
              </button>

              <div className="flex items-center gap-1">
                {Array.from({ length: totalPages }, (_, i) => i + 1)
                  .filter((p) => {
                    if (totalPages <= 7) return true;
                    if (p === 1 || p === totalPages) return true;
                    if (Math.abs(p - safePage) <= 1) return true;
                    return false;
                  })
                  .reduce<Array<number | 'ellipsis'>>((acc, p, idx, arr) => {
                    if (idx > 0) {
                      const prev = arr[idx - 1];
                      if (p - prev > 1) {
                        acc.push('ellipsis');
                      }
                    }
                    acc.push(p);
                    return acc;
                  }, [])
                  .map((item, idx) =>
                    item === 'ellipsis' ? (
                      <span key={`ellipsis-${idx}`} className="px-1 text-xs text-zinc-600 font-mono">
                        ...
                      </span>
                    ) : (
                      <button
                        key={item}
                        onClick={() => setPage(item)}
                        className={`
                          w-8 h-8 text-xs font-mono rounded border transition-colors
                          ${
                            item === safePage
                              ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40'
                              : 'bg-[#0d1420] text-zinc-500 border-zinc-800 hover:border-zinc-600 hover:text-zinc-300'
                          }
                        `}
                      >
                        {item}
                      </button>
                    )
                  )}
              </div>

              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={safePage >= totalPages}
                className="
                  px-3 py-1.5 text-xs font-mono rounded border border-zinc-800
                  bg-[#0d1420] text-zinc-400
                  hover:border-zinc-600 hover:text-zinc-200
                  disabled:opacity-30 disabled:cursor-not-allowed
                  transition-colors
                "
              >
                Siguiente
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
};

export default CVEExplorer;
