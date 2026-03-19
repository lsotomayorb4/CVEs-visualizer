import React from 'react';
import type { CVE } from 'shared';
import SeverityBadge from '../shared/SeverityBadge';
import CVSSGauge from './CVSSGauge';
import { formatDate } from '../../lib/format';
import { severityColor } from '../../lib/colors';

interface Props {
  cve: CVE;
  onClose: () => void;
}

const CVEDetail: React.FC<Props> = ({ cve, onClose }) => {
  const color = severityColor(cve.severity);
  const nvdUrl = `https://nvd.nist.gov/vuln/detail/${cve.id}`;
  const mitreUrl = `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${cve.id}`;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />

      {/* Panel */}
      <div
        className="relative w-full max-w-2xl max-h-[85vh] overflow-y-auto bg-[#0a0f1a] border border-zinc-800 rounded-lg shadow-2xl shadow-black/70"
        style={{ fontFamily: "'JetBrains Mono', monospace" }}
      >
        {/* Header */}
        <div
          className="sticky top-0 z-10 flex items-center justify-between p-5 border-b border-zinc-800 bg-[#0a0f1a]"
          style={{ background: `linear-gradient(135deg, ${color}08 0%, #0a0f1a 60%)` }}
        >
          <div className="flex items-center gap-3">
            <h2 className="text-lg font-bold text-zinc-100">{cve.id}</h2>
            <SeverityBadge severity={cve.severity} />
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded text-zinc-500 hover:text-zinc-200 hover:bg-zinc-800 transition-colors"
          >
            <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-5">
          {/* CVSS + Product row */}
          <div className="flex items-start gap-5">
            <CVSSGauge score={cve.cvss} size={80} />
            <div className="flex-1 space-y-2">
              <div>
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">Vendor</span>
                <p className="text-sm text-zinc-200">{cve.vendor}</p>
              </div>
              <div>
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">Producto</span>
                <p className="text-sm text-zinc-200">{cve.product}</p>
              </div>
              <div>
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">Vector de ataque</span>
                <p className="text-sm text-zinc-200">{cve.attackVector}</p>
              </div>
              {cve.cweId && (
                <div>
                  <span className="text-[10px] uppercase tracking-wider text-zinc-600">CWE</span>
                  <p className="text-sm text-zinc-200">{cve.cweId}</p>
                </div>
              )}
            </div>
          </div>

          {/* Status badges */}
          <div className="flex items-center gap-2 flex-wrap">
            {cve.exploitedInWild && (
              <span className="inline-flex items-center px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider bg-red-500/15 text-red-400 border border-red-500/30">
                EXPLOTADO IN THE WILD
              </span>
            )}
            {!cve.patchAvailable && (
              <span className="inline-flex items-center px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider bg-yellow-500/15 text-yellow-400 border border-yellow-500/30">
                SIN PARCHE DISPONIBLE
              </span>
            )}
            {cve.patchAvailable && (
              <span className="inline-flex items-center px-2.5 py-1 rounded text-xs font-semibold uppercase tracking-wider bg-green-500/15 text-green-400 border border-green-500/30">
                PARCHE DISPONIBLE
              </span>
            )}
          </div>

          {/* Description */}
          <div>
            <span className="text-[10px] uppercase tracking-wider text-zinc-600">Descripcion</span>
            <p className="text-sm text-zinc-300 leading-relaxed mt-1">
              {cve.description}
            </p>
          </div>

          {/* Metadata grid */}
          <div className="grid grid-cols-2 gap-4 pt-2 border-t border-zinc-800">
            <div>
              <span className="text-[10px] uppercase tracking-wider text-zinc-600">Fecha de publicacion</span>
              <p className="text-sm text-zinc-300">{formatDate(cve.datePublished)}</p>
            </div>
            <div>
              <span className="text-[10px] uppercase tracking-wider text-zinc-600">Fecha de ingesta</span>
              <p className="text-sm text-zinc-300">{formatDate(cve.dateAdded)}</p>
            </div>
            <div>
              <span className="text-[10px] uppercase tracking-wider text-zinc-600">Fuente</span>
              <p className="text-sm text-zinc-300 uppercase">{cve.source}</p>
            </div>
            <div>
              <span className="text-[10px] uppercase tracking-wider text-zinc-600">Severidad</span>
              <p className="text-sm" style={{ color }}>{cve.severity}</p>
            </div>
          </div>

          {/* External links */}
          <div className="pt-3 border-t border-zinc-800">
            <span className="text-[10px] uppercase tracking-wider text-zinc-600">Fuentes externas</span>
            <div className="flex flex-col gap-2 mt-2">
              <a
                href={nvdUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-2 px-3 py-2 rounded border border-zinc-800 bg-[#0d1420] hover:border-cyan-700 hover:text-cyan-400 transition-colors text-sm text-zinc-300"
              >
                <svg className="w-4 h-4 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                </svg>
                NVD — National Vulnerability Database
              </a>
              <a
                href={mitreUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-2 px-3 py-2 rounded border border-zinc-800 bg-[#0d1420] hover:border-cyan-700 hover:text-cyan-400 transition-colors text-sm text-zinc-300"
              >
                <svg className="w-4 h-4 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                </svg>
                MITRE CVE Record
              </a>
              {cve.references && cve.references.length > 0 && cve.references.map((ref, i) => (
                <a
                  key={i}
                  href={ref}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-2 px-3 py-2 rounded border border-zinc-800 bg-[#0d1420] hover:border-cyan-700 hover:text-cyan-400 transition-colors text-sm text-zinc-300 break-all"
                >
                  <svg className="w-4 h-4 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                    <path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                  </svg>
                  {ref}
                </a>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default CVEDetail;
