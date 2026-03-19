import React from 'react';
import type { CVE } from 'shared';
import SeverityBadge from '../shared/SeverityBadge';
import CVSSGauge from './CVSSGauge';
import { formatDate } from '../../lib/format';

interface Props {
  cve: CVE;
  onClick?: (cve: CVE) => void;
}

const CVECard: React.FC<Props> = ({ cve, onClick }) => {
  const isCritical = cve.severity === 'CRITICAL';

  return (
    <div
      onClick={() => onClick?.(cve)}
      className={`
        bg-[#0d1420] border border-zinc-800 rounded-lg p-4
        card-hover flex flex-col gap-3 cursor-pointer
        ${isCritical ? 'pulse-critical' : ''}
      `}
    >
      {/* Top row: CVE ID + Severity badge */}
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-bold font-mono text-zinc-100">
          {cve.id}
        </h3>
        <SeverityBadge severity={cve.severity} small />
      </div>

      {/* CVSS gauge + Product/Vendor */}
      <div className="flex items-center gap-3">
        <CVSSGauge score={cve.cvss} size={60} />
        <div className="flex flex-col min-w-0">
          <span className="text-xs text-zinc-400 font-mono">
            {cve.vendor}
          </span>
          <span className="text-sm text-zinc-200 font-mono">
            {cve.product}
          </span>
        </div>
      </div>

      {/* Description (full, no truncation) */}
      <p className="text-xs text-zinc-400 leading-relaxed">
        {cve.description}
      </p>

      {/* Bottom row: status badges + date */}
      <div className="flex items-center justify-between gap-2 mt-auto">
        <div className="flex items-center gap-1.5 flex-wrap">
          {cve.exploitedInWild && (
            <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-red-500/15 text-red-400 border border-red-500/30">
              IN THE WILD
            </span>
          )}
          {!cve.patchAvailable && (
            <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-yellow-500/15 text-yellow-400 border border-yellow-500/30">
              SIN PARCHE
            </span>
          )}
        </div>
        <span className="text-[10px] text-zinc-500 font-mono whitespace-nowrap">
          {formatDate(cve.datePublished)}
        </span>
      </div>
    </div>
  );
};

export default CVECard;
