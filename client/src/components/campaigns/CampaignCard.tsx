import React, { useState } from 'react';
import type { Campaign } from 'shared';
import SeverityBadge from '../shared/SeverityBadge';
import { formatDate } from '../../lib/format';

interface Props {
  campaign: Campaign;
}

const CampaignCard: React.FC<Props> = ({ campaign }) => {
  const [expanded, setExpanded] = useState(false);

  const isActive = campaign.active;
  const descriptionIsLong = campaign.description.length > 150;

  return (
    <div className="bg-[#0d1420] border border-zinc-800 rounded-lg p-4 card-hover flex flex-col gap-3">
      {/* Name */}
      <div className="flex items-start justify-between gap-2">
        <h3 className="text-base font-bold text-zinc-100 font-mono leading-snug">
          {campaign.name}
        </h3>
      </div>

      {/* Status + Severity badges */}
      <div className="flex items-center gap-2 flex-wrap">
        {isActive ? (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-green-500/15 text-green-400 border border-green-500/30">
            ACTIVA
          </span>
        ) : (
          <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase tracking-wider bg-zinc-500/15 text-zinc-400 border border-zinc-500/30">
            DISRUPTADA
          </span>
        )}
        <SeverityBadge severity={campaign.severity} small />
      </div>

      {/* Description (expandable) */}
      <div className="relative">
        <p
          className={`text-xs text-zinc-400 leading-relaxed ${
            !expanded && descriptionIsLong ? 'line-clamp-3' : ''
          }`}
        >
          {campaign.description}
        </p>
        {descriptionIsLong && (
          <button
            onClick={() => setExpanded(!expanded)}
            className="text-[10px] text-cyan-500 hover:text-cyan-400 font-mono mt-1 transition-colors"
          >
            {expanded ? 'Ver menos' : 'Ver mas'}
          </button>
        )}
      </div>

      {/* Tags section */}
      <div className="flex flex-col gap-2">
        {/* Actors (red badges) */}
        {campaign.actors.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-0.5">
              Actores:
            </span>
            {campaign.actors.map((actor) => (
              <span
                key={actor}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/10 text-red-400 border border-red-500/20"
              >
                {actor}
              </span>
            ))}
          </div>
        )}

        {/* Targets (blue badges) */}
        {campaign.targets.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-0.5">
              Objetivos:
            </span>
            {campaign.targets.map((target) => (
              <span
                key={target}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-blue-500/10 text-blue-400 border border-blue-500/20"
              >
                {target}
              </span>
            ))}
          </div>
        )}

        {/* Techniques (yellow badges) */}
        {campaign.techniques.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-0.5">
              Tecnicas:
            </span>
            {campaign.techniques.map((technique) => (
              <span
                key={technique}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-yellow-500/10 text-yellow-400 border border-yellow-500/20"
              >
                {technique}
              </span>
            ))}
          </div>
        )}

        {/* CVEs (orange badges) */}
        {campaign.cves.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] text-zinc-600 font-mono uppercase tracking-wider mr-0.5">
              CVEs:
            </span>
            {campaign.cves.map((cve) => (
              <span
                key={cve}
                className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono bg-orange-500/10 text-orange-400 border border-orange-500/20"
              >
                {cve}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Start date */}
      <div className="flex items-center justify-end mt-auto">
        <span className="text-[10px] text-zinc-500 font-mono">
          Inicio: {formatDate(campaign.startDate)}
        </span>
      </div>
    </div>
  );
};

export default CampaignCard;
