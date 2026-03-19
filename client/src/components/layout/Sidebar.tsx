import React from 'react';
import type { GeoEvent, GraphNode } from 'shared';
import SeverityBadge from '../shared/SeverityBadge';
import { severityColor } from '../../lib/colors';
import { formatDate } from '../../lib/format';
import { nodeTypeIcon, nodeTypeColor } from '../../lib/colors';

interface Props {
  selectedGeoEvent?: GeoEvent | null;
  selectedGraphNode?: GraphNode | null;
  onClose: () => void;
}

const Sidebar: React.FC<Props> = ({ selectedGeoEvent, selectedGraphNode, onClose }) => {
  const isOpen = !!(selectedGeoEvent || selectedGraphNode);

  return (
    <>
      {/* Backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/30 z-40 lg:hidden"
          onClick={onClose}
        />
      )}

      {/* Sidebar panel */}
      <aside
        className={`
          fixed top-0 right-0 h-full w-80 z-50
          bg-[#0a0f1a] border-l border-zinc-800
          transform transition-transform duration-300 ease-in-out
          ${isOpen ? 'translate-x-0' : 'translate-x-full'}
          overflow-y-auto
        `}
      >
        {/* Close button */}
        <div className="flex items-center justify-between p-4 border-b border-zinc-800">
          <h2
            className="text-sm font-bold tracking-wider text-zinc-300"
            style={{ fontFamily: "'Orbitron', sans-serif" }}
          >
            {selectedGeoEvent ? 'GEO EVENT' : selectedGraphNode ? 'GRAPH NODE' : 'DETAILS'}
          </h2>
          <button
            onClick={onClose}
            className="text-zinc-500 hover:text-zinc-300 transition-colors p-1"
          >
            <svg
              className="h-5 w-5"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
            >
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {/* Content */}
        <div className="p-4">
          {selectedGeoEvent && <GeoEventDetail event={selectedGeoEvent} />}
          {selectedGraphNode && !selectedGeoEvent && <GraphNodeDetail node={selectedGraphNode} />}
        </div>
      </aside>
    </>
  );
};

// ── Geo Event Detail ──────────────────────────────────────────

const GeoEventDetail: React.FC<{ event: GeoEvent }> = ({ event }) => {
  const color = severityColor(event.severity);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2 mb-2">
          <SeverityBadge severity={event.severity} />
          <span className="text-[10px] uppercase text-zinc-600 font-mono tracking-wider">
            {event.category}
          </span>
        </div>
        <h3 className="text-base font-semibold text-zinc-100 font-mono leading-snug">
          {event.label}
        </h3>
      </div>

      {/* Meta info */}
      <div className="grid grid-cols-2 gap-3">
        <MetaItem label="Date" value={formatDate(event.date)} />
        <MetaItem label="Source" value={event.source} />
        <MetaItem
          label="Coordinates"
          value={`${event.lat.toFixed(2)}, ${event.lng.toFixed(2)}`}
        />
        <MetaItem label="ID" value={event.id} />
      </div>

      {/* Description */}
      <div>
        <SectionLabel>Detail</SectionLabel>
        <p className="text-xs text-zinc-400 font-mono leading-relaxed">
          {event.detail}
        </p>
      </div>

      {/* Actors */}
      {event.actors.length > 0 && (
        <div>
          <SectionLabel>Threat Actors</SectionLabel>
          <div className="flex flex-wrap gap-1.5">
            {event.actors.map((actor) => (
              <span
                key={actor}
                className="px-2 py-1 rounded text-xs font-mono"
                style={{
                  backgroundColor: 'rgba(239, 68, 68, 0.1)',
                  border: '1px solid rgba(239, 68, 68, 0.2)',
                  color: '#ef4444',
                }}
              >
                {actor}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* CVEs */}
      {event.cves.length > 0 && (
        <div>
          <SectionLabel>Related CVEs</SectionLabel>
          <div className="flex flex-wrap gap-1.5">
            {event.cves.map((cve) => (
              <span
                key={cve}
                className="px-2 py-1 rounded text-xs font-mono"
                style={{
                  backgroundColor: 'rgba(249, 115, 22, 0.1)',
                  border: '1px solid rgba(249, 115, 22, 0.2)',
                  color: '#f97316',
                }}
              >
                {cve}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Severity indicator line */}
      <div
        className="h-1 rounded-full mt-2"
        style={{ backgroundColor: color, opacity: 0.4 }}
      />
    </div>
  );
};

// ── Graph Node Detail ─────────────────────────────────────────

const GraphNodeDetail: React.FC<{ node: GraphNode }> = ({ node }) => {
  const icon = nodeTypeIcon[node.type] || '';
  const color = node.color || nodeTypeColor[node.type] || '#6b7280';
  const meta = (node.metadata || {}) as Record<string, unknown>;
  const description = meta.description as string | undefined;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div>
        <div className="flex items-center gap-2 mb-2">
          <span className="text-xl">{icon}</span>
          <span
            className="text-[10px] uppercase tracking-wider font-mono px-2 py-0.5 rounded"
            style={{
              backgroundColor: `${color}15`,
              border: `1px solid ${color}30`,
              color,
            }}
          >
            {node.type}
          </span>
          {node.severity && <SeverityBadge severity={node.severity} small />}
        </div>
        <h3 className="text-base font-semibold text-zinc-100 font-mono leading-snug break-words">
          {node.label}
        </h3>
      </div>

      {/* Description (prominent) */}
      {description && (
        <div>
          <SectionLabel>Descripcion</SectionLabel>
          <p className="text-xs text-zinc-300 font-mono leading-relaxed">
            {description}
          </p>
        </div>
      )}

      {/* CVE-specific info */}
      {node.type === 'cve' && (
        <div className="space-y-2">
          {node.cvss !== undefined && (
            <div className="flex items-baseline gap-2">
              <span className="text-2xl font-bold" style={{ color, fontFamily: "'Orbitron', sans-serif" }}>
                {node.cvss.toFixed(1)}
              </span>
              <span className="text-[10px] uppercase text-zinc-500">CVSS</span>
            </div>
          )}
          {meta.product ? <MetaItem label="Producto" value={String(meta.product)} /> : null}
          {meta.vendor ? <MetaItem label="Vendor" value={String(meta.vendor)} /> : null}
          {meta.attackVector ? <MetaItem label="Vector" value={String(meta.attackVector)} /> : null}
          {meta.exploitedInWild != null ? (
            <MetaItem label="In the Wild" value={meta.exploitedInWild ? 'Si' : 'No'} />
          ) : null}
          {meta.datePublished ? <MetaItem label="Publicado" value={formatDate(String(meta.datePublished))} /> : null}
          {node.id.startsWith('CVE-') && (
            <a
              href={`https://nvd.nist.gov/vuln/detail/${node.id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-xs text-cyan-400 hover:text-cyan-300 font-mono mt-1"
            >
              Ver en NVD
              <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
              </svg>
            </a>
          )}
        </div>
      )}

      {/* Actor-specific info */}
      {node.type === 'actor' && (
        <div className="space-y-2">
          {meta.origin ? <MetaItem label="Origen" value={String(meta.origin)} /> : null}
          {meta.active != null ? (
            <MetaItem label="Estado" value={meta.active ? 'Activo' : 'Inactivo'} />
          ) : null}
          {meta.lastSeen ? <MetaItem label="Visto" value={formatDate(String(meta.lastSeen))} /> : null}
          {Array.isArray(meta.ttps) && meta.ttps.length > 0 && (
            <div>
              <SectionLabel>TTPs</SectionLabel>
              <div className="flex flex-wrap gap-1">
                {(meta.ttps as string[]).map((ttp) => (
                  <span key={ttp} className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/10 border border-red-500/20 text-red-400 font-mono">
                    {ttp}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Campaign-specific info */}
      {node.type === 'campaign' && (
        <div className="space-y-2">
          {meta.active != null ? (
            <MetaItem label="Estado" value={meta.active ? 'Activa' : 'Finalizada'} />
          ) : null}
          {meta.startDate ? <MetaItem label="Inicio" value={formatDate(String(meta.startDate))} /> : null}
          {Array.isArray(meta.actors) && meta.actors.length > 0 && (
            <div>
              <SectionLabel>Actores</SectionLabel>
              <div className="flex flex-wrap gap-1">
                {(meta.actors as string[]).map((a) => (
                  <span key={a} className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/10 border border-red-500/20 text-red-400 font-mono">{a}</span>
                ))}
              </div>
            </div>
          )}
          {Array.isArray(meta.targets) && meta.targets.length > 0 && (
            <div>
              <SectionLabel>Targets</SectionLabel>
              <div className="flex flex-wrap gap-1">
                {(meta.targets as string[]).map((t) => (
                  <span key={t} className="px-1.5 py-0.5 rounded text-[10px] bg-blue-500/10 border border-blue-500/20 text-blue-400 font-mono">{t}</span>
                ))}
              </div>
            </div>
          )}
          {Array.isArray(meta.techniques) && meta.techniques.length > 0 && (
            <div>
              <SectionLabel>Tecnicas</SectionLabel>
              <div className="flex flex-wrap gap-1">
                {(meta.techniques as string[]).map((t) => (
                  <span key={t} className="px-1.5 py-0.5 rounded text-[10px] bg-yellow-500/10 border border-yellow-500/20 text-yellow-400 font-mono">{t}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Generic meta for attack/target nodes */}
      {(node.type === 'attack' || node.type === 'target') && (
        <div>
          <MetaItem label="ID" value={node.id} />
        </div>
      )}

      {/* Type indicator line */}
      <div
        className="h-1 rounded-full mt-2"
        style={{ backgroundColor: color, opacity: 0.4 }}
      />
    </div>
  );
};

// ── Shared sub-components ─────────────────────────────────────

const SectionLabel: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <p className="text-[10px] uppercase tracking-wider text-zinc-600 font-mono mb-1.5">
    {children}
  </p>
);

const MetaItem: React.FC<{ label: string; value: string }> = ({ label, value }) => (
  <div>
    <p className="text-[10px] uppercase tracking-wider text-zinc-600 font-mono">{label}</p>
    <p className="text-xs text-zinc-300 font-mono break-all">
      {value}
    </p>
  </div>
);

export default Sidebar;
