import React from 'react';
import type { GraphNode } from 'shared';
import { NODE_COLORS, NODE_ICONS, SEVERITY_COLORS } from 'shared';
import { severityColor } from '../../lib/colors';
import { formatCVSS } from '../../lib/format';

// ── Props ──────────────────────────────────────────────────
interface Props {
  node: GraphNode | null;
  onClose: () => void;
}

// ── CVSS Gauge ─────────────────────────────────────────────
const CvssGauge: React.FC<{ cvss: number; severity: string }> = ({
  cvss,
  severity,
}) => {
  const pct = (cvss / 10) * 100;
  const color = severityColor(severity);

  return (
    <div className="mt-2 mb-3">
      <div className="flex items-baseline justify-between mb-1.5">
        <span
          className="text-2xl font-bold tabular-nums"
          style={{ color, fontFamily: "'Orbitron', sans-serif" }}
        >
          {formatCVSS(cvss)}
        </span>
        <span
          className="text-[10px] uppercase tracking-wider font-semibold px-1.5 py-0.5 rounded"
          style={{
            color,
            backgroundColor: `${color}15`,
            border: `1px solid ${color}30`,
            fontFamily: "'JetBrains Mono', monospace",
          }}
        >
          {severity.toUpperCase()}
        </span>
      </div>
      <div className="w-full h-1.5 rounded-full bg-zinc-800 overflow-hidden">
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{ width: `${pct}%`, backgroundColor: color }}
        />
      </div>
      <div
        className="flex justify-between mt-1 text-[9px] text-zinc-600"
        style={{ fontFamily: "'JetBrains Mono', monospace" }}
      >
        <span>0.0</span>
        <span>10.0</span>
      </div>
    </div>
  );
};

// ── Metadata row ───────────────────────────────────────────
const MetaRow: React.FC<{ label: string; value: React.ReactNode }> = ({
  label,
  value,
}) => (
  <div className="flex items-start gap-2 py-1.5 border-b border-zinc-800/60 last:border-b-0">
    <span
      className="text-[10px] uppercase tracking-wider text-zinc-600 shrink-0 w-20 pt-0.5"
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      {label}
    </span>
    <span
      className="text-xs text-zinc-300 break-all"
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      {value}
    </span>
  </div>
);

// ── Main Component ─────────────────────────────────────────
const NodeDetail: React.FC<Props> = ({ node, onClose }) => {
  if (!node) return null;

  const color = node.color ?? NODE_COLORS[node.type] ?? '#6b7280';
  const icon = NODE_ICONS[node.type] ?? '?';
  const meta = node.metadata ?? {};

  return (
    <div
      className="
        w-80 max-h-[calc(100vh-4rem)] overflow-y-auto
        bg-[#0d1420] border border-zinc-800 rounded-lg
        shadow-2xl shadow-black/50
      "
      style={{ fontFamily: "'JetBrains Mono', monospace" }}
    >
      {/* Header */}
      <div
        className="flex items-center justify-between p-4 border-b border-zinc-800"
        style={{
          background: `linear-gradient(135deg, ${color}08 0%, transparent 60%)`,
        }}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="text-xl shrink-0" style={{ color }}>
            {icon}
          </span>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-zinc-100 break-words">
              {node.label}
            </h3>
            <p
              className="text-[10px] uppercase tracking-wider mt-0.5"
              style={{ color }}
            >
              {node.type}
            </p>
          </div>
        </div>

        <button
          onClick={onClose}
          className="
            shrink-0 p-1 rounded text-zinc-500
            hover:text-zinc-200 hover:bg-zinc-800
            transition-colors duration-150
          "
          aria-label="Close detail panel"
        >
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
              d="M6 18L18 6M6 6l12 12"
            />
          </svg>
        </button>
      </div>

      {/* Body */}
      <div className="p-4">
        {/* ── CVE-specific content ─────────────────────── */}
        {node.type === 'cve' && (
          <>
            {node.cvss != null && node.severity && (
              <CvssGauge cvss={node.cvss} severity={node.severity} />
            )}

            {node.severity && !node.cvss && (
              <MetaRow
                label="Severity"
                value={
                  <span style={{ color: severityColor(node.severity) }}>
                    {node.severity.toUpperCase()}
                  </span>
                }
              />
            )}

            {meta.product && (
              <MetaRow label="Product" value={String(meta.product)} />
            )}
            {meta.vendor && (
              <MetaRow label="Vendor" value={String(meta.vendor)} />
            )}
            {meta.attackVector && (
              <MetaRow label="Vector" value={String(meta.attackVector)} />
            )}
            {meta.exploitedInWild != null && (
              <MetaRow
                label="In Wild"
                value={
                  meta.exploitedInWild ? (
                    <span className="text-red-400">Yes</span>
                  ) : (
                    <span className="text-zinc-500">No</span>
                  )
                }
              />
            )}
            {meta.patchAvailable != null && (
              <MetaRow
                label="Patch"
                value={
                  meta.patchAvailable ? (
                    <span className="text-green-400">Available</span>
                  ) : (
                    <span className="text-yellow-400">Not available</span>
                  )
                }
              />
            )}
            {meta.description && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Description
                </span>
                <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                  {String(meta.description)}
                </p>
              </div>
            )}
          </>
        )}

        {/* ── Actor-specific content ───────────────────── */}
        {node.type === 'actor' && (
          <>
            {meta.origin && (
              <MetaRow label="Origin" value={String(meta.origin)} />
            )}
            {meta.active != null && (
              <MetaRow
                label="Status"
                value={
                  meta.active ? (
                    <span className="flex items-center gap-1.5">
                      <span className="inline-block w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
                      <span className="text-green-400">Active</span>
                    </span>
                  ) : (
                    <span className="text-zinc-500">Inactive</span>
                  )
                }
              />
            )}
            {meta.lastSeen && (
              <MetaRow label="Last Seen" value={String(meta.lastSeen)} />
            )}
            {Array.isArray(meta.ttps) && meta.ttps.length > 0 && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  TTPs
                </span>
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {(meta.ttps as string[]).map((ttp) => (
                    <span
                      key={ttp}
                      className="px-1.5 py-0.5 rounded text-[10px] bg-red-500/10 border border-red-500/20 text-red-400"
                    >
                      {ttp}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {meta.description && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Description
                </span>
                <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                  {String(meta.description)}
                </p>
              </div>
            )}
          </>
        )}

        {/* ── Campaign-specific content ────────────────── */}
        {node.type === 'campaign' && (
          <>
            {meta.active != null && (
              <MetaRow
                label="Status"
                value={
                  meta.active ? (
                    <span className="text-green-400">Active</span>
                  ) : (
                    <span className="text-zinc-500">Concluded</span>
                  )
                }
              />
            )}
            {node.severity && (
              <MetaRow
                label="Severity"
                value={
                  <span style={{ color: severityColor(node.severity) }}>
                    {node.severity.toUpperCase()}
                  </span>
                }
              />
            )}
            {meta.startDate && (
              <MetaRow label="Start" value={String(meta.startDate)} />
            )}
            {meta.description && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Description
                </span>
                <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                  {String(meta.description)}
                </p>
              </div>
            )}
            {Array.isArray(meta.techniques) && meta.techniques.length > 0 && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Techniques
                </span>
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {(meta.techniques as string[]).map((t) => (
                    <span
                      key={t}
                      className="px-1.5 py-0.5 rounded text-[10px] bg-purple-500/10 border border-purple-500/20 text-purple-400"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </>
        )}

        {/* ── Attack-specific content ──────────────────── */}
        {node.type === 'attack' && (
          <>
            {meta.technique && (
              <MetaRow label="Technique" value={String(meta.technique)} />
            )}
            {meta.tactic && (
              <MetaRow label="Tactic" value={String(meta.tactic)} />
            )}
            {meta.description && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Description
                </span>
                <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                  {String(meta.description)}
                </p>
              </div>
            )}
          </>
        )}

        {/* ── Target-specific content ──────────────────── */}
        {node.type === 'target' && (
          <>
            {meta.sector && (
              <MetaRow label="Sector" value={String(meta.sector)} />
            )}
            {meta.country && (
              <MetaRow label="Country" value={String(meta.country)} />
            )}
            {meta.description && (
              <div className="mt-3">
                <span className="text-[10px] uppercase tracking-wider text-zinc-600">
                  Description
                </span>
                <p className="text-xs text-zinc-400 mt-1 leading-relaxed">
                  {String(meta.description)}
                </p>
              </div>
            )}
          </>
        )}

        {/* ── Generic remaining metadata ───────────────── */}
        {Object.keys(meta).length > 0 && (
          <div className="mt-3 pt-3 border-t border-zinc-800/60">
            <span className="text-[10px] uppercase tracking-wider text-zinc-600">
              Metadata
            </span>
            <div className="mt-1.5">
              {Object.entries(meta)
                .filter(
                  ([key]) =>
                    ![
                      'product',
                      'vendor',
                      'attackVector',
                      'exploitedInWild',
                      'patchAvailable',
                      'description',
                      'origin',
                      'active',
                      'lastSeen',
                      'ttps',
                      'startDate',
                      'techniques',
                      'technique',
                      'tactic',
                      'sector',
                      'country',
                    ].includes(key),
                )
                .map(([key, value]) => (
                  <MetaRow
                    key={key}
                    label={key}
                    value={
                      typeof value === 'object'
                        ? JSON.stringify(value)
                        : String(value)
                    }
                  />
                ))}
            </div>
          </div>
        )}

        {/* Node ID */}
        <div className="mt-4 pt-3 border-t border-zinc-800/60">
          <p className="text-[10px] text-zinc-600 break-all">
            ID: {node.id}
          </p>
        </div>
      </div>
    </div>
  );
};

export default NodeDetail;
