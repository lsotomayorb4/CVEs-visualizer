import { useState } from 'react';
import { useAnalysis, useBlastRadius } from '../../hooks/useData';
import type { AnalysisReport } from '../../api/client';

const SEVERITY_COLORS: Record<string, string> = {
  actor: '#ef4444',
  cve: '#f97316',
  attack: '#eab308',
  target: '#3b82f6',
  campaign: '#a855f7',
};

function RiskGauge({ value, max }: { value: number; max: number }) {
  const pct = Math.min(100, (value / Math.max(max, 1)) * 100);
  const color = pct > 70 ? '#ef4444' : pct > 40 ? '#f97316' : pct > 20 ? '#eab308' : '#22c55e';
  return (
    <div className="w-full bg-zinc-800 rounded-full h-2.5">
      <div className="h-2.5 rounded-full transition-all" style={{ width: `${pct}%`, backgroundColor: color }} />
    </div>
  );
}

function NodeTypeBadge({ type }: { type: string }) {
  const icons: Record<string, string> = { actor: '☠', cve: '⚠', attack: '⚡', target: '◎', campaign: '⬡' };
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded font-mono"
      style={{ backgroundColor: (SEVERITY_COLORS[type] ?? '#6b7280') + '20', color: SEVERITY_COLORS[type] ?? '#9ca3af' }}
    >
      {icons[type] ?? '●'} {type}
    </span>
  );
}

// ── Risk Assessment Section ─────────────────────────────────────

function RiskSection({ risk }: { risk: AnalysisReport['risk'] }) {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <h3 className="text-base font-display font-bold text-zinc-200">Risk Assessment</h3>
        <span className="text-2xl font-display font-bold text-red-400">{risk.totalRisk}</span>
        <span className="text-xs text-zinc-500">riesgo total (semiring tropical)</span>
      </div>

      {/* Risk by Actor */}
      <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
        <h4 className="text-sm font-bold text-zinc-300 mb-3 font-display">Riesgo por Actor (Entry Points S)</h4>
        <div className="space-y-2">
          {risk.riskByActor.map(a => (
            <div key={a.actorId} className="flex items-center gap-3">
              <span className="text-sm text-zinc-300 w-48 truncate font-mono">{a.label}</span>
              <div className="flex-1"><RiskGauge value={a.risk} max={risk.totalRisk} /></div>
              <span className="text-xs text-zinc-400 w-16 text-right font-mono">{a.risk}</span>
              <span className="text-xs text-zinc-600 w-20">→ {a.reachableTargets} targets</span>
            </div>
          ))}
        </div>
      </div>

      {/* Risk by CVE */}
      {risk.riskByCVE.length > 0 && (
        <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
          <h4 className="text-sm font-bold text-zinc-300 mb-3 font-display">CVEs por Contribucion de Riesgo (Crown Jewels T)</h4>
          <div className="space-y-2">
            {risk.riskByCVE.slice(0, 10).map(c => (
              <div key={c.cveId} className="flex items-center gap-2">
                <span className="text-xs font-mono text-zinc-400 w-40">{c.cveId}</span>
                <span className="text-xs font-mono text-orange-400 w-12">CVSS {c.cvss}</span>
                {c.exploited && <span className="text-[10px] px-1.5 py-0.5 bg-red-900/50 text-red-400 rounded font-mono">IN THE WILD</span>}
                <div className="flex-1"><RiskGauge value={c.riskContribution} max={risk.riskByCVE[0]?.riskContribution ?? 1} /></div>
                <span className="text-xs text-zinc-400 w-12 text-right font-mono">{c.riskContribution}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Attack Paths */}
      {risk.topAttackPaths.length > 0 && (
        <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
          <h4 className="text-sm font-bold text-zinc-300 mb-3 font-display">
            Top Attack Paths (Dijkstra sobre semiring tropical)
          </h4>
          <div className="space-y-3">
            {risk.topAttackPaths.slice(0, 8).map((p, i) => (
              <div key={i} className="border border-zinc-800/50 rounded p-3 bg-zinc-950/50">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-sm text-zinc-300 font-mono">
                    {p.fromLabel} → {p.toLabel}
                  </span>
                  <div className="flex gap-2">
                    <span className="text-xs text-zinc-500">dist: {p.distance}</span>
                    <span className="text-xs font-bold text-red-400">risk: {p.risk}</span>
                  </div>
                </div>
                <div className="flex items-center gap-1 flex-wrap">
                  {p.pathLabels.map((label, j) => (
                    <span key={j} className="flex items-center gap-1">
                      {j > 0 && <span className="text-zinc-600 text-xs">→</span>}
                      <span className="text-[11px] px-1.5 py-0.5 bg-zinc-800 rounded text-zinc-400 font-mono">{label}</span>
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Centrality Section ──────────────────────────────────────────

function CentralitySection({ centrality }: { centrality: AnalysisReport['centrality'] }) {
  return (
    <div className="space-y-4">
      <h3 className="text-base font-display font-bold text-zinc-200">Analisis de Centralidad</h3>

      {/* Choke Points */}
      {centrality.chokePoints.length > 0 && (
        <div className="border border-red-900/30 rounded-lg p-4 bg-red-950/10">
          <h4 className="text-sm font-bold text-red-400 mb-3 font-display">
            Choke Points (Dominadores — puntos criticos de transito)
          </h4>
          <div className="space-y-2">
            {centrality.chokePoints.map(cp => (
              <div key={cp.id} className="flex items-start gap-2 p-2 border border-zinc-800/50 rounded bg-zinc-900/50">
                <NodeTypeBadge type={cp.type} />
                <div className="flex-1 min-w-0">
                  <div className="text-sm text-zinc-300 font-mono">{cp.label}</div>
                  <div className="text-xs text-zinc-500 mt-0.5">{cp.reason}</div>
                </div>
                <span className="text-xs font-mono text-orange-400">BC: {cp.score}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Betweenness */}
      <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
        <h4 className="text-sm font-bold text-zinc-300 mb-3 font-display">
          Betweenness Centrality (Brandes O(VE))
        </h4>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {centrality.betweenness.slice(0, 10).map(n => (
            <div key={n.id} className="flex items-center gap-2 p-2 border border-zinc-800/30 rounded bg-zinc-950/50">
              <NodeTypeBadge type={n.type} />
              <span className="text-sm text-zinc-300 font-mono flex-1 truncate">{n.label}</span>
              <span className="text-xs font-mono text-cyan-400">{n.centrality}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Degree */}
      <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
        <h4 className="text-sm font-bold text-zinc-300 mb-3 font-display">Degree Centrality</h4>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {centrality.degree.slice(0, 10).map(n => (
            <div key={n.id} className="flex items-center gap-2 p-2 border border-zinc-800/30 rounded bg-zinc-950/50">
              <NodeTypeBadge type={n.type} />
              <span className="text-sm text-zinc-300 font-mono flex-1 truncate">{n.label}</span>
              <span className="text-[10px] text-zinc-500">in:{n.inDegree} out:{n.outDegree}</span>
              <span className="text-xs font-mono text-cyan-400">{n.total}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ── Defense Recommendations ─────────────────────────────────────

function DefenseSection({ recommendations, totalRisk }: { recommendations: AnalysisReport['defenseRecommendations']; totalRisk: number }) {
  if (recommendations.length === 0) return null;

  return (
    <div className="space-y-4">
      <h3 className="text-base font-display font-bold text-zinc-200">
        Optimizacion de Defensa (Greedy Submodular — garantia 1-1/e ≈ 63%)
      </h3>
      <div className="space-y-2">
        {recommendations.map(r => {
          const pct = totalRisk > 0 ? Math.round((r.riskReduction / totalRisk) * 100) : 0;
          return (
            <div key={r.priority} className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
              <div className="flex items-start gap-3">
                <div className="flex-shrink-0 w-8 h-8 rounded-full bg-cyan-900/30 border border-cyan-800/50 flex items-center justify-center">
                  <span className="text-sm font-display font-bold text-cyan-400">#{r.priority}</span>
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 mb-1">
                    <NodeTypeBadge type={r.type} />
                    <span className="text-sm font-bold text-zinc-200 font-mono">{r.label}</span>
                  </div>
                  <div className="text-sm text-emerald-400 font-mono mb-1">{r.action}</div>
                  <div className="text-xs text-zinc-500">{r.rationale}</div>
                  <div className="mt-2 flex items-center gap-2">
                    <span className="text-xs text-zinc-500">Reduccion de riesgo:</span>
                    <div className="w-32"><RiskGauge value={pct} max={100} /></div>
                    <span className="text-xs font-mono text-emerald-400">-{r.riskReduction} ({pct}%)</span>
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Blast Radius Section ────────────────────────────────────────

function BlastRadiusSection({ nodes }: { nodes: Array<{ id: string; label: string; type: string }> }) {
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [budget, setBudget] = useState(3.0);
  const { data: blastData, isLoading } = useBlastRadius(selectedNode, budget);

  return (
    <div className="space-y-4">
      <h3 className="text-base font-display font-bold text-zinc-200">
        Blast Radius (radio de explosion)
      </h3>
      <p className="text-xs text-zinc-500">
        Dado un nodo comprometido v₀ y un budget B: B(v₀, B) = {'{'}(v, δᵥ, γᵥ) : d*(v₀,v) ≤ B{'}'}.
        Impacto con decay exponencial: I = Σ c(v)·e^(-αδ)
      </p>

      <div className="flex items-center gap-3">
        <select
          className="bg-zinc-900 border border-zinc-700 text-zinc-300 text-sm rounded px-3 py-2 font-mono"
          value={selectedNode ?? ''}
          onChange={e => setSelectedNode(e.target.value || null)}
        >
          <option value="">Seleccionar nodo origen...</option>
          {nodes.filter(n => n.type === 'actor' || n.type === 'campaign').map(n => (
            <option key={n.id} value={n.id}>{n.label} ({n.type})</option>
          ))}
        </select>

        <label className="text-xs text-zinc-500 flex items-center gap-1">
          Budget B:
          <input
            type="range" min="1" max="10" step="0.5" value={budget}
            onChange={e => setBudget(parseFloat(e.target.value))}
            className="w-24"
          />
          <span className="text-cyan-400 font-mono w-6">{budget}</span>
        </label>
      </div>

      {isLoading && <div className="text-sm text-zinc-500">Calculando blast radius...</div>}

      {blastData && (
        <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
          <div className="flex items-center gap-4 mb-4">
            <div>
              <div className="text-xs text-zinc-500">Origen</div>
              <div className="text-sm font-mono text-zinc-200">{blastData.sourceLabel}</div>
            </div>
            <div>
              <div className="text-xs text-zinc-500">Nodos alcanzables</div>
              <div className="text-lg font-display font-bold text-orange-400">{blastData.reachCount}</div>
            </div>
            <div>
              <div className="text-xs text-zinc-500">Impacto total I(v₀, B)</div>
              <div className="text-lg font-display font-bold text-red-400">{blastData.totalImpact}</div>
            </div>
          </div>

          {blastData.reachableNodes.length > 0 && (
            <div className="space-y-1">
              {blastData.reachableNodes.map(n => (
                <div key={n.id} className="flex items-center gap-2 p-2 border border-zinc-800/30 rounded bg-zinc-950/50">
                  <NodeTypeBadge type={n.type} />
                  <span className="text-sm text-zinc-300 font-mono flex-1">{n.label}</span>
                  <span className="text-[10px] text-zinc-500">d={n.distance}</span>
                  <span className="text-[10px] text-zinc-500">depth={n.depth}</span>
                  <span className="text-xs font-mono text-red-400">impact: {n.impact}</span>
                </div>
              ))}
            </div>
          )}

          {blastData.reachableNodes.length === 0 && (
            <div className="text-sm text-zinc-500">Ningun nodo alcanzable con budget {budget}</div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Methodology Section ─────────────────────────────────────────

function MethodologySection({ methodology }: { methodology: AnalysisReport['methodology'] }) {
  return (
    <div className="border border-zinc-800 rounded-lg p-4 bg-zinc-900/50">
      <h3 className="text-sm font-display font-bold text-zinc-300 mb-3">Marco Teorico</h3>
      <div className="space-y-2 text-xs text-zinc-500">
        <div><span className="text-zinc-400">Framework:</span> {methodology.framework}</div>
        <div><span className="text-zinc-400">Semiring:</span> <code className="text-cyan-400">{methodology.semiring}</code></div>
        <div><span className="text-zinc-400">Decay:</span> <code className="text-cyan-400">{methodology.decayFunction}</code></div>
        <div className="mt-2">
          <span className="text-zinc-400">Garantias formales:</span>
          <ul className="mt-1 space-y-1 ml-4">
            {methodology.guarantees.map((g, i) => (
              <li key={i} className="text-zinc-500">
                <span className="text-emerald-500 mr-1">✓</span> {g}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

// ── Main Component ──────────────────────────────────────────────

export default function AnalysisView() {
  const { data: analysis, isLoading, error } = useAnalysis();

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-zinc-500 font-mono text-sm">Ejecutando analisis algebraico...</div>
      </div>
    );
  }

  if (error || !analysis) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-red-400 font-mono text-sm">
          Error en analisis: {error instanceof Error ? error.message : 'Sin datos'}
        </div>
      </div>
    );
  }

  // Collect all nodes for blast radius selector
  const allNodes = [
    ...analysis.centrality.betweenness.map(n => ({ id: n.id, label: n.label, type: n.type })),
    ...analysis.risk.riskByActor.map(a => ({ id: a.actorId, label: a.label, type: 'actor' })),
  ];
  const uniqueNodes = Array.from(new Map(allNodes.map(n => [n.id, n])).values());

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-display font-bold text-zinc-200">
          Analisis Algebraico de Amenazas
        </h2>
        <div className="flex items-center gap-4 text-xs text-zinc-500 font-mono">
          <span>{analysis.metrics.totalNodes} nodos</span>
          <span>{analysis.metrics.totalLinks} links</span>
          <span>{analysis.metrics.components} componentes</span>
          <span>densidad: {analysis.metrics.density}</span>
        </div>
      </div>

      {/* Graph Metrics Mini Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
        {Object.entries(analysis.metrics.nodeTypeDistribution).map(([type, count]) => (
          <div key={type} className="border border-zinc-800 rounded p-3 bg-zinc-900/50 text-center">
            <div className="text-lg font-display font-bold" style={{ color: SEVERITY_COLORS[type] ?? '#9ca3af' }}>{count}</div>
            <div className="text-[10px] text-zinc-500 uppercase font-mono">{type}s</div>
          </div>
        ))}
      </div>

      {/* Risk */}
      <RiskSection risk={analysis.risk} />

      {/* Defense */}
      <DefenseSection recommendations={analysis.defenseRecommendations} totalRisk={analysis.risk.totalRisk} />

      {/* Blast Radius */}
      <BlastRadiusSection nodes={uniqueNodes} />

      {/* Centrality */}
      <CentralitySection centrality={analysis.centrality} />

      {/* Methodology */}
      <MethodologySection methodology={analysis.methodology} />
    </div>
  );
}
