import React, { useRef, useEffect, useCallback, useState } from 'react';
import * as d3 from 'd3';
import type { GraphNode, GraphData } from 'shared';
import { NODE_COLORS, NODE_ICONS, LINK_COLORS } from 'shared';
import { severityColor } from '../../lib/colors';

// ── D3-compatible simulation types ─────────────────────────
interface SimNode extends d3.SimulationNodeDatum {
  id: string;
  label: string;
  type: string;
  color: string;
  severity?: string;
  cvss?: number;
  radius: number;
  metadata?: Record<string, unknown>;
}

interface SimLink extends d3.SimulationLinkDatum<SimNode> {
  label: string;
  linkType: string;
  color: string;
  confidence: number;
}

// ── Props ──────────────────────────────────────────────────
interface Props {
  data: GraphData;
  onNodeClick?: (node: GraphNode) => void;
  filterTypes?: string[];
  width?: number;
  height?: number;
}

// ── Link type color set for arrow markers ──────────────────
const LINK_TYPE_ENTRIES = Object.entries(LINK_COLORS) as [string, string][];

// ── Helpers ────────────────────────────────────────────────
function nodeRadius(node: { type: string; cvss?: number }): number {
  if (node.type === 'cve' && node.cvss != null) {
    return 8 + node.cvss * 1.5;
  }
  return 14;
}

function nodeColor(node: GraphNode): string {
  if (node.color) return node.color;
  if (node.type === 'cve' && node.severity) {
    return severityColor(node.severity);
  }
  return NODE_COLORS[node.type] ?? '#6b7280';
}

function isCritical(node: { severity?: string }): boolean {
  return node.severity?.toUpperCase() === 'CRITICAL';
}

const ForceGraph: React.FC<Props> = ({
  data,
  onNodeClick,
  filterTypes,
  width = 900,
  height = 600,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const simulationRef = useRef<d3.Simulation<SimNode, SimLink> | null>(null);
  const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const [tooltip, setTooltip] = useState<{
    node: SimNode;
    x: number;
    y: number;
  } | null>(null);

  // Expose zoom reset so parent can call it via ref or callback
  const resetZoom = useCallback(() => {
    const svg = svgRef.current;
    const zoom = zoomRef.current;
    if (svg && zoom) {
      d3.select(svg)
        .transition()
        .duration(500)
        .call(zoom.transform, d3.zoomIdentity);
    }
  }, []);

  // Store resetZoom on the SVG DOM element so GraphControls can access it
  useEffect(() => {
    const el = svgRef.current;
    if (el) {
      (el as unknown as Record<string, unknown>).__resetZoom = resetZoom;
    }
  }, [resetZoom]);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;

    // ── Clear previous render ────────────────────────────
    d3.select(svg).selectAll('*').remove();

    // ── Filter data ──────────────────────────────────────
    let filteredNodes = data.nodes;
    let filteredLinks = data.links;

    if (filterTypes && filterTypes.length > 0) {
      const typeSet = new Set(filterTypes);
      const visibleIds = new Set(
        data.nodes.filter((n) => typeSet.has(n.type)).map((n) => n.id),
      );

      // Also include nodes connected to visible nodes
      for (const link of data.links) {
        if (visibleIds.has(link.sourceId) || visibleIds.has(link.targetId)) {
          visibleIds.add(link.sourceId);
          visibleIds.add(link.targetId);
        }
      }

      filteredNodes = data.nodes.filter((n) => visibleIds.has(n.id));
      filteredLinks = data.links.filter(
        (l) => visibleIds.has(l.sourceId) && visibleIds.has(l.targetId),
      );
    }

    // ── Build D3-compatible data ─────────────────────────
    const simNodes: SimNode[] = filteredNodes.map((n) => ({
      id: n.id,
      label: n.label,
      type: n.type,
      color: nodeColor(n),
      severity: n.severity,
      cvss: n.cvss,
      radius: nodeRadius(n),
      metadata: n.metadata,
    }));

    const nodeMap = new Map(simNodes.map((n) => [n.id, n]));

    const simLinks: SimLink[] = filteredLinks
      .filter((l) => nodeMap.has(l.sourceId) && nodeMap.has(l.targetId))
      .map((l) => ({
        source: l.sourceId,
        target: l.targetId,
        label: l.label,
        linkType: l.type,
        color: LINK_COLORS[l.type] ?? '#6b7280',
        confidence: l.confidence,
      }));

    // ── SVG setup ────────────────────────────────────────
    const svgSel = d3
      .select(svg)
      .attr('width', width)
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .style('background', 'transparent');

    // ── Defs: arrow markers ──────────────────────────────
    const defs = svgSel.append('defs');

    for (const [type, color] of LINK_TYPE_ENTRIES) {
      defs
        .append('marker')
        .attr('id', `arrow-${type}`)
        .attr('viewBox', '0 -5 10 10')
        .attr('refX', 22)
        .attr('refY', 0)
        .attr('markerWidth', 6)
        .attr('markerHeight', 6)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-5L10,0L0,5')
        .attr('fill', color);
    }

    // Glow filter for nodes
    const filter = defs
      .append('filter')
      .attr('id', 'node-glow')
      .attr('x', '-50%')
      .attr('y', '-50%')
      .attr('width', '200%')
      .attr('height', '200%');

    filter
      .append('feGaussianBlur')
      .attr('stdDeviation', '3')
      .attr('result', 'blur');

    const feMerge = filter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'blur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // ── Zoom container ───────────────────────────────────
    const container = svgSel.append('g').attr('class', 'zoom-container');

    const zoomBehavior = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.3, 5])
      .on('zoom', (event: d3.D3ZoomEvent<SVGSVGElement, unknown>) => {
        container.attr('transform', event.transform.toString());
      });

    svgSel.call(zoomBehavior);
    zoomRef.current = zoomBehavior;

    // ── Links ────────────────────────────────────────────
    const linkGroup = container
      .append('g')
      .attr('class', 'links')
      .selectAll<SVGLineElement, SimLink>('line')
      .data(simLinks)
      .join('line')
      .attr('stroke', (d) => d.color)
      .attr('stroke-opacity', 0.5)
      .attr('stroke-width', (d) => 1 + d.confidence * 0.5)
      .attr('marker-end', (d) => `url(#arrow-${d.linkType})`);

    // ── Link labels ──────────────────────────────────────
    const linkLabelGroup = container
      .append('g')
      .attr('class', 'link-labels')
      .selectAll<SVGTextElement, SimLink>('text')
      .data(simLinks)
      .join('text')
      .text((d) => d.label)
      .attr('font-size', '9px')
      .attr('font-family', "'JetBrains Mono', monospace")
      .attr('fill', '#6b7280')
      .attr('text-anchor', 'middle')
      .attr('dy', -4)
      .style('pointer-events', 'none');

    // ── Node groups ──────────────────────────────────────
    const nodeGroup = container
      .append('g')
      .attr('class', 'nodes')
      .selectAll<SVGGElement, SimNode>('g')
      .data(simNodes)
      .join('g')
      .attr('cursor', 'pointer');

    // Background glow circle
    nodeGroup
      .append('circle')
      .attr('r', (d) => d.radius + 4)
      .attr('fill', (d) => d.color)
      .attr('opacity', 0.12)
      .attr('filter', 'url(#node-glow)');

    // Main circle
    nodeGroup
      .append('circle')
      .attr('r', (d) => d.radius)
      .attr('fill', '#0d1420')
      .attr('stroke', (d) => d.color)
      .attr('stroke-width', (d) => (isCritical(d) ? 3 : 1.5))
      .attr('class', 'node-circle');

    // Icon text
    nodeGroup
      .append('text')
      .text((d) => NODE_ICONS[d.type] ?? '?')
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'central')
      .attr('font-size', (d) => `${Math.max(10, d.radius * 0.8)}px`)
      .attr('fill', (d) => d.color)
      .style('pointer-events', 'none');

    // Label below node
    nodeGroup
      .append('text')
      .text((d) => d.label)
      .attr('text-anchor', 'middle')
      .attr('dy', (d) => d.radius + 14)
      .attr('font-size', '10px')
      .attr('font-family', "'JetBrains Mono', monospace")
      .attr('fill', '#a1a1aa')
      .style('pointer-events', 'none');

    // ── Node interactions ────────────────────────────────
    nodeGroup.on('click', (_event: MouseEvent, d: SimNode) => {
      if (onNodeClick) {
        const original = data.nodes.find((n) => n.id === d.id);
        if (original) onNodeClick(original);
      }
    });

    nodeGroup
      .on('mouseenter', (event: MouseEvent, d: SimNode) => {
        // Highlight node
        d3.select(event.currentTarget as SVGGElement)
          .select('.node-circle')
          .transition()
          .duration(150)
          .attr('stroke-width', isCritical(d) ? 4.5 : 3);

        // Tooltip
        const svgRect = svg.getBoundingClientRect();
        setTooltip({
          node: d,
          x: event.clientX - svgRect.left,
          y: event.clientY - svgRect.top,
        });
      })
      .on('mouseleave', (event: MouseEvent, d: SimNode) => {
        d3.select(event.currentTarget as SVGGElement)
          .select('.node-circle')
          .transition()
          .duration(150)
          .attr('stroke-width', isCritical(d) ? 3 : 1.5);

        setTooltip(null);
      });

    // ── Drag behavior ────────────────────────────────────
    const drag = d3
      .drag<SVGGElement, SimNode>()
      .on('start', (event: d3.D3DragEvent<SVGGElement, SimNode, SimNode>, d: SimNode) => {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event: d3.D3DragEvent<SVGGElement, SimNode, SimNode>, d: SimNode) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event: d3.D3DragEvent<SVGGElement, SimNode, SimNode>, d: SimNode) => {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    nodeGroup.call(drag);

    // ── Force simulation ─────────────────────────────────
    const simulation = d3
      .forceSimulation<SimNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<SimNode, SimLink>(simLinks)
          .id((d) => d.id)
          .distance(100),
      )
      .force('charge', d3.forceManyBody<SimNode>().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force(
        'collide',
        d3.forceCollide<SimNode>().radius((d) => d.radius + 8),
      )
      .on('tick', () => {
        linkGroup
          .attr('x1', (d) => (d.source as SimNode).x ?? 0)
          .attr('y1', (d) => (d.source as SimNode).y ?? 0)
          .attr('x2', (d) => (d.target as SimNode).x ?? 0)
          .attr('y2', (d) => (d.target as SimNode).y ?? 0);

        linkLabelGroup
          .attr(
            'x',
            (d) =>
              (((d.source as SimNode).x ?? 0) + ((d.target as SimNode).x ?? 0)) / 2,
          )
          .attr(
            'y',
            (d) =>
              (((d.source as SimNode).y ?? 0) + ((d.target as SimNode).y ?? 0)) / 2,
          );

        nodeGroup.attr(
          'transform',
          (d) => `translate(${d.x ?? 0},${d.y ?? 0})`,
        );
      });

    simulationRef.current = simulation;

    // ── Cleanup ──────────────────────────────────────────
    return () => {
      simulation.stop();
      simulationRef.current = null;
    };
  }, [data, filterTypes, width, height, onNodeClick]);

  return (
    <div className="relative w-full h-full overflow-hidden rounded-lg border border-zinc-800 bg-[#060a12]">
      <svg
        ref={svgRef}
        className="w-full h-full"
        style={{ minHeight: height }}
      />

      {/* Tooltip overlay */}
      {tooltip && (
        <div
          className="absolute z-50 pointer-events-none"
          style={{
            left: tooltip.x + 14,
            top: tooltip.y - 10,
            maxWidth: 260,
          }}
        >
          <div className="bg-[#0d1420] border border-zinc-800 rounded-md p-3 shadow-xl shadow-black/60">
            <div className="flex items-center gap-2 mb-1.5">
              <span className="text-base" style={{ color: tooltip.node.color }}>
                {NODE_ICONS[tooltip.node.type] ?? '?'}
              </span>
              <span
                className="text-sm font-semibold text-zinc-100 truncate"
                style={{ fontFamily: "'JetBrains Mono', monospace" }}
              >
                {tooltip.node.label}
              </span>
            </div>

            <p
              className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1"
              style={{ fontFamily: "'JetBrains Mono', monospace" }}
            >
              {tooltip.node.type}
            </p>

            {tooltip.node.severity && (
              <p
                className="text-xs font-mono text-zinc-400"
                style={{ fontFamily: "'JetBrains Mono', monospace" }}
              >
                Severity:{' '}
                <span style={{ color: severityColor(tooltip.node.severity) }}>
                  {tooltip.node.severity.toUpperCase()}
                </span>
              </p>
            )}

            {tooltip.node.cvss != null && (
              <p
                className="text-xs text-zinc-400"
                style={{ fontFamily: "'JetBrains Mono', monospace" }}
              >
                CVSS: <span className="text-zinc-200">{tooltip.node.cvss.toFixed(1)}</span>
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default ForceGraph;
