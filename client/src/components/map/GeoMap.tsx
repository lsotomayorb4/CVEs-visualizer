import React, { useState, useCallback, useEffect, useRef } from 'react';
import * as d3Geo from 'd3-geo';
import * as topojson from 'topojson-client';
import type { GeoEvent } from 'shared';
import { severityColor } from '../../lib/colors';
import ConnectionLines from './ConnectionLines';
import MapTooltip from './MapTooltip';

interface Props {
  events: GeoEvent[];
  onEventClick?: (event: GeoEvent) => void;
}

const MAP_WIDTH = 1000;
const MAP_HEIGHT = 500;

const SEVERITY_RADIUS: Record<string, number> = {
  critical: 6,
  high: 5,
  medium: 4,
  low: 3,
};

function getSeverityRadius(severity: string): number {
  return SEVERITY_RADIUS[severity.toLowerCase()] ?? 3;
}

const GeoMap: React.FC<Props> = ({ events, onEventClick }) => {
  const [hoveredEvent, setHoveredEvent] = useState<GeoEvent | null>(null);
  const [tooltipPos, setTooltipPos] = useState({ x: 0, y: 0 });
  const [worldPaths, setWorldPaths] = useState<string[]>([]);
  const projectionRef = useRef<d3Geo.GeoProjection | null>(null);

  // Setup projection
  useEffect(() => {
    const projection = d3Geo
      .geoMercator()
      .scale(MAP_WIDTH / (2 * Math.PI))
      .translate([MAP_WIDTH / 2, MAP_HEIGHT / 1.5]);
    projectionRef.current = projection;

    // Load world atlas
    fetch('https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json')
      .then((res) => res.json())
      .then((world) => {
        const pathGen = d3Geo.geoPath().projection(projection);
        const countries = topojson.feature(world, world.objects.countries) as any;
        const paths = countries.features.map((f: any) => pathGen(f) || '');
        setWorldPaths(paths);
      })
      .catch(() => {
        // Fallback: try local import
        import('world-atlas/countries-110m.json')
          .then((world: any) => {
            const pathGen = d3Geo.geoPath().projection(projection);
            const countries = topojson.feature(world, world.objects.countries) as any;
            const paths = countries.features.map((f: any) => pathGen(f) || '');
            setWorldPaths(paths);
          })
          .catch(() => {
            console.warn('Could not load world map data');
          });
      });
  }, []);

  const projectPoint = useCallback(
    (lat: number, lng: number): [number, number] | null => {
      const p = projectionRef.current;
      if (!p) return null;
      const result = p([lng, lat]);
      return result ? [result[0], result[1]] : null;
    },
    [],
  );

  const handleMouseEnter = useCallback(
    (event: GeoEvent, e: React.MouseEvent<SVGElement>) => {
      const svg = (e.target as SVGElement).closest('svg');
      if (!svg) return;
      const rect = svg.getBoundingClientRect();
      setTooltipPos({
        x: e.clientX - rect.left,
        y: e.clientY - rect.top,
      });
      setHoveredEvent(event);
    },
    [],
  );

  const handleMouseMove = useCallback(
    (e: React.MouseEvent<SVGElement>) => {
      if (!hoveredEvent) return;
      const svg = (e.target as SVGElement).closest('svg');
      if (!svg) return;
      const rect = svg.getBoundingClientRect();
      setTooltipPos({
        x: e.clientX - rect.left,
        y: e.clientY - rect.top,
      });
    },
    [hoveredEvent],
  );

  const handleMouseLeave = useCallback(() => {
    setHoveredEvent(null);
  }, []);

  const handleClick = useCallback(
    (event: GeoEvent) => {
      onEventClick?.(event);
    },
    [onEventClick],
  );

  // Generate grid lines
  const gridLines = [];
  for (let lat = -60; lat <= 80; lat += 30) {
    const pts: string[] = [];
    for (let lng = -180; lng <= 180; lng += 5) {
      const p = projectionRef.current?.([lng, lat]);
      if (p) pts.push(`${p[0]},${p[1]}`);
    }
    if (pts.length > 0) {
      gridLines.push(
        <polyline
          key={`lat-${lat}`}
          points={pts.join(' ')}
          fill="none"
          stroke="#0d1420"
          strokeWidth={0.5}
        />,
      );
    }
  }
  for (let lng = -180; lng <= 180; lng += 30) {
    const pts: string[] = [];
    for (let lat = -60; lat <= 80; lat += 5) {
      const p = projectionRef.current?.([lng, lat]);
      if (p) pts.push(`${p[0]},${p[1]}`);
    }
    if (pts.length > 0) {
      gridLines.push(
        <polyline
          key={`lng-${lng}`}
          points={pts.join(' ')}
          fill="none"
          stroke="#0d1420"
          strokeWidth={0.5}
        />,
      );
    }
  }

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
        className="w-full h-auto bg-[#060a12]"
        preserveAspectRatio="xMidYMid meet"
      >
        <defs>
          {/* Vignette gradient */}
          <radialGradient id="vignette" cx="50%" cy="50%" r="60%">
            <stop offset="0%" stopColor="transparent" />
            <stop offset="100%" stopColor="#060a12" stopOpacity="0.6" />
          </radialGradient>

          {/* Glow filter for points */}
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Background */}
        <rect width={MAP_WIDTH} height={MAP_HEIGHT} fill="#060a12" />

        {/* Grid lines */}
        <g>{gridLines}</g>

        {/* World map countries */}
        <g>
          {worldPaths.map((d, i) => (
            <path
              key={i}
              d={d}
              fill="#0d1a2a"
              stroke="#1a2a40"
              strokeWidth={0.5}
              className="pointer-events-none"
            />
          ))}
        </g>

        {/* Connection lines between related events */}
        <ConnectionLines events={events} width={MAP_WIDTH} height={MAP_HEIGHT} projectionRef={projectionRef} />

        {/* Event points */}
        {events.map((event) => {
          const point = projectPoint(event.lat, event.lng);
          if (!point) return null;
          const [cx, cy] = point;
          const color = severityColor(event.severity);
          const r = getSeverityRadius(event.severity);

          return (
            <g
              key={event.id}
              className="cursor-pointer"
              onMouseEnter={(e) => handleMouseEnter(event, e)}
              onMouseMove={handleMouseMove}
              onMouseLeave={handleMouseLeave}
              onClick={() => handleClick(event)}
            >
              {/* Outer pulse ring */}
              <circle cx={cx} cy={cy} r={r} fill="none" stroke={color} strokeWidth={1}>
                <animate
                  attributeName="r"
                  from={String(r)}
                  to={String(r * 3.5)}
                  dur="2.5s"
                  repeatCount="indefinite"
                />
                <animate
                  attributeName="opacity"
                  from="0.6"
                  to="0"
                  dur="2.5s"
                  repeatCount="indefinite"
                />
              </circle>

              {/* Second offset pulse */}
              <circle cx={cx} cy={cy} r={r} fill="none" stroke={color} strokeWidth={0.5}>
                <animate
                  attributeName="r"
                  from={String(r)}
                  to={String(r * 3.5)}
                  dur="2.5s"
                  begin="1.25s"
                  repeatCount="indefinite"
                />
                <animate
                  attributeName="opacity"
                  from="0.4"
                  to="0"
                  dur="2.5s"
                  begin="1.25s"
                  repeatCount="indefinite"
                />
              </circle>

              {/* Main dot */}
              <circle
                cx={cx}
                cy={cy}
                r={r}
                fill={color}
                fillOpacity={0.9}
                stroke={color}
                strokeWidth={1.5}
                strokeOpacity={0.6}
                filter="url(#glow)"
              />

              {/* Label on hover */}
              {hoveredEvent?.id === event.id && (
                <text
                  x={cx}
                  y={cy - r - 8}
                  fill="#e4e4e7"
                  fontSize="9"
                  fontFamily="'JetBrains Mono', monospace"
                  textAnchor="middle"
                  className="pointer-events-none"
                  fontWeight="500"
                >
                  {event.label}
                </text>
              )}
            </g>
          );
        })}

        {/* Vignette overlay */}
        <rect
          width={MAP_WIDTH}
          height={MAP_HEIGHT}
          fill="url(#vignette)"
          className="pointer-events-none"
        />
      </svg>

      {/* HTML Tooltip */}
      <MapTooltip event={hoveredEvent} x={tooltipPos.x} y={tooltipPos.y} />
    </div>
  );
};

export default GeoMap;
