import React from 'react';
import type { GeoEvent } from 'shared';
import type { GeoProjection } from 'd3-geo';

interface Props {
  events: GeoEvent[];
  width: number;
  height: number;
  projectionRef?: React.RefObject<GeoProjection | null>;
}

interface Connection {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  actor: string;
}

function findConnections(
  events: GeoEvent[],
  proj: GeoProjection | null,
): Connection[] {
  if (!proj) return [];
  const connections: Connection[] = [];
  const actorMap = new Map<string, GeoEvent[]>();

  for (const event of events) {
    for (const actor of event.actors) {
      if (!actorMap.has(actor)) actorMap.set(actor, []);
      actorMap.get(actor)!.push(event);
    }
  }

  for (const [actor, related] of actorMap.entries()) {
    for (let i = 0; i < related.length; i++) {
      for (let j = i + 1; j < related.length; j++) {
        const p1 = proj([related[i].lng, related[i].lat]);
        const p2 = proj([related[j].lng, related[j].lat]);
        if (p1 && p2) {
          connections.push({ x1: p1[0], y1: p1[1], x2: p2[0], y2: p2[1], actor });
        }
      }
    }
  }

  return connections;
}

const ConnectionLines: React.FC<Props> = ({ events, projectionRef }) => {
  const connections = findConnections(events, projectionRef?.current ?? null);

  return (
    <g>
      {connections.map((conn, idx) => (
        <line
          key={`conn-${idx}`}
          x1={conn.x1}
          y1={conn.y1}
          x2={conn.x2}
          y2={conn.y2}
          stroke="#06b6d4"
          strokeWidth={0.8}
          strokeOpacity={0.35}
          strokeDasharray="6 4"
        >
          <animate
            attributeName="stroke-dashoffset"
            from="0"
            to="-20"
            dur="2s"
            repeatCount="indefinite"
          />
        </line>
      ))}
    </g>
  );
};

export default ConnectionLines;
