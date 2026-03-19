import React from 'react';
import type { DashboardStats } from 'shared';
import { formatNumber } from '../../lib/format';

interface StatCard {
  label: string;
  value: number | string;
  icon: string;
  color: string;
}

interface Props {
  stats: DashboardStats | undefined;
}

function buildCards(stats: DashboardStats): StatCard[] {
  return [
    {
      label: 'Total CVEs',
      value: stats.totalCVEs,
      icon: '\u26A0\uFE0F',
      color: '#f97316',
    },
    {
      label: 'Critical CVEs',
      value: stats.criticalCVEs,
      icon: '\uD83D\uDED1',
      color: '#ef4444',
    },
    {
      label: 'In the Wild',
      value: stats.exploitedInWild,
      icon: '\uD83D\uDD25',
      color: '#eab308',
    },
    {
      label: 'Active Actors',
      value: stats.activeActors,
      icon: '\u2620\uFE0F',
      color: '#a855f7',
    },
    {
      label: 'Active Campaigns',
      value: stats.activeCampaigns,
      icon: '\uD83C\uDFAF',
      color: '#3b82f6',
    },
    {
      label: 'Geo Events',
      value: stats.geoEvents,
      icon: '\uD83C\uDF0D',
      color: '#06b6d4',
    },
    {
      label: 'Graph Nodes',
      value: stats.graphNodes,
      icon: '\uD83D\uDD35',
      color: '#6366f1',
    },
    {
      label: 'Graph Links',
      value: stats.graphLinks,
      icon: '\uD83D\uDD17',
      color: '#22c55e',
    },
  ];
}

const StatCards: React.FC<Props> = ({ stats }) => {
  if (!stats) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {Array.from({ length: 8 }).map((_, i) => (
          <div
            key={i}
            className="bg-[#0d1420] border border-zinc-800 rounded-lg p-4 animate-pulse h-24"
          />
        ))}
      </div>
    );
  }

  const cards = buildCards(stats);

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {cards.map((card) => (
        <div
          key={card.label}
          className="bg-[#0d1420] border border-zinc-800 rounded-lg p-4 card-hover"
          style={{ borderTopWidth: 2, borderTopColor: card.color }}
        >
          <div className="flex items-start justify-between">
            <div>
              <p
                className="text-2xl font-bold text-zinc-100"
                style={{ fontFamily: "'Orbitron', sans-serif" }}
              >
                {typeof card.value === 'number'
                  ? formatNumber(card.value)
                  : card.value}
              </p>
              <p className="text-xs text-zinc-400 font-mono mt-1">
                {card.label}
              </p>
            </div>
            <span className="text-2xl">{card.icon}</span>
          </div>
        </div>
      ))}
    </div>
  );
};

export default StatCards;
