import { useQuery } from '@tanstack/react-query';
import {
  fetchStats, fetchCVEs, fetchActors, fetchGraph,
  fetchGeoEvents, fetchTimeline, fetchCampaigns,
  fetchUpdateStatus, fetchUpdateHistory, fetchHealth,
  fetchAnalysis, fetchBlastRadius,
} from '../api/client';

export function useStats() {
  return useQuery({ queryKey: ['stats'], queryFn: fetchStats });
}

export function useCVEs(params?: Record<string, string>) {
  return useQuery({
    queryKey: ['cves', params],
    queryFn: () => fetchCVEs(params),
  });
}

export function useActors() {
  return useQuery({ queryKey: ['actors'], queryFn: fetchActors });
}

export function useGraph() {
  return useQuery({ queryKey: ['graph'], queryFn: fetchGraph });
}

export function useGeoEvents() {
  return useQuery({ queryKey: ['geoEvents'], queryFn: fetchGeoEvents });
}

export function useTimeline(params?: Record<string, string>) {
  return useQuery({
    queryKey: ['timeline', params],
    queryFn: () => fetchTimeline(params),
  });
}

export function useCampaigns() {
  return useQuery({ queryKey: ['campaigns'], queryFn: fetchCampaigns });
}

export function useUpdateStatus() {
  return useQuery({ queryKey: ['updateStatus'], queryFn: fetchUpdateStatus });
}

export function useUpdateHistory() {
  return useQuery({ queryKey: ['updateHistory'], queryFn: fetchUpdateHistory });
}

export function useHealth() {
  return useQuery({ queryKey: ['health'], queryFn: fetchHealth, refetchInterval: 60000 });
}

export function useAnalysis(alpha = 0.5) {
  return useQuery({
    queryKey: ['analysis', alpha],
    queryFn: () => fetchAnalysis(alpha),
    staleTime: 5 * 60 * 1000,
  });
}

export function useBlastRadius(nodeId: string | null, budget = 3.0) {
  return useQuery({
    queryKey: ['blastRadius', nodeId, budget],
    queryFn: () => fetchBlastRadius(nodeId!, budget),
    enabled: !!nodeId,
  });
}
