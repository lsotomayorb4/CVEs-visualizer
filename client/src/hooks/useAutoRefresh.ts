import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';

export function useAutoRefresh(intervalMs = 5 * 60 * 1000) {
  const queryClient = useQueryClient();
  const [lastRefresh, setLastRefresh] = useState(Date.now());

  useEffect(() => {
    const timer = setInterval(() => {
      queryClient.invalidateQueries({ queryKey: ['stats'] });
      queryClient.invalidateQueries({ queryKey: ['updateStatus'] });
      setLastRefresh(Date.now());
    }, intervalMs);

    return () => clearInterval(timer);
  }, [queryClient, intervalMs]);

  return { lastRefresh };
}
