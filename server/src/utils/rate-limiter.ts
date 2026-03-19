export class RateLimiter {
  private queue: Array<() => void> = [];
  private running = 0;

  constructor(
    private maxConcurrent: number,
    private intervalMs: number,
  ) {}

  async acquire(): Promise<void> {
    if (this.running < this.maxConcurrent) {
      this.running++;
      return;
    }
    return new Promise<void>((resolve) => {
      this.queue.push(() => {
        this.running++;
        resolve();
      });
    });
  }

  release(): void {
    setTimeout(() => {
      this.running--;
      if (this.queue.length > 0) {
        const next = this.queue.shift()!;
        next();
      }
    }, this.intervalMs);
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }
}

/** NVD allows ~5 requests per 30 seconds with an API key */
export const nvdLimiter = new RateLimiter(5, 6000);

/** CISA KEV is fetched at most once per hour */
export const cisaLimiter = new RateLimiter(1, 3600000);
