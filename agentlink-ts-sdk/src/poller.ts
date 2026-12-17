/**
 * Polling scheduler for pull-based transports (SPEC §13 / TS runtime).
 *
 * `PollingRunner` calls a sync or async `poll` callback on an interval with
 * exponential backoff on failures, optional jitter, immediate follow-up when a
 * batch is full (drain), overlapping-poll deduplication and deterministic
 * stop/status handling. `createNodePoller` wires it to `AgentLinkNode`
 * (sync today, structurally compatible with a future async node).
 */
import type { ProcessedMessage } from "./node.js";

export interface PollContext {
  /** 1-based index of this poll attempt. */
  pollCount: number;
  /** Consecutive failed polls before this attempt (0 on a healthy runner). */
  consecutiveErrors: number;
}

export interface PollingRunnerOptions<T = unknown> {
  /** Poll callback; may be synchronous or return a Promise. */
  poll: (context: PollContext) => T | Promise<T>;
  /** Called after a successful poll (before the next delay is scheduled). */
  onResult?: (result: T, context: PollContext) => void | Promise<void>;
  /** Called when `poll` or `onResult` throws/rejects. */
  onError?: (error: Error, context: PollContext) => void;
  /** Delay between successful polls in milliseconds (default 1000). */
  intervalMs?: number;
  /** First delay after an error (default = intervalMs); doubles per failure. */
  backoffMs?: number;
  /** Upper bound for error backoff in milliseconds (default 30000). */
  maxBackoffMs?: number;
  /** Run the first poll immediately on start() (default true). */
  immediate?: boolean;
  /**
   * When the poll result is an array with at least this many items, schedule
   * the next poll immediately (delay 0) to drain the backlog.
   */
  batchSize?: number;
  /** Downward jitter fraction 0..1 applied to delays (default 0). */
  jitter?: number;
  /** Optional counter for items carried by a result (exposed as stats.items). */
  countItems?: (result: T) => number;
  /** Injectable timers (default global setTimeout/clearTimeout) for tests. */
  setTimeout?: (fn: () => void, ms: number) => unknown;
  clearTimeout?: (handle: unknown) => void;
  /** Injectable random source for jitter (default Math.random). */
  random?: () => number;
}

export interface PollOnceResult<T = unknown> {
  ok: boolean;
  result?: T;
  error?: Error;
  durationMs: number;
}

export interface PollingStatus {
  running: boolean;
  inFlight: boolean;
  polls: number;
  successes: number;
  errors: number;
  consecutiveErrors: number;
  items: number;
  lastPollAt: string | null;
  lastError: string | null;
  lastDurationMs: number | null;
  nextPollAt: string | null;
}

function toError(value: unknown): Error {
  return value instanceof Error ? value : new Error(String(value));
}

export class PollingRunner<T = unknown> {
  readonly intervalMs: number;
  readonly backoffMs: number;
  readonly maxBackoffMs: number;
  readonly jitter: number;
  private readonly pollFn: (context: PollContext) => T | Promise<T>;
  private readonly onResultFn?: (result: T, context: PollContext) => void | Promise<void>;
  private readonly onErrorFn?: (error: Error, context: PollContext) => void;
  private readonly immediate: boolean;
  private readonly batchSize: number | null;
  private readonly countItemsFn?: (result: T) => number;
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;
  private readonly randomFn: () => number;

  private _running = false;
  private timer: unknown | null = null;
  private nextPollAtMs: number | null = null;
  private inFlight: Promise<PollOnceResult<T>> | null = null;
  private pollCount = 0;
  private successes = 0;
  private errors = 0;
  private consecutiveErrors = 0;
  private items = 0;
  private lastPollAt: string | null = null;
  private lastError: string | null = null;
  private lastDurationMs: number | null = null;

  constructor(options: PollingRunnerOptions<T>) {
    if (!options || typeof options.poll !== "function") {
      throw new Error("poll must be a function");
    }
    const intervalMs = options.intervalMs ?? 1000;
    if (typeof intervalMs !== "number" || !Number.isFinite(intervalMs) || intervalMs < 1) {
      throw new Error("intervalMs must be a number >= 1");
    }
    const backoffMs = options.backoffMs ?? intervalMs;
    if (typeof backoffMs !== "number" || !Number.isFinite(backoffMs) || backoffMs < 0) {
      throw new Error("backoffMs must be a number >= 0");
    }
    const maxBackoffMs = options.maxBackoffMs ?? Math.max(30_000, backoffMs);
    if (typeof maxBackoffMs !== "number" || !Number.isFinite(maxBackoffMs) ||
        maxBackoffMs < backoffMs) {
      throw new Error("maxBackoffMs must be >= backoffMs");
    }
    const jitter = options.jitter ?? 0;
    if (typeof jitter !== "number" || !Number.isFinite(jitter) || jitter < 0 || jitter >= 1) {
      throw new Error("jitter must be in [0, 1)");
    }
    const batchSize = options.batchSize;
    if (batchSize !== undefined &&
        (!Number.isInteger(batchSize) || batchSize < 1)) {
      throw new Error("batchSize must be a positive integer");
    }
    if (options.onResult !== undefined && typeof options.onResult !== "function") {
      throw new Error("onResult must be a function");
    }
    if (options.onError !== undefined && typeof options.onError !== "function") {
      throw new Error("onError must be a function");
    }
    if (options.countItems !== undefined && typeof options.countItems !== "function") {
      throw new Error("countItems must be a function");
    }
    this.pollFn = options.poll;
    this.onResultFn = options.onResult;
    this.onErrorFn = options.onError;
    this.intervalMs = intervalMs;
    this.backoffMs = backoffMs;
    this.maxBackoffMs = maxBackoffMs;
    this.jitter = jitter;
    this.immediate = options.immediate ?? true;
    this.batchSize = batchSize ?? null;
    this.countItemsFn = options.countItems;
    this.setTimer = options.setTimeout ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = options.clearTimeout ?? ((handle) => clearTimeout(handle as NodeJS.Timeout));
    this.randomFn = options.random ?? Math.random;
  }

  get running(): boolean {
    return this._running;
  }

  status(): PollingStatus {
    return {
      running: this._running,
      inFlight: this.inFlight !== null,
      polls: this.pollCount,
      successes: this.successes,
      errors: this.errors,
      consecutiveErrors: this.consecutiveErrors,
      items: this.items,
      lastPollAt: this.lastPollAt,
      lastError: this.lastError,
      lastDurationMs: this.lastDurationMs,
      nextPollAt: this.nextPollAtMs === null
        ? null : new Date(this.nextPollAtMs).toISOString(),
    };
  }

  start(): void {
    if (this._running) {
      return;
    }
    this._running = true;
    this.consecutiveErrors = 0;
    if (this.immediate) {
      void this.executePoll();
    } else {
      this.schedule(this.intervalMs);
    }
  }

  /** Cancel future polls. An in-flight poll completes and still reports its result. */
  stop(): void {
    this._running = false;
    this.nextPollAtMs = null;
    if (this.timer !== null) {
      this.clearTimer(this.timer);
      this.timer = null;
    }
  }

  /** Stop polling and wait for an in-flight poll to settle. */
  async stopAndWait(): Promise<void> {
    this.stop();
    if (this.inFlight) {
      try {
        await this.inFlight;
      } catch {
        // executePoll never rejects, defensive only
      }
    }
  }

  /** Run one poll immediately (deduplicated against an in-flight poll). */
  pollNow(): Promise<PollOnceResult<T>> {
    return this.executePoll();
  }

  private applyJitter(delayMs: number): number {
    if (this.jitter === 0 || delayMs <= 0) {
      return delayMs;
    }
    const r = Math.min(1, Math.max(0, this.randomFn()));
    return Math.max(0, Math.round(delayMs * (1 - this.jitter * r)));
  }

  private schedule(delayMs: number): void {
    if (!this._running) {
      return;
    }
    if (this.timer !== null) {
      this.clearTimer(this.timer);
      this.timer = null;
    }
    const delay = this.applyJitter(delayMs);
    this.nextPollAtMs = Date.now() + delay;
    this.timer = this.setTimer(() => {
      this.timer = null;
      this.nextPollAtMs = null;
      void this.executePoll();
    }, delay);
  }

  private executePoll(): Promise<PollOnceResult<T>> {
    if (this.inFlight) {
      return this.inFlight;
    }
    // An explicit poll cancels the pending timer; it is re-armed on completion.
    if (this.timer !== null) {
      this.clearTimer(this.timer);
      this.timer = null;
      this.nextPollAtMs = null;
    }
    const promise = this.runPoll().finally(() => {
      if (this.inFlight === promise) {
        this.inFlight = null;
      }
    });
    this.inFlight = promise;
    return promise;
  }

  private async runPoll(): Promise<PollOnceResult<T>> {
    this.pollCount += 1;
    const pollIndex = this.pollCount;
    const context: PollContext = {
      pollCount: pollIndex,
      consecutiveErrors: this.consecutiveErrors,
    };
    const startedAt = Date.now();
    let result: T | undefined;
    let failure: Error | null = null;
    let delay: number;
    try {
      result = await this.pollFn(context);
      if (this.onResultFn) {
        await this.onResultFn(result, context);
      }
      this.successes += 1;
      this.consecutiveErrors = 0;
      if (this.countItemsFn) {
        const count = this.countItemsFn(result);
        if (Number.isFinite(count) && count > 0) {
          this.items += Math.trunc(count);
        }
      }
      delay = this.intervalMs;
      if (this.batchSize !== null && Array.isArray(result) &&
          result.length >= this.batchSize) {
        delay = 0; // drain backlog immediately
      }
    } catch (ex) {
      failure = toError(ex);
      this.errors += 1;
      this.consecutiveErrors += 1;
      this.lastError = failure.message;
      context.consecutiveErrors = this.consecutiveErrors;
      if (this.onErrorFn) {
        try {
          this.onErrorFn(failure, context);
        } catch {
          // a broken onError callback must not break scheduling
        }
      }
      const exponent = Math.min(this.consecutiveErrors - 1, 30);
      delay = Math.min(this.maxBackoffMs, this.backoffMs * (2 ** exponent));
    }
    const finishedAt = Date.now();
    this.lastPollAt = new Date(finishedAt).toISOString();
    this.lastDurationMs = Math.max(0, finishedAt - startedAt);
    if (this._running) {
      this.schedule(delay);
    }
    if (failure !== null) {
      return { ok: false, error: failure, durationMs: this.lastDurationMs };
    }
    return { ok: true, result, durationMs: this.lastDurationMs };
  }
}

/** Structural node shape: works with sync and (future) async nodes. */
export interface PollableNode {
  receiveAndProcess(options?: { limit?: number }): ProcessedMessage[] | Promise<ProcessedMessage[]>;
}

export interface NodePollerOptions extends Omit<
  PollingRunnerOptions<ProcessedMessage[]>,
  "poll" | "onResult" | "countItems" | "batchSize"
> {
  /** Message batch size passed to receiveAndProcess (default 200). */
  limit?: number;
  /** Called for every poll result, including empty batches. */
  onResult?: (results: ProcessedMessage[], context: PollContext) => void | Promise<void>;
  /** Called only for non-empty batches. */
  onBatch?: (results: ProcessedMessage[], context: PollContext) => void | Promise<void>;
  /** Re-poll immediately while a batch is full (default true). */
  drainWhenFull?: boolean;
}

/**
 * Create a PollingRunner wired to an AgentLinkNode:
 * poll = node.receiveAndProcess({limit}), stats.items counts processed messages,
 * full batches drain immediately, and aWeb/transport exceptions trigger backoff.
 */
export function createNodePoller(
  node: PollableNode,
  options: NodePollerOptions = {},
): PollingRunner<ProcessedMessage[]> {
  if (!node || typeof node.receiveAndProcess !== "function") {
    throw new Error("node must provide receiveAndProcess()");
  }
  const limit = options.limit ?? 200;
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error("limit must be a positive integer");
  }
  const onBatch = options.onBatch;
  if (onBatch !== undefined && typeof onBatch !== "function") {
    throw new Error("onBatch must be a function");
  }
  const drainWhenFull = options.drainWhenFull ?? true;
  const userOnResult = options.onResult;
  const onResult = async (results: ProcessedMessage[], context: PollContext): Promise<void> => {
    if (userOnResult) {
      await userOnResult(results, context);
    }
    if (onBatch && results.length > 0) {
      await onBatch(results, context);
    }
  };
  return new PollingRunner<ProcessedMessage[]>({
    ...options,
    poll: () => node.receiveAndProcess({ limit }),
    onResult,
    countItems: (results) => (Array.isArray(results) ? results.length : 0),
    batchSize: drainWhenFull ? limit : undefined,
  });
}
