/** Polling scheduler tests (src/poller.ts) with an injected deterministic scheduler. */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  PollingRunner, createNodePoller, type PollContext,
} from "../src/index.js";
import type { ProcessedMessage } from "../src/index.js";

interface TimerTask {
  id: number;
  fn: () => void;
  at: number;
}

class FakeScheduler {
  now = 0;
  nextId = 0;
  tasks: TimerTask[] = [];
  scheduledDelays: number[] = [];

  setTimeout = (fn: () => void, ms: number): unknown => {
    const id = ++this.nextId;
    this.tasks.push({ id, fn, at: this.now + ms });
    this.scheduledDelays.push(ms);
    return id;
  };

  clearTimeout = (handle: unknown): void => {
    this.tasks = this.tasks.filter((task) => task.id !== handle);
  };

  pendingCount(): number {
    return this.tasks.length;
  }

  async advance(ms: number): Promise<void> {
    const target = this.now + ms;
    for (;;) {
      const due = this.tasks.filter((task) => task.at <= target)
        .sort((a, b) => a.at - b.at || a.id - b.id)[0];
      if (!due) {
        break;
      }
      this.tasks = this.tasks.filter((task) => task.id !== due.id);
      this.now = due.at;
      due.fn();
      await flushMicrotasks();
    }
    this.now = target;
    await flushMicrotasks();
  }
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 8; i += 1) {
    await Promise.resolve();
  }
  await new Promise<void>((resolve) => setImmediate(resolve));
}

test("PollingRunner polls on the interval, tracks stats and stops cleanly", async () => {
  const sched = new FakeScheduler();
  const polls: number[] = [];
  const results: number[] = [];
  const runner = new PollingRunner<number>({
    poll: ({ pollCount }) => {
      polls.push(pollCount);
      return pollCount * 10;
    },
    onResult: (value) => { results.push(value); },
    intervalMs: 1000,
    countItems: (value) => value / 10,
    setTimeout: sched.setTimeout,
    clearTimeout: sched.clearTimeout,
  });
  assert.equal(runner.running, false);
  assert.equal(sched.pendingCount(), 0);

  runner.start();
  runner.start(); // idempotent
  await flushMicrotasks();
  assert.equal(runner.running, true);
  assert.deepEqual(polls, [1]);
  assert.deepEqual(results, [10]);
  assert.equal(sched.pendingCount(), 1);
  assert.deepEqual(sched.scheduledDelays, [1000]);

  let status = runner.status();
  assert.equal(status.running, true);
  assert.equal(status.inFlight, false);
  assert.equal(status.polls, 1);
  assert.equal(status.successes, 1);
  assert.equal(status.errors, 0);
  assert.equal(status.consecutiveErrors, 0);
  assert.equal(status.items, 1);
  assert.ok(status.lastPollAt);
  assert.equal(typeof status.lastDurationMs, "number");
  assert.ok(status.nextPollAt);

  await sched.advance(999);
  assert.deepEqual(polls, [1]);
  await sched.advance(1);
  assert.deepEqual(polls, [1, 2]);
  assert.deepEqual(results, [10, 20]);
  status = runner.status();
  assert.equal(status.items, 3);

  runner.stop();
  assert.equal(runner.running, false);
  assert.equal(sched.pendingCount(), 0);
  assert.equal(runner.status().nextPollAt, null);
  await sched.advance(5000);
  assert.deepEqual(polls, [1, 2]);
  assert.equal(runner.status().polls, 2);
});

test("PollingRunner backs off exponentially on errors and resets after success", async () => {
  const sched = new FakeScheduler();
  let outcome = 0;
  const errors: Array<{ message: string; pollCount: number; consecutive: number }> = [];
  const runner = new PollingRunner<string>({
    poll: () => {
      outcome += 1;
      if (outcome <= 3) {
        throw new Error(`boom-${outcome}`);
      }
      return "ok";
    },
    onError: (error: Error, ctx: PollContext) => {
      errors.push({
        message: error.message, pollCount: ctx.pollCount,
        consecutive: ctx.consecutiveErrors,
      });
    },
    intervalMs: 100,
    backoffMs: 100,
    maxBackoffMs: 250,
    setTimeout: sched.setTimeout,
    clearTimeout: sched.clearTimeout,
  });

  runner.start();
  await flushMicrotasks(); // poll 1 fails -> backoff 100
  assert.equal(runner.status().errors, 1);
  assert.equal(runner.status().consecutiveErrors, 1);
  assert.equal(runner.status().lastError, "boom-1");
  assert.equal(sched.scheduledDelays.at(-1), 100);

  await sched.advance(100); // poll 2 fails -> backoff 200
  assert.equal(runner.status().errors, 2);
  assert.equal(runner.status().lastError, "boom-2");
  assert.equal(sched.scheduledDelays.at(-1), 200);

  await sched.advance(200); // poll 3 fails -> min(250, 400) = 250
  assert.equal(runner.status().errors, 3);
  assert.equal(sched.scheduledDelays.at(-1), 250);

  await sched.advance(250); // poll 4 succeeds -> resets to interval
  assert.equal(runner.status().successes, 1);
  assert.equal(runner.status().consecutiveErrors, 0);
  assert.equal(runner.status().polls, 4);
  assert.equal(sched.scheduledDelays.at(-1), 100);
  assert.deepEqual(sched.scheduledDelays, [100, 200, 250, 100]);
  assert.deepEqual(errors, [
    { message: "boom-1", pollCount: 1, consecutive: 1 },
    { message: "boom-2", pollCount: 2, consecutive: 2 },
    { message: "boom-3", pollCount: 3, consecutive: 3 },
  ]);

  runner.stop();
  assert.equal(sched.pendingCount(), 0);
});

test("PollingRunner deduplicates overlapping polls and drains in-flight work on stop", async () => {
  const sched = new FakeScheduler();
  const resolvers: Array<(value: string) => void> = [];
  let calls = 0;
  const runner = new PollingRunner<string>({
    poll: () => {
      calls += 1;
      return new Promise<string>((resolve) => { resolvers.push(resolve); });
    },
    intervalMs: 50,
    setTimeout: sched.setTimeout,
    clearTimeout: sched.clearTimeout,
  });

  runner.start();
  await flushMicrotasks();
  assert.equal(calls, 1);
  assert.equal(runner.status().inFlight, true);
  const first = runner.pollNow();
  const second = runner.pollNow();
  assert.equal(calls, 1); // overlapping calls share the in-flight poll
  resolvers[0]("done");
  const [r1, r2] = await Promise.all([first, second]);
  assert.equal(r1.ok, true);
  assert.equal(r1.result, "done");
  assert.equal(r2.ok, true);
  assert.equal(r2.result, "done");
  await flushMicrotasks();
  assert.equal(runner.status().polls, 1);
  assert.equal(sched.pendingCount(), 1);

  // next poll hangs; stopAndWait waits for it to settle and schedules nothing
  await sched.advance(50);
  assert.equal(calls, 2);
  let settled = false;
  const stopPromise = runner.stopAndWait().then(() => { settled = true; });
  await flushMicrotasks();
  assert.equal(settled, false);
  assert.equal(runner.running, false);
  resolvers[1]("late");
  await stopPromise;
  assert.equal(settled, true);
  assert.equal(sched.pendingCount(), 0);
  assert.equal(runner.status().running, false);
  assert.equal(runner.status().polls, 2);
  assert.equal(runner.status().successes, 2);
  assert.equal(runner.status().nextPollAt, null);

  // pollNow while stopped runs a single poll and schedules nothing
  const manualPromise = runner.pollNow();
  await flushMicrotasks();
  assert.equal(calls, 3);
  resolvers[2]("manual");
  const manual = await manualPromise;
  assert.equal(manual.ok, true);
  assert.equal(manual.result, "manual");
  assert.equal(sched.pendingCount(), 0);
  assert.equal(runner.status().polls, 3);
});

function fakeMessage(id: string): ProcessedMessage {
  return {
    message: { transportMeta: { id } },
    verdict: { ok: true },
  } as unknown as ProcessedMessage;
}

test("createNodePoller drains full batches and emits onBatch only for non-empty results", async () => {
  const sched = new FakeScheduler();
  const a = fakeMessage("a");
  const b = fakeMessage("b");
  const c = fakeMessage("c");
  const batches: ProcessedMessage[][] = [[a, b], [c], []];
  const limits: Array<number | undefined> = [];
  const fakeNode = {
    receiveAndProcess: (options?: { limit?: number }): ProcessedMessage[] => {
      limits.push(options?.limit);
      return batches.shift() ?? [];
    },
  };
  const seen: ProcessedMessage[][] = [];
  const all: ProcessedMessage[][] = [];
  const poller = createNodePoller(fakeNode, {
    limit: 2,
    intervalMs: 500,
    onBatch: (batch) => { seen.push(batch); },
    onResult: (batch) => { all.push(batch); },
    setTimeout: sched.setTimeout,
    clearTimeout: sched.clearTimeout,
  });

  poller.start();
  await flushMicrotasks();
  assert.deepEqual(limits, [2]);
  assert.equal(seen.length, 1);
  assert.equal(all.length, 1);
  assert.equal(sched.scheduledDelays[0], 0); // full batch -> immediate follow-up

  await sched.advance(0);
  assert.deepEqual(limits, [2, 2]);
  assert.equal(seen.length, 2);
  assert.equal(sched.scheduledDelays[1], 500); // 1 item < limit -> normal interval

  await sched.advance(500);
  assert.deepEqual(limits, [2, 2, 2]);
  assert.equal(all.length, 3);
  assert.equal(seen.length, 2); // empty batch does not invoke onBatch
  assert.equal(poller.status().items, 3);
  assert.equal(poller.status().polls, 3);
  assert.equal(poller.status().successes, 3);
  poller.stop();
  await flushMicrotasks();
  assert.equal(sched.pendingCount(), 0);

  // drainWhenFull: false keeps the configured interval even for full batches
  const sched2 = new FakeScheduler();
  const fullThenEmpty: ProcessedMessage[][] = [[a, b], []];
  const noDrain = createNodePoller({
    receiveAndProcess: () => fullThenEmpty.shift() ?? [],
  }, {
    limit: 2,
    intervalMs: 300,
    drainWhenFull: false,
    setTimeout: sched2.setTimeout,
    clearTimeout: sched2.clearTimeout,
  });
  noDrain.start();
  await flushMicrotasks();
  assert.equal(sched2.scheduledDelays[0], 300);
  noDrain.stop();
});

test("PollingRunner validates options, applies jitter and treats onResult failures as errors", async () => {
  assert.throws(() => new PollingRunner({} as never), /poll must be a function/);
  assert.throws(() => new PollingRunner({ poll: () => 1, intervalMs: 0 }), /intervalMs/);
  assert.throws(() => new PollingRunner({ poll: () => 1, intervalMs: 10, backoffMs: -1 }),
    /backoffMs/);
  assert.throws(() => new PollingRunner({
    poll: () => 1, intervalMs: 10, backoffMs: 20, maxBackoffMs: 10,
  }), /maxBackoffMs/);
  assert.throws(() => new PollingRunner({ poll: () => 1, jitter: 1 }), /jitter/);
  assert.throws(() => new PollingRunner({ poll: () => 1, batchSize: 0 }), /batchSize/);
  assert.throws(() => new PollingRunner({
    poll: () => 1, onResult: "nope" as never,
  }), /onResult must be a function/);
  assert.throws(() => createNodePoller(null as never), /receiveAndProcess/);
  assert.throws(() => createNodePoller({ receiveAndProcess: () => [] }, { limit: 0 }), /limit/);

  const sched = new FakeScheduler();
  let failCallback = true;
  let attempts = 0;
  const runner = new PollingRunner<number>({
    poll: () => {
      attempts += 1;
      return attempts;
    },
    onResult: () => {
      if (failCallback) {
        failCallback = false;
        throw new Error("callback failed");
      }
    },
    intervalMs: 100,
    backoffMs: 100,
    jitter: 0.2,
    random: () => 0.5, // 100 * (1 - 0.2 * 0.5) = 90
    setTimeout: sched.setTimeout,
    clearTimeout: sched.clearTimeout,
  });

  runner.start();
  await flushMicrotasks();
  assert.equal(runner.status().errors, 1);
  assert.equal(runner.status().lastError, "callback failed");
  assert.equal(sched.scheduledDelays[0], 90);

  await sched.advance(90);
  assert.equal(runner.status().successes, 1);
  assert.equal(runner.status().consecutiveErrors, 0);
  assert.equal(runner.status().polls, 2);
  assert.equal(sched.scheduledDelays[1], 90);
  runner.stop();
});
