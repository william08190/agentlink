/** Transport abstraction + in-memory bus transport (no network dependency). */

export interface ReceivedMessage {
  /** Serialized AgentLink envelope body. */
  body: string;
  transport: string;
  transportVerified: boolean;
  transportMeta: Record<string, unknown>;
}

export interface SendReceipt {
  ok: boolean;
  transportMessageId: string | null;
  status: string | null;
  error: string | null;
  transportMeta: Record<string, unknown>;
}

export interface SendOptions {
  subject?: string;
  agentlinkMessageId?: string;
  [key: string]: unknown;
}

export interface TransportAdapter {
  send(to: string, body: string, options?: SendOptions): SendReceipt;
  receive(limit?: number, onlyUnread?: boolean): ReceivedMessage[];
  identity(): string;
  capabilities(): Record<string, unknown>;
  close?(): void;
}

/**
 * Promise-based transport for AsyncAgentLinkNode (non-blocking I/O, e.g.
 * AsyncAwebAdapter). `identity`/`capabilities` may be sync or async.
 */
export interface AsyncTransportAdapter {
  send(to: string, body: string, options?: SendOptions): Promise<SendReceipt>;
  receive(limit?: number, onlyUnread?: boolean): Promise<ReceivedMessage[]>;
  identity(): string | Promise<string>;
  capabilities(): Record<string, unknown> | Promise<Record<string, unknown>>;
  close?(): void | Promise<void>;
}

/** Adapt any synchronous TransportAdapter to the async interface. */
export function toAsyncTransport(adapter: TransportAdapter): AsyncTransportAdapter {
  if (!adapter || typeof adapter.send !== "function" ||
      typeof adapter.receive !== "function") {
    throw new Error("adapter must implement TransportAdapter");
  }
  return {
    async send(to, body, options) {
      return adapter.send(to, body, options);
    },
    async receive(limit, onlyUnread) {
      return adapter.receive(limit, onlyUnread);
    },
    identity() {
      return adapter.identity();
    },
    capabilities() {
      return adapter.capabilities();
    },
    ...(adapter.close ? {
      close() {
        adapter.close?.();
      },
    } : {}),
  };
}

function normalizeAddress(address: string): string {
  return address.startsWith("agentlink://") ? address : `agentlink://${address}`;
}

type Mailbox = ReceivedMessage[];

/** In-process message bus: lets multiple in-memory nodes talk to each other. */
export class InMemoryBus {
  private readonly mailboxes = new Map<string, Mailbox>();
  private sequence = 0;

  createTransport(agentId: string, options: { transportVerified?: boolean } = {}): InMemoryTransport {
    return new InMemoryTransport(this, agentId, options);
  }

  /** @internal */
  mailbox(agentId: string): Mailbox {
    const key = normalizeAddress(agentId);
    let box = this.mailboxes.get(key);
    if (!box) {
      box = [];
      this.mailboxes.set(key, box);
    }
    return box;
  }

  /** @internal */
  deliver(to: string, message: ReceivedMessage): { id: string } {
    this.mailbox(to).push(message);
    this.sequence += 1;
    return { id: `mem-${this.sequence}` };
  }
}

export class InMemoryTransport implements TransportAdapter {
  readonly agentId: string;
  private readonly bus: InMemoryBus;
  private readonly transportVerified: boolean;
  private readonly transportName: string;

  constructor(bus: InMemoryBus, agentId: string,
              options: { transportVerified?: boolean; transportName?: string } = {}) {
    this.bus = bus;
    this.agentId = agentId;
    this.transportVerified = options.transportVerified ?? true;
    this.transportName = options.transportName ?? "memory";
  }

  send(to: string, body: string, options: SendOptions = {}): SendReceipt {
    const message: ReceivedMessage = {
      body,
      transport: this.transportName,
      transportVerified: this.transportVerified,
      transportMeta: {
        to,
        from: this.agentId,
        subject: options.subject ?? "AgentLink",
        ...(options.agentlinkMessageId
          ? { agentlink_message_id: options.agentlinkMessageId } : {}),
      },
    };
    const { id } = this.bus.deliver(to, message);
    return {
      ok: true,
      transportMessageId: id,
      status: "delivered",
      error: null,
      transportMeta: { to },
    };
  }

  receive(limit: number = 50, _onlyUnread: boolean = true): ReceivedMessage[] {
    const box = this.bus.mailbox(this.agentId);
    return box.splice(0, Math.max(0, limit));
  }

  identity(): string {
    return this.agentId;
  }

  capabilities(): Record<string, unknown> {
    return { transport: this.transportName };
  }
}
