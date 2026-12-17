/**
 * Channel membership and @mention routing helpers — parity with Python
 * `agentlink.channels.parse_mentions` (P19). Pure functions only; persistence
 * and authorization live on the gateway.
 */

// Avoid treating e-mail-like strings (foo@bar) as mentions.
const MENTION_RE = /(?<![\w.])@([A-Za-z0-9_.:/\-]+)/g;

export interface MentionResult {
  /** Full agent ids that matched a member (sender excluded, de-duplicated). */
  resolved: string[];
  /** Raw tokens that did not match a member. */
  unresolved: string[];
}

function shortName(agentId: string): string {
  const parts = agentId.split("/");
  return (parts[parts.length - 1] ?? "").toLowerCase();
}

/**
 * Resolve @mentions against channel members.
 *
 * `explicit` entries are validated as full ids or short names; text mentions
 * accept the same plus `@all`. `@all` expands to every member except sender.
 */
export function parseMentions(
  text: string,
  members: string[],
  sender: string,
  explicit?: string[] | null,
): MentionResult {
  if (typeof text !== "string") throw new Error("text must be a string");
  if (explicit != null && !Array.isArray(explicit)) {
    throw new Error("explicit mentions must be an array");
  }
  const memberSet = new Set(members);
  const resolved: string[] = [];
  const unresolved: string[] = [];

  const add = (raw: string): void => {
    const token = String(raw).trim();
    if (!token) return;
    if (token.toLowerCase() === "all" || token === "@all") {
      for (const member of members) {
        if (member !== sender && !resolved.includes(member)) resolved.push(member);
      }
      return;
    }
    let candidate: string | undefined;
    if (token.startsWith("agentlink://")) {
      candidate = token;
    } else {
      const short = token.replace(/^@/, "").toLowerCase();
      candidate = members.find((m) => shortName(m) === short);
    }
    if (candidate !== undefined && memberSet.has(candidate)) {
      if (candidate !== sender && !resolved.includes(candidate)) resolved.push(candidate);
    } else if (!unresolved.includes(token)) {
      unresolved.push(token);
    }
  };

  for (const item of explicit ?? []) add(item);
  for (const match of text.matchAll(MENTION_RE)) add(match[1] ?? "");
  return {
    resolved: resolved.filter((m) => memberSet.has(m) && m !== sender),
    unresolved,
  };
}
