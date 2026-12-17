/** @mention parsing parity with Python `agentlink.channels.parse_mentions`. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseMentions } from "../src/index.js";

const ALICE = "agentlink://local/alice";
const BOB = "agentlink://local/bob";
const CAROL = "agentlink://local/carol";
const MEMBERS = [ALICE, BOB, CAROL];

test("parseMentions resolves short names, full ids, @all and explicit entries", () => {
  const r = parseMentions("hi @bob and @carol", MEMBERS, ALICE);
  assert.deepEqual(r.resolved, [BOB, CAROL]);
  assert.deepEqual(r.unresolved, []);

  const full = parseMentions(`ping @${ALICE} and @agentlink://local/bob`, MEMBERS, CAROL);
  assert.deepEqual(full.resolved, [ALICE, BOB]);

  const all = parseMentions("everyone @all", MEMBERS, ALICE);
  assert.deepEqual(all.resolved, [BOB, CAROL]);

  const explicit = parseMentions("hello", MEMBERS, ALICE, ["bob", BOB]);
  assert.deepEqual(explicit.resolved, [BOB]);
});

test("parseMentions ignores email-like tokens, sender, dupes and records unresolved", () => {
  const r = parseMentions("@alice @bob @bob mail me@bob.com @nobody", MEMBERS, ALICE);
  assert.deepEqual(r.resolved, [BOB]);
  assert.deepEqual(r.unresolved, ["nobody"]);

  const none = parseMentions("no mentions here", MEMBERS, ALICE);
  assert.deepEqual(none.resolved, []);
  assert.deepEqual(none.unresolved, []);
});

test("parseMentions validates arguments", () => {
  assert.throws(() => parseMentions(123 as unknown as string, MEMBERS, ALICE));
  assert.throws(() => parseMentions("hi", MEMBERS, ALICE, "bob" as unknown as string[]));
});
