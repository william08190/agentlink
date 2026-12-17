/** Policy engine tests mirroring tests/test_policy.py. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  PolicyEngine, PolicyStore, defaultPolicy, shortName, validatePolicy,
} from "../src/index.js";
import type { PolicyDocument } from "../src/index.js";

function policyData(overrides: Partial<PolicyDocument> = {}): PolicyDocument {
  return {
    version: 1,
    roles: { alice: "owner", bob: "member", eve: "guest" },
    send: {
      default: "member",
      rules: [
        { from: "guest", to: "*", allow: false, reason: "guests cannot initiate" },
      ],
    },
    actions: {
      default: "deny",
      rules: [
        { role: "member", action: "request_approval", risk_max: "low", allow: true },
        { role: "admin", action: "*", risk_max: "medium", allow: true },
        { role: "admin", action: "*", approve: true, risk_max: "medium" },
        { role: "owner", action: "*", risk_max: "high", allow: true },
        { role: "owner", action: "*", approve: true, risk_max: "high" },
      ],
    },
    ...overrides,
  };
}

function storeWith(data: PolicyDocument): PolicyStore {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-policy-"));
  const path = join(dir, "policy.json");
  writeFileSync(path, JSON.stringify(data), "utf8");
  return new PolicyStore(path);
}

test("default policy bootstrap and short names", () => {
  const store = new PolicyStore();
  const engine = new PolicyEngine(store);
  assert.equal(shortName("agentlink://local/alice"), "alice");
  assert.equal(shortName("bob"), "bob");
  assert.equal(store.data().version, 1);
  // with an empty roles map everyone falls back to send.default (member)
  assert.equal(engine.roleOf("alice"), "member");
  assert.equal(engine.canSend("bob", "alice").allow, true);
  assert.equal(engine.canExecute("alice", "request_approval", "x", "low").allow, true);
  assert.equal(engine.canExecute("alice", "join_group", "g", "high").allow, false);
  assert.equal(engine.canApprove("alice", "high").allow, false);
});

test("role resolution full id, short name and default", () => {
  const engine = new PolicyEngine(storeWith(policyData()));
  assert.equal(engine.roleOf("agentlink://local/alice"), "owner");
  assert.equal(engine.roleOf("bob"), "member");
  assert.equal(engine.roleOf("unknown-agent"), "member");
});

test("send permission member allowed, guest denied", () => {
  const engine = new PolicyEngine(storeWith(policyData()));
  assert.equal(engine.canSend("agentlink://local/bob", "agentlink://local/alice").allow, true);
  const denied = engine.canSend("agentlink://local/eve", "agentlink://local/bob");
  assert.equal(denied.allow, false);
  assert.match(denied.reason, /guest/);
});

test("action permission ladder by role", () => {
  const engine = new PolicyEngine(storeWith(policyData()));
  assert.equal(engine.canExecute("bob", "request_approval", "shell.exec", "low").allow, true);
  assert.equal(engine.canExecute("bob", "join_group", "group:x", "high").allow, false);
  assert.equal(engine.canExecute("alice", "join_group", "group:x", "high").allow, true);
  assert.equal(engine.canExecute("nobody", "join_group", "group:x", "low").allow, false);
});

test("approval authority by risk", () => {
  const engine = new PolicyEngine(storeWith(policyData()));
  assert.equal(engine.canApprove("alice", "high").allow, true);
  assert.equal(engine.canApprove("bob", "low").allow, false);
  const data = policyData();
  data.roles = { alice: "owner", adm: "admin", eve: "guest" };
  const engine2 = new PolicyEngine(storeWith(data));
  assert.equal(engine2.canApprove("adm", "medium").allow, true);
  assert.equal(engine2.canApprove("adm", "high").allow, false);
});

test("policy validation rejects malformed documents", () => {
  assert.doesNotThrow(() => validatePolicy(defaultPolicy()));
  assert.doesNotThrow(() => validatePolicy(policyData()));
  assert.throws(() => validatePolicy(null));
  assert.throws(() => validatePolicy({ version: 2 }));
  assert.throws(() => validatePolicy({
    version: 1, roles: { a: "wizard" },
    send: { default: "member", rules: [] }, actions: { default: "deny", rules: [] },
  }), /invalid role/);
  assert.throws(() => validatePolicy({
    version: 1, roles: {},
    send: { default: "member", rules: [] }, actions: { default: "maybe", rules: [] },
  }), /actions.default/);
  assert.throws(() => new PolicyStore("/nonexistent/policy.json"), /not found/);
  const dir = mkdtempSync(join(tmpdir(), "agentlink-policy-bad-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, JSON.stringify({ version: 2 }), "utf8");
  assert.throws(() => new PolicyStore(bad));
});
