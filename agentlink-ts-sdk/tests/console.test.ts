/** TypeScript console tests: state assembly, HTML/status rendering, auth, CSRF, audit, HTTP. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  IdentityRegistry, IdentityStore, KeyStore, b64encode, buildDidBinding,
  defaultPolicy, didKeyOfKeystore,
} from "../src/index.js";
import {
  AuditLog, SessionManager, addUser, createConsoleServer, hashPassword,
  loadConsoleState, loadUsers, renderConsoleHtml, renderReportHtml,
  renderStatus, safeLogText, savePolicy, validateConsolePolicy,
  verifyPassword, type ConsoleUser,
} from "../src/console.js";
import type { ConsoleServerOptions } from "../src/console.js";

const ALICE = "agentlink://console.example/alice";
const BOB = "agentlink://console.example/bob";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "agentlink-console-"));
}

function makeFixture(dir: string) {
  const aliceKs = KeyStore.generate(ALICE);
  const bobKs = KeyStore.generate(BOB);
  const didKs = KeyStore.generate("did:key:console-test");
  const did = didKeyOfKeystore(didKs);
  const binding = buildDidBinding(ALICE, 0, b64encode(aliceKs.ed25519Public), didKs);
  const identityPath = join(dir, "identity.json");
  const aliceStore = IdentityStore.create(ALICE, aliceKs, [
    { transport: "aweb", address: "a/alice", host_id: "ws-1", did },
  ], { path: identityPath, didBinding: binding });
  const keystorePath = join(dir, "keystore.json");
  aliceKs.save(keystorePath);
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(defaultPolicy(), null, 2) + "\n", "utf8");
  const registryPath = join(dir, "registry.json");
  const registry = new IdentityRegistry(registryPath);
  assert.equal(registry.publish(aliceStore.exportChain()).ok, true);
  const bobStore = IdentityStore.create(BOB, bobKs, [
    { transport: "aweb", address: "a/bob", host_id: "ws-2" },
  ]);
  assert.equal(registry.publish(bobStore.exportChain()).ok, true);
  registry.save();
  return { aliceKs, bobKs, did, identityPath, keystorePath, policyPath, registryPath };
}

test("loadConsoleState assembles identity, policy, keystore and registry", () => {
  const dir = tmp();
  const fixture = makeFixture(dir);
  const state = loadConsoleState({
    identityPath: fixture.identityPath,
    keystorePath: fixture.keystorePath,
    policyPath: fixture.policyPath,
    registryPath: fixture.registryPath,
  });
  assert.deepEqual(state.warnings, []);
  assert.equal(state.identity.agent_id, ALICE);
  assert.equal(state.identity.epoch, 0);
  assert.equal(state.identity.chain_length, 1);
  assert.equal(state.identity.verification.ok, true);
  assert.equal(state.identity.verification.status, "valid");
  assert.equal(state.identity.keys.signing.kid, fixture.aliceKs.kid);
  assert.match(state.identity.keys.signing.fingerprint,
    /^SHA256:[0-9A-F]{4}(:[0-9A-F]{4}){5}$/);
  assert.equal(state.identity.did_binding.present, true);
  assert.equal(state.identity.did_binding.valid, true);
  assert.equal(state.identity.did_binding.did, fixture.did);
  assert.deepEqual(state.identity.history[0].hosts, ["ws-1"]);
  assert.equal(state.identity.migrations.length, 0);

  assert.equal(state.policy.valid, true);
  assert.equal(state.policy.data.version, 1);
  assert.equal(state.keystore.agent_id, ALICE);
  assert.equal(state.keystore.kid, fixture.aliceKs.kid);
  assert.equal(state.keystore.private_key_present, true);
  assert.match(state.keystore.ed25519_fingerprint, /^SHA256:/);
  assert.equal(state.registry.count, 2);
  assert.equal(state.registry.agents[ALICE].ok, true);
  assert.deepEqual(state.registry.agents[ALICE].hosts, ["ws-1"]);
  assert.equal(state.registry.agents[BOB].epoch, 0);

  const status = renderStatus(state);
  assert.match(status, /^== AgentLink Console ==/);
  assert.match(status, new RegExp(`Identity: ${ALICE.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  assert.match(status, /epoch=0 docs=1 verification=valid/);
  assert.match(status, /did_binding did=did:key:/);
  assert.match(status, /Policy: .* valid=true/);
  assert.match(status, /send\.default=member rules=1/);
  assert.match(status, /Keystore: .* kid=al-key-/);
  assert.match(status, /private key held locally: true/);
  assert.match(status, /Registry: 2 agent chain\(s\)/);

  const html = renderReportHtml(state);
  assert.ok(html.startsWith("<!doctype html>"));
  assert.ok(html.includes("Identity chain"));
  assert.ok(html.includes("Published identity registry"));
  assert.ok(html.includes("SHA256:"));
  assert.ok(html.includes(fixture.did));
  assert.ok(html.includes("(public fingerprints only)"));
});

test("renderers escape untrusted values and console HTML adapts to role", () => {
  const dir = tmp();
  const fixture = makeFixture(dir);
  const policy = defaultPolicy();
  policy.send.rules.push({
    from: "*", to: "*", allow: false,
    reason: '<script>alert("x")</script>',
  } as never);
  writeFileSync(fixture.policyPath, JSON.stringify(policy, null, 2), "utf8");
  const state = loadConsoleState({ policyPath: fixture.policyPath });

  const html = renderReportHtml(state);
  assert.equal(html.includes('<script>alert("x")</script>'), false);
  assert.ok(html.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));

  const viewer = renderConsoleHtml(state, {
    user: { username: "<b>eve</b>", role: "viewer" },
    csrfToken: 'tok"en',
  });
  assert.ok(viewer.includes("Read-only: policy editing requires the admin role."));
  assert.ok(viewer.includes('content="tok&quot;en"'));
  assert.equal(viewer.includes("<b>eve</b>"), false);
  assert.ok(viewer.includes("&lt;b&gt;eve&lt;/b&gt;"));
  assert.equal(viewer.includes("Validate &amp; save"), false);
  assert.ok(viewer.includes('id="policy-json" spellcheck="false" disabled'));
  assert.equal(viewer.includes('href="/audit"'), false);

  const admin = renderConsoleHtml(state, {
    user: { username: "alice", role: "admin" },
    csrfToken: "csrf123",
  });
  assert.ok(admin.includes("Signed in as"));
  assert.ok(admin.includes("Validate &amp; save"));
  assert.ok(admin.includes('href="/audit"'));
  assert.ok(admin.includes('content="csrf123"'));
  assert.equal(admin.includes("disabled"), false);

  // open mode (user = null) renders as admin without topbar
  const open = renderConsoleHtml(state, { user: null, csrfToken: "" });
  assert.ok(open.includes("Validate &amp; save"));
  assert.equal(open.includes("Signed in as"), false);
});

test("loadConsoleState reports invalid policy, missing identity and warnings", () => {
  const dir = tmp();
  const badPolicy = join(dir, "bad-policy.json");
  writeFileSync(badPolicy, "{ not json", "utf8");
  const state = loadConsoleState({
    policyPath: badPolicy,
    identityPath: join(dir, "missing.json"),
  });
  assert.equal(state.identity, null);
  assert.equal(state.policy.valid, false);
  assert.ok(state.policy.error.length > 0);
  assert.equal(state.policy.data, null);
  const status = renderStatus(state);
  assert.ok(status.includes("Identity: (no identity store provided)"));
  assert.ok(status.includes("valid=false error="));

  // default policy when no file configured
  const defaults = loadConsoleState({});
  assert.equal(defaults.policy.valid, true);
  assert.equal(defaults.policy.is_default, true);
  assert.equal(defaults.policy.data.version, 1);

  // malformed identity file becomes a warning, not a throw
  const badIdentity = join(dir, "bad-identity.json");
  writeFileSync(badIdentity, "{\"agent_id\": 1, \"docs\": []}", "utf8");
  const warned = loadConsoleState({ identityPath: badIdentity });
  assert.ok(warned.warnings.some((w: string) => w.startsWith("identity:")));
});

test("savePolicy validates, keeps a .bak backup and rejects invalid policies", () => {
  const dir = tmp();
  const path = join(dir, "policy.json");
  const initial = defaultPolicy();
  writeFileSync(path, JSON.stringify(initial, null, 2) + "\n", "utf8");

  assert.deepEqual(validateConsolePolicy(initial), [true, ""]);
  const invalid = { ...initial, roles: { alice: "superuser" } };
  const [valid, err] = validateConsolePolicy(invalid);
  assert.equal(valid, false);
  assert.match(err, /invalid role/);

  const next = defaultPolicy();
  next.roles = { [ALICE]: "owner" };
  assert.deepEqual(savePolicy(path, next), [true, ""]);
  assert.equal(JSON.parse(readFileSync(path, "utf8")).roles[ALICE], "owner");
  assert.equal(readFileSync(path + ".bak", "utf8"), JSON.stringify(initial, null, 2) + "\n");
  assert.equal(existsSync(path + ".tmp"), false);

  const before = readFileSync(path, "utf8");
  const [okInvalid, errInvalid] = savePolicy(path, invalid);
  assert.equal(okInvalid, false);
  assert.match(errInvalid, /invalid role/);
  assert.equal(readFileSync(path, "utf8"), before); // untouched on rejection
});

test("password hashing, users file management and validation", () => {
  const hash = hashPassword("correct horse", { iterations: 10_000 });
  assert.match(hash, /^pbkdf2_sha256\$10000\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/);
  assert.equal(verifyPassword("correct horse", hash), true);
  assert.equal(verifyPassword("wrong horse", hash), false);
  assert.equal(verifyPassword("correct horse", "not-a-hash"), false);
  assert.equal(verifyPassword("correct horse", "pbkdf2_sha256$1000$AAAA$AAAA"), false);
  assert.throws(() => hashPassword(""), /non-empty/);
  assert.throws(() => hashPassword("x", { iterations: 1000 }), /out of range/);
  assert.match(hashPassword("x"), /^pbkdf2_sha256\$200000\$/);

  const dir = tmp();
  const usersPath = join(dir, "nested", "users.json");
  addUser(usersPath, "alice", "alicepass1", "admin", { iterations: 10_000 });
  assert.equal(statSync(usersPath).mode & 0o777, 0o600);
  let users = loadUsers(usersPath);
  assert.equal(users.alice.role, "admin");
  assert.equal(verifyPassword("alicepass1", users.alice.password_hash), true);

  addUser(usersPath, "bob", "bobpass12", "viewer", { iterations: 10_000 });
  addUser(usersPath, "alice", "newalicepw", "viewer", { iterations: 10_000 });
  users = loadUsers(usersPath);
  assert.equal(Object.keys(users).sort().join(","), "alice,bob");
  assert.equal(users.alice.role, "viewer");
  assert.equal(verifyPassword("newalicepw", users.alice.password_hash), true);

  assert.throws(() => addUser(usersPath, "bad name", "password1", "viewer"),
    /username must match/);
  assert.throws(() => addUser(usersPath, "carol", "short", "viewer"),
    /at least 8 characters/);
  assert.throws(() => addUser(usersPath, "carol", "password1", "root" as never),
    /role must be one of/);

  const badVersion = join(dir, "bad-version.json");
  writeFileSync(badVersion, JSON.stringify({ version: 2, users: {} }), "utf8");
  assert.throws(() => loadUsers(badVersion), /version=1/);
  const emptyUsers = join(dir, "empty-users.json");
  writeFileSync(emptyUsers, JSON.stringify({ version: 1, users: {} }), "utf8");
  assert.throws(() => loadUsers(emptyUsers), /non-empty/);
  const badRole = join(dir, "bad-role.json");
  writeFileSync(badRole, JSON.stringify({
    version: 1, users: { alice: { role: "root", password_hash: hash } },
  }), "utf8");
  assert.throws(() => loadUsers(badRole), /role must be one of/);
  const badHash = join(dir, "bad-hash.json");
  writeFileSync(badHash, JSON.stringify({
    version: 1, users: { alice: { role: "admin", password_hash: "plain" } },
  }), "utf8");
  assert.throws(() => loadUsers(badHash), /invalid password_hash/);
});

test("SessionManager issues, expires and revokes sessions", () => {
  const users: Record<string, ConsoleUser> = {
    alice: {
      role: "admin",
      password_hash: hashPassword("pw123456", { iterations: 10_000 }),
    },
  };
  let now = 1000;
  const manager = new SessionManager(users, { ttl: 100, clock: () => now });
  assert.equal(manager.login("alice", "wrong"), null);
  assert.equal(manager.login("nobody", "pw123456"), null);

  const token = manager.login("alice", "pw123456");
  assert.ok(token);
  assert.ok(token.length >= 40);
  const session = manager.get(token);
  assert.ok(session);
  assert.equal(session.username, "alice");
  assert.equal(session.role, "admin");
  assert.ok(session.csrf.length >= 40);
  assert.equal(manager.get(token)?.csrf, session.csrf);

  now = 1099;
  assert.ok(manager.get(token));
  now = 1100;
  assert.equal(manager.get(token), null);

  const token2 = manager.login("alice", "pw123456");
  assert.ok(token2);
  manager.logout(token2);
  assert.equal(manager.get(token2), null);
  assert.equal(manager.get(""), null);
  assert.equal(manager.get(null), null);
  assert.throws(() => new SessionManager(users, { ttl: 0 }), /ttl must be positive/);
});

test("AuditLog appends JSONL with mode 0600 and reads newest first", () => {
  const dir = tmp();
  const path = join(dir, "audit.jsonl");
  const log = new AuditLog(path);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  log.record("alice", "admin", "login", "success", "ok",
    { ip: "127.0.0.1", skipped: undefined });
  log.record("bob", "viewer", "access.denied", "denied", "GET /audit");
  const newest = log.read(1);
  assert.equal(newest.length, 1);
  assert.equal(newest[0].actor, "bob");
  const all = log.read(100);
  assert.equal(all.length, 2);
  assert.equal(all[0].action, "access.denied");
  assert.equal(all[1].ip, "127.0.0.1");
  assert.equal("skipped" in all[1], false);
  assert.equal(typeof all[0].ts, "string");

  // malformed lines are ignored
  writeFileSync(path, "not json\n" + JSON.stringify({ actor: "x" }) + "\n", "utf8");
  const parsed = new AuditLog(path).read(10);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].actor, "x");

  const memory = new AuditLog(null);
  assert.equal(memory.record("a", "admin", "x"), null);
  assert.deepEqual(memory.read(), []);

  assert.equal(safeLogText("a\nb\tc\u0000d"), "abcd");
  assert.equal(safeLogText("x".repeat(100)).length, 64);
});

async function withServer(options: ConsoleServerOptions,
                           fn: (base: string) => Promise<void>): Promise<void> {
  const server = createConsoleServer(options);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = address && typeof address === "object" ? address.port : 0;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

interface HttpResult {
  status: number;
  headers: Headers;
  text: string;
  json: any;
}

async function request(base: string, method: string, path: string,
                        options: { headers?: Record<string, string>; body?: string } = {}): Promise<HttpResult> {
  const res = await fetch(base + path, {
    method, headers: options.headers, body: options.body, redirect: "manual",
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-JSON response
  }
  return { status: res.status, headers: res.headers, text, json };
}

test("HTTP console open mode: views, verify, policy save and audit", async () => {
  const dir = tmp();
  const fixture = makeFixture(dir);
  const auditPath = join(dir, "console-audit.jsonl");
  await withServer({
    ...fixture,
    identityPath: fixture.identityPath,
    keystorePath: fixture.keystorePath,
    policyPath: fixture.policyPath,
    registryPath: fixture.registryPath,
    auditLog: auditPath,
  }, async (base) => {
    const home = await request(base, "GET", "/");
    assert.equal(home.status, 200);
    assert.equal(home.headers.get("x-content-type-options"), "nosniff");
    assert.equal(home.headers.get("x-frame-options"), "DENY");
    assert.equal(home.headers.get("referrer-policy"), "no-referrer");
    assert.equal(home.headers.get("cache-control"), "no-store");
    assert.ok(home.text.includes("Validate &amp; save"));

    const me = await request(base, "GET", "/api/me");
    assert.equal(me.status, 200);
    assert.deepEqual(me.json, {
      ok: true, username: "local", role: "admin", csrf_token: "", auth_required: false,
    });

    const state = await request(base, "GET", "/api/state");
    assert.equal(state.status, 200);
    assert.equal(state.json.identity.agent_id, ALICE);
    assert.equal(state.json.policy.valid, true);
    assert.equal(state.json.registry.count, 2);

    const verified = await request(base, "GET", "/api/verify");
    assert.equal(verified.status, 200);
    assert.equal(verified.json.identity.ok, true);
    assert.equal(verified.json.registry.summary, "valid(0), valid(0)");

    const report = await request(base, "GET", "/report.html");
    assert.equal(report.status, 200);
    assert.ok(report.text.startsWith("<!doctype html>"));

    // save a valid policy (open mode needs no CSRF token)
    const next = defaultPolicy();
    next.roles = { [ALICE]: "owner" };
    const saved = await request(base, "POST", "/api/policy", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(next),
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.ok, true);
    assert.equal(JSON.parse(readFileSync(fixture.policyPath, "utf8")).roles[ALICE], "owner");
    assert.ok(existsSync(fixture.policyPath + ".bak"));
    assert.equal(JSON.parse(readFileSync(fixture.policyPath + ".bak", "utf8")).roles[ALICE], undefined);

    const invalid = await request(base, "POST", "/api/policy", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: 1 }),
    });
    assert.equal(invalid.status, 400);
    assert.equal(invalid.json.ok, false);

    const wrongType = await request(base, "POST", "/api/policy", {
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify(next),
    });
    assert.equal(wrongType.status, 415);

    const badJson = await request(base, "POST", "/api/policy", {
      headers: { "Content-Type": "application/json" },
      body: "{oops",
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error, "invalid JSON");

    const auditJson = await request(base, "GET", "/api/audit?limit=50");
    assert.equal(auditJson.status, 200);
    assert.equal(auditJson.json.ok, true);
    const actions = new Set(auditJson.json.entries.map((e: any) => e.action));
    assert.ok(actions.has("verify.run"));
    assert.ok(actions.has("policy.save"));
    // audit.read is recorded after serving the listing, so it shows on the next read
    const auditJson2 = await request(base, "GET", "/api/audit?limit=50");
    assert.ok(new Set(auditJson2.json.entries.map((e: any) => e.action)).has("audit.read"));

    const auditHtml = await request(base, "GET", "/audit");
    assert.equal(auditHtml.status, 200);
    assert.ok(auditHtml.text.includes("Audit log"));
    assert.ok(auditHtml.text.includes("policy.save"));

    assert.equal((await request(base, "GET", "/api/unknown")).status, 404);
    assert.equal((await request(base, "POST", "/api/unknown")).status, 404);
    assert.equal((await request(base, "DELETE", "/api/state")).status, 405);
  });
});

test("HTTP console multi-user mode: login, CSRF, roles and audit", async () => {
  const dir = tmp();
  const fixture = makeFixture(dir);
  const usersPath = join(dir, "users.json");
  addUser(usersPath, "alice", "alicepass1", "admin", { iterations: 10_000 });
  addUser(usersPath, "bob", "bobpass12", "viewer", { iterations: 10_000 });
  const auditPath = join(dir, "audit.jsonl");

  await withServer({
    policyPath: fixture.policyPath,
    identityPath: fixture.identityPath,
    registryPath: fixture.registryPath,
    keystorePath: fixture.keystorePath,
    usersPath,
    auditLog: auditPath,
    sessionTtl: 3600,
  }, async (base) => {
    // unauthenticated access is rejected
    const home = await request(base, "GET", "/");
    assert.equal(home.status, 303);
    assert.equal(home.headers.get("location"), "/login");
    const apiState = await request(base, "GET", "/api/state");
    assert.equal(apiState.status, 401);
    assert.equal(apiState.json.error, "authentication required");
    const loginPage = await request(base, "GET", "/login");
    assert.equal(loginPage.status, 200);
    assert.ok(loginPage.text.includes("Sign in"));

    // failed login (and XSS probe with a hostile username)
    const badLogin = await request(base, "POST", "/login", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "username=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E&password=wrong",
    });
    assert.equal(badLogin.status, 401);
    assert.ok(badLogin.text.includes("Invalid username or password."));

    const badJsonLogin = await request(base, "POST", "/login", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "alice", password: "nope" }),
    });
    assert.equal(badJsonLogin.status, 401);
    assert.equal(badJsonLogin.json.error, "invalid credentials");

    const tooBig = await request(base, "POST", "/login", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "alice", password: "x".repeat(20_000) }),
    });
    assert.equal(tooBig.status, 413);

    // admin login via JSON
    const login = await request(base, "POST", "/login", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "alice", password: "alicepass1" }),
    });
    assert.equal(login.status, 200);
    assert.equal(login.json.ok, true);
    assert.equal(login.json.role, "admin");
    assert.ok(login.json.csrf_token.length >= 40);
    const setCookie = login.headers.get("set-cookie") ?? "";
    assert.match(setCookie, /al_console_session=/);
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /SameSite=Strict/);
    assert.match(setCookie, /Path=\//);
    assert.match(setCookie, /Max-Age=3600/);
    const adminCookie = setCookie.split(";")[0];
    const adminCsrf = login.json.csrf_token as string;

    const adminHeaders = { Cookie: adminCookie };
    const me = await request(base, "GET", "/api/me", { headers: adminHeaders });
    assert.equal(me.status, 200);
    assert.equal(me.json.username, "alice");
    assert.equal(me.json.role, "admin");
    assert.equal(me.json.csrf_token, adminCsrf);
    assert.equal(me.json.auth_required, true);

    const adminHome = await request(base, "GET", "/", { headers: adminHeaders });
    assert.equal(adminHome.status, 200);
    assert.ok(adminHome.text.includes("Signed in as"));
    assert.ok(adminHome.text.includes('href="/audit"'));
    assert.ok(adminHome.text.includes(`content="${adminCsrf}"`));

    // policy save requires CSRF
    const next = defaultPolicy();
    next.roles = { [ALICE]: "owner" };
    const noCsrf = await request(base, "POST", "/api/policy", {
      headers: { ...adminHeaders, "Content-Type": "application/json" },
      body: JSON.stringify(next),
    });
    assert.equal(noCsrf.status, 403);
    assert.equal(noCsrf.json.error, "invalid or missing CSRF token");
    assert.equal(existsSync(fixture.policyPath + ".bak"), false);

    const saved = await request(base, "POST", "/api/policy", {
      headers: {
        ...adminHeaders, "Content-Type": "application/json",
        "X-CSRF-Token": adminCsrf,
      },
      body: JSON.stringify(next),
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.ok, true);
    assert.equal(JSON.parse(readFileSync(fixture.policyPath, "utf8")).roles[ALICE], "owner");
    assert.ok(readFileSync(fixture.policyPath + ".bak", "utf8").includes('"member"'));

    const auditJson = await request(base, "GET", "/api/audit?limit=100", {
      headers: adminHeaders,
    });
    assert.equal(auditJson.status, 200);
    const actions = new Set(auditJson.json.entries.map((e: any) => e.action));
    for (const expected of ["login", "policy.save", "access.denied"]) {
      assert.ok(actions.has(expected), `missing audit action ${expected}`);
    }
    const auditJson2 = await request(base, "GET", "/api/audit?limit=100", {
      headers: adminHeaders,
    });
    assert.ok(new Set(auditJson2.json.entries.map((e: any) => e.action))
      .has("audit.read"));
    const auditHtml = await request(base, "GET", "/audit", { headers: adminHeaders });
    assert.equal(auditHtml.status, 200);
    // hostile username from the failed login is escaped in the audit table
    assert.equal(auditHtml.text.includes("<img src=x"), false);
    assert.ok(auditHtml.text.includes("&lt;img src=x"));

    // viewer login via form
    const viewerLogin = await request(base, "POST", "/login", {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "username=bob&password=bobpass12",
    });
    assert.equal(viewerLogin.status, 303);
    assert.equal(viewerLogin.headers.get("location"), "/");
    const viewerCookie = (viewerLogin.headers.get("set-cookie") ?? "").split(";")[0];
    assert.match(viewerCookie, /^al_console_session=/);
    const viewerHeaders = { Cookie: viewerCookie };
    const viewerMe = await request(base, "GET", "/api/me", { headers: viewerHeaders });
    assert.equal(viewerMe.json.role, "viewer");
    const viewerCsrf = viewerMe.json.csrf_token as string;

    const viewerHome = await request(base, "GET", "/", { headers: viewerHeaders });
    assert.equal(viewerHome.status, 200);
    assert.ok(viewerHome.text.includes("Read-only"));
    assert.equal(viewerHome.text.includes('href="/audit"'), false);

    const viewerSave = await request(base, "POST", "/api/policy", {
      headers: {
        Cookie: viewerCookie, "Content-Type": "application/json",
        "X-CSRF-Token": viewerCsrf,
      },
      body: JSON.stringify(next),
    });
    assert.equal(viewerSave.status, 403);
    assert.equal(viewerSave.json.error, "admin role required");
    const viewerAudit = await request(base, "GET", "/api/audit", {
      headers: viewerHeaders,
    });
    assert.equal(viewerAudit.status, 403);
    const viewerAuditHtml = await request(base, "GET", "/audit", {
      headers: viewerHeaders,
    });
    assert.equal(viewerAuditHtml.status, 403);
    assert.ok(viewerAuditHtml.text.includes("403 Forbidden"));

    // logout requires CSRF, clears the cookie and invalidates the session
    const badLogout = await request(base, "POST", "/logout", {
      headers: viewerHeaders,
    });
    assert.equal(badLogout.status, 403);
    const logout = await request(base, "POST", "/logout", {
      headers: { Cookie: viewerCookie, "X-CSRF-Token": viewerCsrf },
    });
    assert.equal(logout.status, 200);
    assert.match(logout.headers.get("set-cookie") ?? "", /Max-Age=0/);
    const afterLogout = await request(base, "GET", "/api/me", {
      headers: viewerHeaders,
    });
    assert.equal(afterLogout.status, 401);

    // unauthenticated POSTs are rejected
    const anonPost = await request(base, "POST", "/api/policy", {
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(anonPost.status, 401);

    // audit log persisted and is 0600
    assert.equal(statSync(auditPath).mode & 0o777, 0o600);
  });
});
