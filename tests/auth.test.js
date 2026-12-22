const { test } = require("node:test");
const assert = require("node:assert/strict");
const auth = require("../lib/auth");

const AVA = { email: "ava.sample@example.com", password: "River!Stone2026" };

test("password policy enforces length, classes, email-name and common list", () => {
  assert.equal(auth.validatePasswordPolicy("River!Stone2026", AVA.email).ok, true);
  assert.equal(auth.validatePasswordPolicy("short", AVA.email).ok, false);
  assert.match(auth.validatePasswordPolicy("alllowercase123!", "").errors.join(" "), /uppercase/);
  assert.match(auth.validatePasswordPolicy("Ava.sample!2026x", AVA.email).errors.join(" "), /email name/);
  assert.match(auth.validatePasswordPolicy("Password123!", "").errors.join(" "), /too common/);
});

test("unknown account, disabled account and wrong password share one generic error", () => {
  const s = auth.createStore();
  const a = auth.startLogin(s, { email: "nobody@example.com", password: "x" });
  const b = auth.startLogin(s, { email: "dev.fictional@example.com", password: "Summit%Trail77" });
  const c = auth.startLogin(s, { email: AVA.email, password: "Wrong!Pass2026" });
  assert.equal(a.error, auth.GENERIC); assert.equal(b.error, auth.GENERIC); assert.equal(c.error, auth.GENERIC);
  assert.equal(c.attemptsRemaining, 4);
});

test("correct credentials on a new device require MFA; correct code authenticates", () => {
  const s = auth.createStore();
  const step1 = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  assert.equal(step1.step, "mfa"); assert.equal(step1.method, "authenticator");
  assert.deepEqual(step1.risk.signals, ["new-device"]);
  const step2 = auth.verifyMfa(s, { challengeId: step1.challengeId, code: "246810" });
  assert.equal(step2.step, "authenticated"); assert.equal(step2.user.email, AVA.email);
});

test("trusted device skips MFA, but unusual location forces step-up", () => {
  const s = auth.createStore();
  const ok = auth.startLogin(s, { ...AVA, deviceId: "ava-laptop", knownLocation: true });
  assert.equal(ok.step, "authenticated");
  const stepUp = auth.startLogin(s, { ...AVA, deviceId: "ava-laptop", knownLocation: false });
  assert.equal(stepUp.step, "mfa");
  assert.deepEqual(stepUp.risk.signals, ["unusual-location"]);
});

test("five failed logins lock the account for 15 minutes, then it unlocks", () => {
  const s = auth.createStore();
  for (let i = 0; i < 4; i++) auth.startLogin(s, { email: AVA.email, password: "Wrong!Pass2026" });
  const fifth = auth.startLogin(s, { email: AVA.email, password: "Wrong!Pass2026" });
  assert.equal(fifth.status, 423); assert.equal(fifth.retryAfterMinutes, 15);
  assert.equal(auth.startLogin(s, { ...AVA, deviceId: "x" }).status, 423);
  s.now += 16 * 60000;
  assert.equal(auth.startLogin(s, { ...AVA, deviceId: "x" }).step, "mfa");
});

test("pre-locked sample account reports retry time", () => {
  const s = auth.createStore();
  const r = auth.startLogin(s, { email: "cara.demo@example.com", password: "Meadow$Path2026" });
  assert.equal(r.status, 423); assert.equal(r.retryAfterMinutes, 15);
});

test("MFA code expires after 5 minutes", () => {
  const s = auth.createStore();
  const step1 = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  s.now += 6 * 60000;
  const r = auth.verifyMfa(s, { challengeId: step1.challengeId, code: "246810" });
  assert.equal(r.status, 410);
});

test("three wrong MFA codes end the challenge", () => {
  const s = auth.createStore();
  const step1 = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  assert.equal(auth.verifyMfa(s, { challengeId: step1.challengeId, code: "000000" }).attemptsRemaining, 2);
  assert.equal(auth.verifyMfa(s, { challengeId: step1.challengeId, code: "000000" }).attemptsRemaining, 1);
  assert.equal(auth.verifyMfa(s, { challengeId: step1.challengeId, code: "000000" }).status, 423);
  assert.equal(auth.verifyMfa(s, { challengeId: step1.challengeId, code: "246810" }).status, 404);
});

test("resend has a 30-second cooldown and a cap of 3", () => {
  const s = auth.createStore();
  const step1 = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  assert.equal(auth.resendMfa(s, { challengeId: step1.challengeId }).status, 429);
  for (let i = 0; i < 3; i++) { s.now += 31000; assert.equal(auth.resendMfa(s, { challengeId: step1.challengeId }).ok, true); }
  s.now += 31000;
  assert.equal(auth.resendMfa(s, { challengeId: step1.challengeId }).status, 429);
});

test("recovery code works once and only once", () => {
  const s = auth.createStore();
  const a = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  assert.equal(auth.verifyMfa(s, { challengeId: a.challengeId, code: "RC-AVA1-0001" }).step, "authenticated");
  const b = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  assert.equal(auth.verifyMfa(s, { challengeId: b.challengeId, code: "RC-AVA1-0001" }).status, 401);
});

test("trusting a device makes the next login skip MFA", () => {
  const s = auth.createStore();
  const a = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  auth.verifyMfa(s, { challengeId: a.challengeId, code: "246810", trustDevice: true });
  assert.equal(auth.startLogin(s, { ...AVA, deviceId: "new-phone", knownLocation: true }).step, "authenticated");
});

test("sessions idle out after 15 minutes and hit the absolute cap", () => {
  const s = auth.createStore();
  const login = auth.startLogin(s, { ...AVA, deviceId: "ava-laptop", knownLocation: true });
  assert.equal(auth.checkSession(s, login.sessionId).ok, true);
  s.now += 16 * 60000;
  assert.equal(auth.checkSession(s, login.sessionId).reason, "idle-timeout");
  const s2 = auth.createStore();
  const l2 = auth.startLogin(s2, { ...AVA, deviceId: "ava-laptop", knownLocation: true });
  s2.now += 9 * 3600000;
  assert.equal(auth.checkSession(s2, l2.sessionId).reason, "absolute-timeout");
});

test("audit log records events without secrets; summary counts states", () => {
  const s = auth.createStore();
  auth.startLogin(s, { email: AVA.email, password: "Wrong!Pass2026" });
  const a = auth.startLogin(s, { ...AVA, deviceId: "new-phone" });
  auth.verifyMfa(s, { challengeId: a.challengeId, code: "246810" });
  const text = JSON.stringify(s.audit);
  assert.ok(!text.includes("River!Stone2026") && !text.includes("246810"));
  const sum = auth.summary(s);
  assert.equal(sum.sampleAccounts, 4); assert.equal(sum.locked, 1); assert.equal(sum.disabled, 1);
  assert.equal(sum.activeSessions, 1);
});
