// Secure Login & MFA Flow — shared core logic (sample data only).
// Demo passwords / MFA codes below are fictional and documented in the README
// so the flow can be tried end to end. Never do this in production: real
// systems hash passwords with a slow KDF (bcrypt/argon2), send codes over a
// real channel, and never return or log secrets.
const crypto = require("crypto");

const POLICY = {
  minPasswordLength: 12,
  maxFailedLogins: 5,
  lockoutMinutes: 15,
  mfaCodeLength: 6,
  mfaExpiryMinutes: 5,
  maxMfaAttempts: 3,
  resendCooldownSeconds: 30,
  maxResends: 3,
  trustedDeviceDays: 30,
  sessionIdleMinutes: 15,
  sessionAbsoluteHours: 8,
};
const COMMON = ["password123!", "welcome123!", "letmein123!!", "qwerty12345!"];
const SAMPLE_NOW = Date.parse("2026-12-22T14:00:00Z");

function hash(value, salt) {
  return crypto.createHash("sha256").update(salt + ":" + value).digest("hex");
}

// Fictional sample accounts. `demoPassword` / `demoMfaCode` exist only so a
// reviewer can run the demo; the store keeps hashes, not plaintext.
const SEED = [
  { id: "USR-001", name: "Ava Sample", email: "ava.sample@example.com",
    demoPassword: "River!Stone2026", demoMfaCode: "246810",
    mfaMethod: "authenticator", status: "active", trustedDevices: ["ava-laptop"],
    recoveryCodes: ["RC-AVA1-0001", "RC-AVA1-0002"] },
  { id: "USR-002", name: "Ben Example", email: "ben.example@example.com",
    demoPassword: "Harbor#Light99", demoMfaCode: "135790",
    mfaMethod: "sms", status: "active", trustedDevices: [],
    recoveryCodes: ["RC-BEN1-0001"] },
  { id: "USR-003", name: "Cara Demo", email: "cara.demo@example.com",
    demoPassword: "Meadow$Path2026", demoMfaCode: "112233",
    mfaMethod: "email", status: "locked", trustedDevices: [],
    recoveryCodes: [] },
  { id: "USR-004", name: "Dev Fictional", email: "dev.fictional@example.com",
    demoPassword: "Summit%Trail77", demoMfaCode: "998877",
    mfaMethod: "authenticator", status: "disabled", trustedDevices: [],
    recoveryCodes: [] },
];

function createStore(now = SAMPLE_NOW) {
  const users = SEED.map((u) => ({
    id: u.id, name: u.name, email: u.email, mfaMethod: u.mfaMethod,
    status: u.status, trustedDevices: [...u.trustedDevices],
    passwordHash: hash(u.demoPassword, u.id),
    mfaCodeHash: hash(u.demoMfaCode, u.id + ":mfa"),
    recoveryCodeHashes: u.recoveryCodes.map((c) => hash(c, u.id + ":rc")),
    failedLogins: u.status === "locked" ? POLICY.maxFailedLogins : 0,
    lockedUntil: u.status === "locked" ? now + POLICY.lockoutMinutes * 60000 : null,
  }));
  return { users, challenges: new Map(), sessions: new Map(), audit: [], seq: 0, now };
}

function audit(store, type, email, detail) {
  // Audit events never contain passwords or codes.
  store.audit.push({ at: new Date(store.now).toISOString(), type, email, detail });
}

function validatePasswordPolicy(password, email = "") {
  const errors = [];
  if (typeof password !== "string" || password.length < POLICY.minPasswordLength)
    errors.push(`Use at least ${POLICY.minPasswordLength} characters.`);
  if (!/[A-Z]/.test(password || "")) errors.push("Add an uppercase letter.");
  if (!/[a-z]/.test(password || "")) errors.push("Add a lowercase letter.");
  if (!/[0-9]/.test(password || "")) errors.push("Add a number.");
  if (!/[^A-Za-z0-9]/.test(password || "")) errors.push("Add a symbol.");
  const local = String(email).split("@")[0].toLowerCase();
  if (local && String(password).toLowerCase().includes(local))
    errors.push("Do not include your email name in your password.");
  if (COMMON.includes(String(password).toLowerCase()))
    errors.push("That password is too common.");
  return { ok: errors.length === 0, errors };
}

// Generic error on purpose: the response must not reveal whether the
// account exists, is disabled, or the password was wrong.
const GENERIC = "We could not sign you in with those details. Check them and try again.";

function riskSignals({ deviceId, knownLocation } = {}, user) {
  const signals = [];
  if (!deviceId || !user.trustedDevices.includes(deviceId)) signals.push("new-device");
  if (knownLocation === false) signals.push("unusual-location");
  return { signals, stepUpRequired: signals.length > 0 };
}

function startLogin(store, { email, password, deviceId, knownLocation } = {}) {
  const user = store.users.find((u) => u.email === String(email || "").toLowerCase());
  if (!user) { audit(store, "login-failed", email, "unknown-account"); return { ok: false, status: 401, error: GENERIC }; }
  if (user.status === "disabled") { audit(store, "login-failed", email, "disabled"); return { ok: false, status: 401, error: GENERIC }; }
  if (user.lockedUntil && store.now < user.lockedUntil) {
    const retryAfterMinutes = Math.ceil((user.lockedUntil - store.now) / 60000);
    audit(store, "login-blocked", email, "locked");
    return { ok: false, status: 423, error: "This account is temporarily locked after too many failed attempts.", retryAfterMinutes };
  }
  if (user.lockedUntil && store.now >= user.lockedUntil) { user.lockedUntil = null; user.failedLogins = 0; user.status = "active"; }
  if (hash(String(password || ""), user.id) !== user.passwordHash) {
    user.failedLogins += 1;
    audit(store, "login-failed", email, `bad-password attempt ${user.failedLogins}`);
    if (user.failedLogins >= POLICY.maxFailedLogins) {
      user.lockedUntil = store.now + POLICY.lockoutMinutes * 60000;
      user.status = "locked";
      audit(store, "account-locked", email, `${POLICY.lockoutMinutes} minutes`);
      return { ok: false, status: 423, error: "This account is temporarily locked after too many failed attempts.", retryAfterMinutes: POLICY.lockoutMinutes };
    }
    return { ok: false, status: 401, error: GENERIC, attemptsRemaining: POLICY.maxFailedLogins - user.failedLogins };
  }
  user.failedLogins = 0;
  const risk = riskSignals({ deviceId, knownLocation }, user);
  const trusted = deviceId && user.trustedDevices.includes(deviceId) && !risk.stepUpRequired;
  if (trusted) return finishLogin(store, user, deviceId, "trusted-device");
  const challengeId = "CH-" + (++store.seq);
  const challenge = {
    id: challengeId, userId: user.id, method: user.mfaMethod, deviceId: deviceId || null,
    createdAt: store.now, expiresAt: store.now + POLICY.mfaExpiryMinutes * 60000,
    attempts: 0, resends: 0, lastSentAt: store.now, risk,
  };
  store.challenges.set(challengeId, challenge);
  audit(store, "mfa-challenge-sent", email, user.mfaMethod + (risk.signals.length ? " (" + risk.signals.join(",") + ")" : ""));
  return { ok: true, step: "mfa", challengeId, method: user.mfaMethod,
    expiresInMinutes: POLICY.mfaExpiryMinutes, risk,
    message: `Enter the ${POLICY.mfaCodeLength}-digit code from your ${user.mfaMethod}.` };
}

function finishLogin(store, user, deviceId, via) {
  const sessionId = "SES-" + (++store.seq);
  const session = { id: sessionId, userId: user.id, via, deviceId: deviceId || null,
    createdAt: store.now, lastActiveAt: store.now,
    absoluteExpiresAt: store.now + POLICY.sessionAbsoluteHours * 3600000 };
  store.sessions.set(sessionId, session);
  audit(store, "login-succeeded", user.email, via);
  return { ok: true, step: "authenticated", sessionId,
    user: { id: user.id, name: user.name, email: user.email },
    session: { idleTimeoutMinutes: POLICY.sessionIdleMinutes, absoluteTimeoutHours: POLICY.sessionAbsoluteHours } };
}

function verifyMfa(store, { challengeId, code, trustDevice } = {}) {
  const ch = store.challenges.get(challengeId);
  if (!ch) return { ok: false, status: 404, error: "That sign-in attempt has expired. Start again." };
  const user = store.users.find((u) => u.id === ch.userId);
  if (store.now > ch.expiresAt) {
    store.challenges.delete(challengeId);
    audit(store, "mfa-expired", user.email, ch.method);
    return { ok: false, status: 410, error: "That code has expired. Start again to get a new one." };
  }
  const submitted = String(code || "").trim();
  const isRecovery = user.recoveryCodeHashes.includes(hash(submitted, user.id + ":rc"));
  const isCode = hash(submitted, user.id + ":mfa") === user.mfaCodeHash;
  if (!isCode && !isRecovery) {
    ch.attempts += 1;
    audit(store, "mfa-failed", user.email, `attempt ${ch.attempts}`);
    if (ch.attempts >= POLICY.maxMfaAttempts) {
      store.challenges.delete(challengeId);
      return { ok: false, status: 423, error: "Too many incorrect codes. Start again." };
    }
    return { ok: false, status: 401, error: "That code is not correct.", attemptsRemaining: POLICY.maxMfaAttempts - ch.attempts };
  }
  if (isRecovery) { // recovery codes are single-use
    user.recoveryCodeHashes = user.recoveryCodeHashes.filter((h) => h !== hash(submitted, user.id + ":rc"));
    audit(store, "recovery-code-used", user.email, `${user.recoveryCodeHashes.length} remaining`);
  }
  store.challenges.delete(challengeId);
  if (trustDevice && ch.deviceId && !user.trustedDevices.includes(ch.deviceId)) {
    user.trustedDevices.push(ch.deviceId);
    audit(store, "device-trusted", user.email, `${POLICY.trustedDeviceDays} days`);
  }
  return finishLogin(store, user, ch.deviceId, isRecovery ? "recovery-code" : "mfa-" + ch.method);
}

function resendMfa(store, { challengeId } = {}) {
  const ch = store.challenges.get(challengeId);
  if (!ch) return { ok: false, status: 404, error: "That sign-in attempt has expired. Start again." };
  const wait = POLICY.resendCooldownSeconds - Math.floor((store.now - ch.lastSentAt) / 1000);
  if (wait > 0) return { ok: false, status: 429, error: `Wait ${wait} seconds before requesting another code.`, retryAfterSeconds: wait };
  if (ch.resends >= POLICY.maxResends) return { ok: false, status: 429, error: "Too many codes requested. Start again." };
  ch.resends += 1; ch.lastSentAt = store.now;
  ch.expiresAt = store.now + POLICY.mfaExpiryMinutes * 60000;
  return { ok: true, resendsRemaining: POLICY.maxResends - ch.resends, expiresInMinutes: POLICY.mfaExpiryMinutes };
}

function checkSession(store, sessionId) {
  const s = store.sessions.get(sessionId);
  if (!s) return { ok: false, status: 404, error: "No such session." };
  if (store.now > s.absoluteExpiresAt) { store.sessions.delete(sessionId); return { ok: false, status: 410, reason: "absolute-timeout" }; }
  if (store.now - s.lastActiveAt > POLICY.sessionIdleMinutes * 60000) {
    store.sessions.delete(sessionId); return { ok: false, status: 410, reason: "idle-timeout" };
  }
  s.lastActiveAt = store.now;
  return { ok: true, userId: s.userId, via: s.via };
}

function summary(store) {
  return {
    sampleAccounts: store.users.length,
    active: store.users.filter((u) => u.status === "active").length,
    locked: store.users.filter((u) => u.status === "locked").length,
    disabled: store.users.filter((u) => u.status === "disabled").length,
    mfaMethods: [...new Set(store.users.map((u) => u.mfaMethod))],
    activeChallenges: store.challenges.size,
    activeSessions: store.sessions.size,
    auditEvents: store.audit.length,
    policy: POLICY,
  };
}

module.exports = { POLICY, SAMPLE_NOW, createStore, validatePasswordPolicy,
  startLogin, verifyMfa, resendMfa, checkSession, riskSignals, summary, GENERIC };
