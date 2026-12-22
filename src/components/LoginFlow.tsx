import React, { useState } from "react";
import type { LoginResponse, LoginStep } from "../types";

// Accessible two-step sign-in: credentials -> MFA -> authenticated.
// Errors are announced via role="alert" / aria-live, every input is labelled,
// and the MFA code field uses autocomplete="one-time-code" + inputMode.
export default function LoginFlow() {
  const [step, setStep] = useState<LoginStep>("credentials");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [code, setCode] = useState("");
  const [trustDevice, setTrustDevice] = useState(false);
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [method, setMethod] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [userName, setUserName] = useState("");

  async function post(path: string, body: unknown): Promise<LoginResponse> {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return res.json();
  }
  async function submitCredentials(e: React.FormEvent) {
    e.preventDefault(); setError("");
    const r = await post("/api/login", { email, password, deviceId: "browser-demo" });
    if (r.step === "mfa") { setChallengeId(r.challengeId!); setMethod(r.method!); setStep("mfa"); setNotice(r.message || ""); }
    else if (r.step === "authenticated") { setUserName(r.user!.name); setStep("authenticated"); }
    else { setError(r.error || "Sign-in failed."); if (r.retryAfterMinutes) setStep("locked"); }
  }
  async function submitCode(e: React.FormEvent) {
    e.preventDefault(); setError("");
    const r = await post("/api/login/mfa", { challengeId, code, trustDevice });
    if (r.step === "authenticated") { setUserName(r.user!.name); setStep("authenticated"); }
    else setError(r.error || "That code was not accepted.");
  }
  async function resend() {
    const r = await post("/api/login/mfa/resend", { challengeId });
    setNotice(r.ok ? "A new code was sent." : ""); setError(r.ok ? "" : r.error || "");
  }

  if (step === "authenticated") return <section aria-live="polite"><h2>Welcome, {userName}</h2><p>You are signed in (sample data). Sessions idle out after 15 minutes.</p></section>;
  return (
    <section>
      <h2>{step === "mfa" ? "Verify it is you" : "Sign in"}</h2>
      {error && <p role="alert">{error}</p>}
      {notice && <p aria-live="polite">{notice}</p>}
      {step !== "mfa" ? (
        <form onSubmit={submitCredentials}>
          <label htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <label htmlFor="password">Password</label>
          <input id="password" type={showPassword ? "text" : "password"} autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          <button type="button" aria-pressed={showPassword} onClick={() => setShowPassword(!showPassword)}>{showPassword ? "Hide" : "Show"} password</button>
          <button type="submit">Continue</button>
        </form>
      ) : (
        <form onSubmit={submitCode}>
          <p>Enter the 6-digit code from your {method}, or a single-use recovery code.</p>
          <label htmlFor="code">Verification code</label>
          <input id="code" inputMode="numeric" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} />
          <label><input type="checkbox" checked={trustDevice} onChange={(e) => setTrustDevice(e.target.checked)} /> Trust this device for 30 days</label>
          <button type="submit">Verify and sign in</button>
          <button type="button" onClick={resend}>Resend code</button>
        </form>
      )}
    </section>
  );
}
