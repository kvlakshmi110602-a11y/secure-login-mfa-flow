# Secure Login & MFA Flow UI

An accessible, full-stack sample project by **Venkata Lakshmi Kothapalli** (Full Stack Developer) — a secure sign-in flow for finance/insurance-style web apps: credentials → MFA challenge → session, with account lockout, recovery codes, trusted devices and risk-based step-up. **Fictional sample data only**: invented accounts, passwords and codes — no real customers, credentials, or proprietary details. The demo passwords/codes below exist only so a reviewer can run the flow; a real system would never publish or return them.

![Architecture diagram](docs/architecture.svg)

```mermaid
flowchart LR
  A[Credentials form<br/>React + TypeScript] --> B{REST API checks}
  B -->|wrong / unknown / disabled| C[One generic error]
  B -->|5 failed attempts| D[Locked 15 minutes]
  B -->|trusted device, known location| G[Session<br/>idle 15m · absolute 8h]
  B -->|new device or unusual location| E[MFA challenge<br/>5-min expiry · 3 attempts<br/>resend 30s, max 3]
  E -->|correct code or single-use recovery code| G
  E -->|expired / 3 wrong codes| F[Challenge ends<br/>start again]
```

## Features
- **4 sample accounts** covering the states that matter: active + authenticator MFA (Ava), active + SMS MFA (Ben), **locked** (Cara), **disabled** (Dev) — plus email MFA in the method set
- **Generic credential errors**: unknown account, disabled account and wrong password all return the identical message, so the API never reveals whether an account exists
- **Lockout**: 5 failed logins lock the account for 15 minutes (HTTP 423 with retry time); a correct password during lockout is still refused; the lock lifts automatically after the window
- **MFA challenge lifecycle**: 6-digit code, **5-minute expiry**, **3 attempts** then the challenge is destroyed, **resend cooldown 30 seconds, max 3 resends** (resend extends expiry)
- **Single-use recovery codes**: accepted in place of the MFA code, then permanently removed — reusing one fails
- **Trusted devices + risk step-up**: a trusted device with a known location skips MFA; a new device or an unusual location forces the challenge and the risk signals are named in the response
- **Sessions**: 15-minute idle timeout and 8-hour absolute cap, checked server-side
- **Password policy** endpoint: 12+ characters, upper/lower/number/symbol, no email name, common-password blocklist — with per-rule errors for the UI
- **Audit log** of login/MFA/lockout events that never contains passwords or codes
- **Accessible UI** (WCAG-minded): labelled inputs, `autocomplete="username/current-password/one-time-code"`, show/hide password with `aria-pressed`, errors in `role="alert"`, status in `aria-live`, focus moves to the code field

## Try the sample accounts
| Email | Password | MFA code | Notes |
|---|---|---|---|
| ava.sample@example.com | River!Stone2026 | 246810 | Recovery codes RC-AVA1-0001 / RC-AVA1-0002; trusted device `ava-laptop` |
| ben.example@example.com | Harbor#Light99 | 135790 | SMS method |
| cara.demo@example.com | Meadow$Path2026 | 112233 | Starts locked (423) |
| dev.fictional@example.com | Summit%Trail77 | 998877 | Disabled → generic error |

## Tech stack
React.js, TypeScript, JavaScript, HTML5, CSS3, Node.js (REST APIs), Jest/React Testing Library/Playwright-ready structure, WCAG accessibility, Git/GitHub. The runnable demo uses zero-install Node (built-in `http` + test runner) so it works with no `npm install`; `src/` holds the React/TypeScript version of the same flow. In production the account store would move to MySQL/SQL Server, passwords to a slow KDF (bcrypt/argon2), and codes to a real SMS/email/authenticator channel — the sample uses salted SHA-256 only to avoid storing plaintext in the demo store.

## Run it
```bash
node server/server.js   # http://localhost:3016
npm test                # 13 tests, zero install needed
```

## API
- `POST /api/login` `{email, password, deviceId, knownLocation}` → `{step:"mfa", challengeId, method, risk}` or `{step:"authenticated", sessionId}`; 401 generic error, 423 locked
- `POST /api/login/mfa` `{challengeId, code, trustDevice}` → authenticated session; 401 wrong code, 410 expired, 423 too many attempts
- `POST /api/login/mfa/resend` `{challengeId}` → 429 during cooldown / after 3 resends
- `POST /api/password-policy` `{password, email}` → `{ok, errors[]}`
- `GET /api/session/:id` → ok, or 410 `idle-timeout` / `absolute-timeout`
- `GET /api/summary`, `GET /api/audit`, `GET /api/health`

## Honest limits
In-memory store (resets on restart), fixed sample clock for deterministic tests, demo codes are static per account instead of time-based TOTP, and there is no real email/SMS delivery, CAPTCHA, or rate limiting beyond lockout/cooldown. Those are stated, not hidden.

## Author
Venkata Lakshmi Kothapalli — Full Stack Developer, United States. Contact: vlakshmik1106@gmail.com · Portfolio: https://venkata-lakshmi-kothapalli.netlify.app/
