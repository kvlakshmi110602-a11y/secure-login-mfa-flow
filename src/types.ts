export type LoginStep = "credentials" | "mfa" | "authenticated" | "locked";
export interface Risk { signals: string[]; stepUpRequired: boolean }
export interface LoginResponse {
  ok: boolean; step?: LoginStep; error?: string; challengeId?: string;
  method?: string; expiresInMinutes?: number; risk?: Risk;
  attemptsRemaining?: number; retryAfterMinutes?: number; retryAfterSeconds?: number;
  sessionId?: string; user?: { id: string; name: string; email: string };
  message?: string;
}
