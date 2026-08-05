/** What an enrollment token may enroll: a network Scout or a self-scoped agent. */
export type ProbeKind = 'scout' | 'agent';

/**
 * Token lifetime. `unlimited` mints a token with no expiry at all, which is
 * bounded by revoking it rather than by the clock.
 */
export type EnrollmentTokenTtl = '15m' | '8h' | 'unlimited';

/** Derived state of a token, as reported by the API. */
export type EnrollmentTokenStatus = 'active' | 'expired' | 'exhausted' | 'revoked';

export interface EnrollmentTokenRequest {
  site_id: string;
  probe_name: string;
  probe_kind: ProbeKind;
  ttl: EnrollmentTokenTtl;
  /** Null means unlimited reuse. */
  max_enrollments: number | null;
}

/**
 * A token's non-secret state. The secret is unrecoverable once minted and is
 * never returned here.
 */
export interface EnrollmentTokenSummary {
  id: string;
  site_id: string;
  probe_name: string;
  probe_kind: ProbeKind;
  description: string | null;
  short_code: string;
  status: EnrollmentTokenStatus;
  expires_at: string | null;
  max_enrollments: number | null;
  enrollment_count: number;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface EnrollmentCommand {
  site_id: string;
  probe_name: string;
  token: string;
  short_code: string;
  /** Null when the token was minted with an unlimited lifetime. */
  expires_at: string | null;
  /** Null when the token may enroll an unlimited number of endpoints. */
  max_enrollments: number | null;
  probe_kind: 'scout' | 'agent';
  server_url: string;
  commands: Record<string, string>;
  verification: string;
}
