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

/** Where an interactive enrolment request stands. */
export type EnrollmentRequestStatus = 'pending' | 'approved' | 'denied' | 'expired';

/**
 * A machine asking to enrol, with no token to present.
 *
 * What an administrator approves here is a *key*, not a name. `verification_code`
 * is derived from the public key inside the machine's certificate request, so
 * matching it against the code shown on that machine confirms which key is about
 * to be certified. `hostname` is self-reported and shown only to help recognize
 * the machine — an impostor can claim any name it likes, but not another
 * machine's key, and so not another machine's code.
 */
export interface EnrollmentRequestSummary {
  id: string;
  site_id: string;
  status: EnrollmentRequestStatus;
  probe_kind: ProbeKind;
  verification_code: string;
  public_key_fingerprint: string;
  hostname: string | null;
  /** Observed by the server rather than claimed by the requester. */
  source_ip: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
  probe_id: string | null;
}
