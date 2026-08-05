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
