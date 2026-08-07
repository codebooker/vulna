import { useCallback, useEffect, useState } from 'react';
import { Copy, Trash2, TerminalSquare } from 'lucide-react';
import { ApiError, api } from '../api/client';
import { useAuth } from '../auth/useAuth';
import { useToast } from '../lib/toast';
import { formatWhenFull } from '../lib/utils';
import { Badge, type BadgeTone } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Field, Select } from '../components/ui/input';
import { Code, CodeBlock } from '../components/ui/misc';
import { InlineError } from '../components/ui/states';
import { PendingEnrollments } from '../components/PendingEnrollments';
import type { Site } from '../types/inventory';
import type {
  EnrollmentCommand,
  EnrollmentTokenStatus,
  EnrollmentTokenSummary,
  EnrollmentTokenTtl,
  ProbeKind,
} from '../types/remote';

/** Reuse options offered in the UI. `null` is unlimited, bounded by revocation. */
const REUSE_OPTIONS: { label: string; value: string; maxEnrollments: number | null }[] = [
  { label: 'Once', value: '1', maxEnrollments: 1 },
  { label: 'Up to 25 endpoints', value: '25', maxEnrollments: 25 },
  { label: 'Up to 250 endpoints', value: '250', maxEnrollments: 250 },
  { label: 'Unlimited', value: 'unlimited', maxEnrollments: null },
];

const TTL_OPTIONS: { label: string; value: EnrollmentTokenTtl }[] = [
  { label: '15 minutes', value: '15m' },
  { label: '8 hours', value: '8h' },
  { label: 'Never expires', value: 'unlimited' },
];

const STATUS_TONES: Record<EnrollmentTokenStatus, BadgeTone> = {
  active: 'ok',
  expired: 'neutral',
  exhausted: 'neutral',
  revoked: 'bad',
};

function reuseLabel(token: EnrollmentTokenSummary): string {
  if (token.max_enrollments === null) {
    return `${token.enrollment_count} enrolled · unlimited`;
  }
  return `${token.enrollment_count} of ${token.max_enrollments} used`;
}

/** Per-site "Add an endpoint": generates an install command for a Scout or a
 *  VulnaAgent, and lists outstanding tokens so one can be revoked before it
 *  expires. Enrolling never authorizes a target. Admins only. Rendered inside the
 *  Appliances page (drawer) and standalone in tests. */
export function AddScoutPage() {
  const { token, user } = useAuth();
  const { toast } = useToast();
  const [sites, setSites] = useState<Site[]>([]);
  const [siteId, setSiteId] = useState('');
  const [kind, setKind] = useState<ProbeKind>('scout');
  const [ttl, setTtl] = useState<EnrollmentTokenTtl>('15m');
  const [reuse, setReuse] = useState('1');
  const [cmd, setCmd] = useState<EnrollmentCommand | null>(null);
  const [tokens, setTokens] = useState<EnrollmentTokenSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [revoking, setRevoking] = useState<string | null>(null);

  const isAdmin = user?.role === 'administrator';

  const loadSites = useCallback(async () => {
    if (!token) return;
    try {
      const page = await api.listSites(token);
      setSites(page.items);
      if (page.items.length > 0) setSiteId((prev) => prev || page.items[0].id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      setError(err instanceof Error ? err.message : 'Failed to load sites.');
    }
  }, [token]);

  const loadTokens = useCallback(async () => {
    if (!token || !siteId) return;
    try {
      const page = await api.listEnrollmentTokens(token, { siteId });
      setTokens(page.items);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      // A failed token list must not hide the generator, which is the primary
      // action on this page.
      setTokens([]);
    }
  }, [token, siteId]);

  useEffect(() => {
    if (isAdmin) void loadSites();
  }, [isAdmin, loadSites]);

  useEffect(() => {
    if (isAdmin) void loadTokens();
  }, [isAdmin, loadTokens]);

  if (!isAdmin) return null;

  const generate = async () => {
    if (!token || !siteId) return;
    setError(null);
    setCopied(false);
    setGenerating(true);
    try {
      const selected = REUSE_OPTIONS.find((option) => option.value === reuse);
      setCmd(
        await api.addScout(token, siteId, {
          probe_kind: kind,
          probe_name: kind === 'agent' ? 'agent' : 'remote-scout',
          ttl,
          max_enrollments: selected ? selected.maxEnrollments : 1,
        }),
      );
      await loadTokens();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not generate the command.');
    } finally {
      setGenerating(false);
    }
  };

  const revoke = async (tokenId: string) => {
    if (!token) return;
    setRevoking(tokenId);
    try {
      await api.revokeEnrollmentToken(token, tokenId);
      toast('success', 'Token revoked. It can no longer enroll an endpoint.');
      await loadTokens();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not revoke the token.');
    } finally {
      setRevoking(null);
    }
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast('success', 'Command copied to clipboard.');
    } catch {
      setCopied(false);
    }
  };

  return (
    <div aria-label="Add a remote endpoint">
      <p className="mb-3 text-[13px] leading-relaxed text-muted">
        Generate an install command for another host. It needs no inbound port on the remote site.
        Enrolling never authorizes a target — approve a scope afterward.
      </p>
      {error && <InlineError message={error} className="mb-3" />}

      <PendingEnrollments siteId={siteId || undefined} />

      <div className="mt-6 flex flex-wrap items-end gap-2">
        <Field label="Site" htmlFor="scout-site" className="min-w-40 flex-1">
          <Select id="scout-site" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
            {sites.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.code})
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Endpoint" htmlFor="scout-kind" className="min-w-36">
          <Select
            id="scout-kind"
            value={kind}
            onChange={(e) => setKind(e.target.value as ProbeKind)}
          >
            <option value="scout">VulnaScout (network)</option>
            <option value="agent">VulnaAgent (this host only)</option>
          </Select>
        </Field>
        <Field label="Expires" htmlFor="scout-ttl" className="min-w-32">
          <Select
            id="scout-ttl"
            value={ttl}
            onChange={(e) => setTtl(e.target.value as EnrollmentTokenTtl)}
          >
            {TTL_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Reusable" htmlFor="scout-reuse" className="min-w-40">
          <Select id="scout-reuse" value={reuse} onChange={(e) => setReuse(e.target.value)}>
            {REUSE_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </Select>
        </Field>
        <Button
          variant="primary"
          disabled={!siteId}
          loading={generating}
          onClick={() => void generate()}
        >
          <TerminalSquare size={14} aria-hidden /> Generate install command
        </Button>
      </div>

      {kind === 'agent' && (
        <p className="mt-2 text-xs text-muted">
          A VulnaAgent inventories only the machine it is installed on. It holds no network scope
          and runs no scanner.
        </p>
      )}
      {(ttl === 'unlimited' || reuse === 'unlimited') && (
        <p className="mt-2 text-xs text-warn">
          This token {ttl === 'unlimited' ? 'never expires' : 'can be reused without limit'}. Revoke
          it below once the rollout is complete.
        </p>
      )}

      {cmd && (
        <div className="mt-4 rounded-lg border border-border bg-surface-2 p-3.5">
          <p className="mb-2 text-xs text-muted">
            {cmd.probe_kind === 'agent'
              ? 'Deploy the signed MSI to the Windows endpoint, passing this token as ENROLL_TOKEN:'
              : 'Run this on the remote Linux host (amd64/arm64). It downloads a signed release, verifies its signature, installs, and enrolls:'}
          </p>
          <CodeBlock>{cmd.commands.universal}</CodeBlock>
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => void copy(cmd.commands.universal)}>
              <Copy size={12} aria-hidden /> {copied ? 'Copied' : 'Copy command'}
            </Button>
            <span className="text-xs text-muted">
              Verify code <Code>{cmd.short_code}</Code> ·{' '}
              {cmd.expires_at ? `expires ${formatWhenFull(cmd.expires_at)}` : 'never expires'} ·{' '}
              {cmd.max_enrollments === null ? 'unlimited uses' : `${cmd.max_enrollments} use(s)`}
            </span>
          </div>
          <p className="mt-2.5 text-xs text-warn">
            The token is shown once. Its enrollment status appears in the appliances list once the
            host connects.
          </p>
        </div>
      )}

      {tokens.length > 0 && (
        <div className="mt-5">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
            Enrollment tokens
          </h3>
          <ul className="divide-y divide-border rounded-lg border border-border">
            {tokens.map((item) => (
              <li key={item.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
                <Badge tone={STATUS_TONES[item.status]}>{item.status}</Badge>
                <Code>{item.short_code}</Code>
                <span className="text-xs text-muted">
                  {item.probe_kind === 'agent' ? 'agent' : 'scout'} · {reuseLabel(item)} ·{' '}
                  {item.expires_at ? `expires ${formatWhenFull(item.expires_at)}` : 'no expiry'}
                </span>
                {item.status === 'active' && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="ml-auto"
                    loading={revoking === item.id}
                    onClick={() => void revoke(item.id)}
                  >
                    <Trash2 size={12} aria-hidden /> Revoke
                  </Button>
                )}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">
            Revoking a token stops it enrolling anything new. Endpoints it already enrolled are
            unaffected.
          </p>
        </div>
      )}
    </div>
  );
}
