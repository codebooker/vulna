import { useCallback, useEffect, useState } from 'react';
import { Check, X } from 'lucide-react';
import { ApiError, api } from '../api/client';
import { useAuth } from '../auth/useAuth';
import { useToast } from '../lib/toast';
import { formatWhenFull } from '../lib/utils';
import { Button } from './ui/button';
import { InlineError } from './ui/states';
import type { EnrollmentRequestSummary } from '../types/remote';

/**
 * Machines asking to be admitted, awaiting a decision.
 *
 * The verification code is the point of this list, which is why it is set larger
 * than everything around it. It is derived from the public key inside the
 * machine's certificate request, so approving means certifying *that key*. An
 * administrator who reads the code off the screen of the machine in front of them
 * and finds the same code here knows the request came from that machine.
 *
 * Everything else on the row is context, not evidence. The hostname is
 * self-reported — an impostor can claim any name, and will still show a different
 * code, because it cannot present someone else's key. The source address is
 * observed rather than claimed, which is why it is worth showing at all, but it
 * identifies a network position rather than a machine.
 */
export function PendingEnrollments({
  siteId,
  onDecided,
}: {
  siteId?: string;
  onDecided?: () => void;
}) {
  const { token, user } = useAuth();
  const { toast } = useToast();
  const [requests, setRequests] = useState<EnrollmentRequestSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [deciding, setDeciding] = useState<string | null>(null);

  const isAdmin = user?.role === 'administrator';

  const load = useCallback(async () => {
    if (!token) return;
    try {
      const page = await api.listEnrollmentRequests(token, { siteId });
      setRequests(page.items);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      setRequests([]);
    }
  }, [token, siteId]);

  useEffect(() => {
    if (isAdmin) void load();
  }, [isAdmin, load]);

  useEffect(() => {
    if (!isAdmin) return;
    // A person is often standing at the machine waiting, so the list refreshes
    // itself rather than making someone reload the page to see them appear.
    const timer = window.setInterval(() => void load(), 15_000);
    return () => window.clearInterval(timer);
  }, [isAdmin, load]);

  if (!isAdmin || requests.length === 0) return null;

  const decide = async (request: EnrollmentRequestSummary, approve: boolean) => {
    if (!token) return;
    setError(null);
    setDeciding(request.id);
    try {
      if (approve) {
        await api.approveEnrollmentRequest(token, request.id);
        toast(
          'success',
          `Approved ${request.hostname ?? 'the endpoint'}. It will finish setup on its own.`,
        );
      } else {
        await api.denyEnrollmentRequest(token, request.id);
        toast('success', 'Request denied. Nothing was issued.');
      }
      await load();
      onDecided?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not record the decision.');
    } finally {
      setDeciding(null);
    }
  };

  return (
    <section className="mt-6" aria-label="Machines awaiting approval">
      <h3 className="text-sm font-semibold">Awaiting approval</h3>
      <p className="mt-1 text-[13px] leading-relaxed text-muted">
        These machines have asked to enrol. Approve one only if its code matches the code shown on
        that machine — in its Vulna tray icon, or in the installer. The name a machine reports is
        not proof of anything; the code is.
      </p>
      {error && <InlineError message={error} className="mt-3" />}

      <ul className="mt-3 space-y-2">
        {requests.map((request) => (
          <li
            key={request.id}
            className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border px-3 py-2"
          >
            <div className="min-w-0">
              <div className="font-mono text-base font-semibold tracking-widest">
                {request.verification_code}
              </div>
              <div className="mt-0.5 truncate text-xs text-muted">
                {request.hostname ?? 'unnamed'}
                {request.source_ip && ` · from ${request.source_ip}`}
                {` · asked ${formatWhenFull(request.created_at)}`}
              </div>
            </div>
            <div className="flex gap-2">
              <Button
                variant="primary"
                loading={deciding === request.id}
                onClick={() => void decide(request, true)}
              >
                <Check size={14} aria-hidden /> Approve
              </Button>
              <Button
                variant="ghost"
                disabled={deciding === request.id}
                onClick={() => void decide(request, false)}
              >
                <X size={14} aria-hidden /> Deny
              </Button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
