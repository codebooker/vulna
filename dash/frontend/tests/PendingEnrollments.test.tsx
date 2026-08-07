import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AuthProvider } from '../src/auth/AuthProvider';
import { PendingEnrollments } from '../src/components/PendingEnrollments';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const REQUEST = {
  id: 'r1',
  site_id: 's1',
  status: 'pending',
  probe_kind: 'agent',
  verification_code: '7425-139A',
  public_key_fingerprint: '7425139abc',
  hostname: 'FINANCE-PC-04',
  source_ip: '10.1.1.50',
  expires_at: '2026-07-09T02:00:00Z',
  created_at: '2026-07-09T01:00:00Z',
  decided_at: null,
  probe_id: null,
};

function stubFetch(requests: unknown[], onDecision?: (url: string) => void) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({
          id: 'u1',
          email: 'a@example.com',
          full_name: null,
          role: 'administrator',
          organization_id: 'o1',
          is_active: true,
        });
      }
      if (url.includes('/approve') || url.includes('/deny')) {
        onDecision?.(url);
        return jsonResponse({
          ...REQUEST,
          status: url.includes('/approve') ? 'approved' : 'denied',
        });
      }
      if (url.includes('/api/v1/probes/enrollment-requests')) {
        expect(init?.method ?? 'GET').toBe('GET');
        return jsonResponse({ items: requests, total: requests.length, limit: 50, offset: 0 });
      }
      return jsonResponse({}, 404);
    }),
  );
}

function renderComponent() {
  return render(
    <AuthProvider>
      <PendingEnrollments siteId="s1" />
    </AuthProvider>,
  );
}

describe('PendingEnrollments', () => {
  beforeEach(() => {
    localStorage.setItem('vulna.token', 'tok123');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('shows the verification code an administrator has to match', async () => {
    stubFetch([REQUEST]);
    renderComponent();

    // The code is the evidence. If it is not on screen there is nothing to check
    // a waiting machine against, and approving becomes a guess.
    expect(await screen.findByText('7425-139A')).toBeInTheDocument();
    expect(screen.getByText(/FINANCE-PC-04/)).toBeInTheDocument();
    expect(screen.getByText(/10\.1\.1\.50/)).toBeInTheDocument();
  });

  it('approves a request and removes it from the list', async () => {
    const decisions: string[] = [];
    let remaining: unknown[] = [REQUEST];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/auth/me')) {
          return jsonResponse({
            id: 'u1',
            email: 'a@example.com',
            full_name: null,
            role: 'administrator',
            organization_id: 'o1',
            is_active: true,
          });
        }
        if (url.includes('/approve')) {
          decisions.push(url);
          remaining = [];
          return jsonResponse({ ...REQUEST, status: 'approved', probe_id: 'p1' });
        }
        if (url.includes('/api/v1/probes/enrollment-requests')) {
          return jsonResponse({ items: remaining, total: remaining.length, limit: 50, offset: 0 });
        }
        return jsonResponse({}, 404);
      }),
    );
    renderComponent();

    fireEvent.click(await screen.findByRole('button', { name: /approve/i }));

    await waitFor(() => expect(decisions).toHaveLength(1));
    expect(decisions[0]).toContain('/api/v1/probes/enrollment-requests/r1/approve');
    await waitFor(() => expect(screen.queryByText('7425-139A')).not.toBeInTheDocument());
  });

  it('denies a request without issuing anything', async () => {
    const decisions: string[] = [];
    stubFetch([REQUEST], (url) => decisions.push(url));
    renderComponent();

    fireEvent.click(await screen.findByRole('button', { name: /deny/i }));

    await waitFor(() => expect(decisions).toHaveLength(1));
    expect(decisions[0]).toContain('/deny');
  });

  it('renders nothing when no machine is waiting', async () => {
    stubFetch([]);
    const { container } = renderComponent();
    // An empty section would be permanent furniture on a page where waiting
    // machines are the exception, not the rule.
    await waitFor(() => expect(container.querySelector('section')).toBeNull());
  });
});
