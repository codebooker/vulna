"""probe kind discriminator and agent-kind enrollment tokens

Adds the ``kind`` discriminator that separates a network-scoped Scout from a
self-scoped VulnaAgent, plus the matching ``probe_kind`` on enrollment tokens so
a token can only ever be redeemed for the kind it was minted for.

Both columns default to ``scout`` with a server default, so every existing probe
and token keeps precisely the authority it already had.

Revision ID: agt1kind2self
Revises: sec1tenant2rls
Create Date: 2026-08-05 00:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'agt1kind2self'
down_revision: str | None = 'sec1tenant2rls'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Mirrors app.models.enums.ProbeKind. Spelled out here because a migration must
# not drift when the application enum later gains a member.
_PROBE_KIND = sa.Enum('scout', 'agent', name='probekind', native_enum=False, length=16)


def upgrade() -> None:
    with op.batch_alter_table('probes', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('kind', _PROBE_KIND, nullable=False, server_default='scout')
        )
        batch_op.create_index('ix_probes_kind', ['kind'], unique=False)

    with op.batch_alter_table('enrollment_tokens', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('probe_kind', _PROBE_KIND, nullable=False, server_default='scout')
        )


def downgrade() -> None:
    with op.batch_alter_table('enrollment_tokens', schema=None) as batch_op:
        batch_op.drop_column('probe_kind')

    with op.batch_alter_table('probes', schema=None) as batch_op:
        batch_op.drop_index('ix_probes_kind')
        batch_op.drop_column('kind')
