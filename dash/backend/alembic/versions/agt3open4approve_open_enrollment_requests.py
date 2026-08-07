"""interactive enrolment requests awaiting approval

Adds the request a machine submits when nobody is present to supply a token, and
the per-site switch that allows it. The switch defaults to off: open enrolment
makes an unauthenticated endpoint reachable, so it is a decision taken for a site
during a rollout rather than a standing state.

Revision ID: agt3open4approve
Revises: agt2bulk3revoke
Create Date: 2026-08-06 00:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'agt3open4approve'
down_revision: str | None = 'agt2bulk3revoke'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_REQUEST_STATUS = sa.Enum(
    'pending', 'approved', 'denied', 'expired',
    name='enrollmentrequeststatus', native_enum=False, length=16,
)
_PROBE_KIND = sa.Enum('scout', 'agent', name='probekind', native_enum=False, length=16)


def upgrade() -> None:
    op.create_table(
        'enrollment_requests',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('organization_id', sa.Uuid(), nullable=False),
        sa.Column('site_id', sa.Uuid(), nullable=False),
        sa.Column('status', _REQUEST_STATUS, nullable=False),
        sa.Column('probe_kind', _PROBE_KIND, nullable=False, server_default='agent'),
        sa.Column('csr_pem', sa.Text(), nullable=False),
        sa.Column('certificate_pem', sa.Text(), nullable=True),
        sa.Column('public_key_fingerprint', sa.String(64), nullable=False),
        sa.Column('verification_code', sa.String(16), nullable=False),
        sa.Column('hostname', sa.String(255), nullable=True),
        sa.Column('source_ip', sa.String(64), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('decided_by', sa.Uuid(), nullable=True),
        sa.Column('probe_id', sa.Uuid(), nullable=True),
        # CreatedAtMixin leaves this to the database, so the default has to exist
        # here. Without it an insert fails on a migrated database while passing in
        # tests, which build their tables from the models instead.
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.text('(CURRENT_TIMESTAMP)'),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['site_id'], ['sites.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['decided_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'ix_enrollment_requests_organization_id', 'enrollment_requests', ['organization_id']
    )
    op.create_index('ix_enrollment_requests_site_id', 'enrollment_requests', ['site_id'])
    op.create_index('ix_enrollment_requests_status', 'enrollment_requests', ['status'])
    op.create_index(
        'ix_enrollment_requests_public_key_fingerprint',
        'enrollment_requests',
        ['public_key_fingerprint'],
    )

    with op.batch_alter_table('sites', schema=None) as batch_op:
        # Off for every existing site: enabling it is an explicit act.
        batch_op.add_column(
            sa.Column(
                'allow_open_enrollment', sa.Boolean(), nullable=False, server_default=sa.false()
            )
        )


def downgrade() -> None:
    with op.batch_alter_table('sites', schema=None) as batch_op:
        batch_op.drop_column('allow_open_enrollment')
    op.drop_index('ix_enrollment_requests_public_key_fingerprint', 'enrollment_requests')
    op.drop_index('ix_enrollment_requests_status', 'enrollment_requests')
    op.drop_index('ix_enrollment_requests_site_id', 'enrollment_requests')
    op.drop_index('ix_enrollment_requests_organization_id', 'enrollment_requests')
    op.drop_table('enrollment_requests')
