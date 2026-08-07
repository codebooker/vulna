"""multi-use, optionally non-expiring, revocable enrollment tokens

Rolling out a fleet of agents needs one token redeemed by many hosts, so this adds
an enrollment cap (NULL = unlimited), a redemption counter, and revocation. It also
relaxes ``expires_at`` to nullable for a token that never ages out.

Existing tokens keep exactly their present behavior: ``max_enrollments`` defaults
to 1, and any token already consumed is backfilled to a count of 1 so it stays
spent rather than becoming redeemable again.

Revision ID: agt2bulk3revoke
Revises: agt1kind2self
Create Date: 2026-08-05 00:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'agt2bulk3revoke'
down_revision: str | None = 'agt1kind2self'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table('enrollment_tokens', schema=None) as batch_op:
        # 0 means unlimited; see EnrollmentToken.max_enrollments for why this is an
        # integer sentinel rather than NULL.
        batch_op.add_column(
            sa.Column('max_enrollments', sa.Integer(), nullable=False, server_default='1')
        )
        batch_op.add_column(
            sa.Column('enrollment_count', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.add_column(sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('revoked_by', sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_foreign_key(
            'fk_enrollment_tokens_revoked_by_users',
            'users',
            ['revoked_by'],
            ['id'],
            ondelete='SET NULL',
        )
        # A token that never expired is only possible from here on; existing rows
        # all carry a timestamp, so relaxing the constraint changes nothing for them.
        batch_op.alter_column(
            'expires_at', existing_type=sa.DateTime(timezone=True), nullable=True
        )

    # A token already redeemed must stay spent. Without this backfill the new
    # count of 0 against a cap of 1 would make every historical token live again.
    op.execute(
        sa.text(
            "UPDATE enrollment_tokens "
            "SET enrollment_count = 1, last_used_at = used_at "
            "WHERE used_at IS NOT NULL"
        )
    )


def downgrade() -> None:
    with op.batch_alter_table('enrollment_tokens', schema=None) as batch_op:
        batch_op.alter_column(
            'expires_at', existing_type=sa.DateTime(timezone=True), nullable=False
        )
        batch_op.drop_constraint('fk_enrollment_tokens_revoked_by_users', type_='foreignkey')
        batch_op.drop_column('last_used_at')
        batch_op.drop_column('revoked_by')
        batch_op.drop_column('revoked_at')
        batch_op.drop_column('enrollment_count')
        batch_op.drop_column('max_enrollments')
