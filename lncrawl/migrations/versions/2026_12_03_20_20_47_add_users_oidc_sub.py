"""add users oidc_sub

Revision ID: ccf2ce844f71
Revises: 064c024aa744
Create Date: 2026-12-03 20:20:47.326553
"""

from typing import Sequence, Union

from alembic import op
import sqlmodel as sa
from sqlmodel.sql.sqltypes import AutoString

# revision identifiers, used by Alembic.
revision: str = "ccf2ce844f71"
down_revision: Union[str, Sequence[str], None] = "064c024aa744"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column("users", sa.Column("oidc_sub", AutoString(), nullable=True))
    op.create_index("ix_users_oidc_sub", "users", ["oidc_sub"], unique=True)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_users_oidc_sub", table_name="users")
    op.drop_column("users", "oidc_sub")
