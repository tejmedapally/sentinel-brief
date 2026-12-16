"""UserAccount — data-model.md"""

from pydantic import BaseModel, ConfigDict, Field

from sentinel_brief.models.enums import UserRole


class UserAccount(BaseModel):
    """Seeded login identity. password_hash must never be returned by API."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=1, description="data-model.md UserAccount.user_id")
    username: str = Field(..., min_length=1, description="data-model.md UserAccount.username")
    password_hash: str = Field(
        ..., min_length=1, description="data-model.md UserAccount.password_hash"
    )
    display_name: str = Field(
        ..., min_length=1, description="data-model.md UserAccount.display_name"
    )
    role: UserRole = Field(..., description="data-model.md UserAccount.role")


class UserPublic(BaseModel):
    """API-safe user profile (no password_hash)."""

    model_config = ConfigDict(extra="forbid")

    user_id: str
    username: str
    display_name: str
    role: UserRole

    @classmethod
    def from_account(cls, account: UserAccount) -> "UserPublic":
        return cls(
            user_id=account.user_id,
            username=account.username,
            display_name=account.display_name,
            role=account.role,
        )
