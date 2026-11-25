from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field, SecretStr


class Credential(BaseModel):

    id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    name: str = Field(min_length=1)
    url: str = Field(min_length=1)
    username: str
    password: SecretStr
    notes: SecretStr = Field(
        default_factory=lambda: SecretStr("")
    )

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(
            timezone.utc
        )
    )

    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(
            timezone.utc
        )
    )
