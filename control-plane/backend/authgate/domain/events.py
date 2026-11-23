from dataclasses import dataclass, field
from uuid import UUID, uuid4


@dataclass
class Event:
    event_id: UUID = field(default_factory=uuid4, init=False)
    correlation_id: UUID | None = field(default=None, init=False)
