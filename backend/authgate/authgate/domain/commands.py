from dataclasses import dataclass, field
from uuid import UUID, uuid4


@dataclass
class Command:
    correlation_id: UUID = field(default_factory=uuid4, init=False)
