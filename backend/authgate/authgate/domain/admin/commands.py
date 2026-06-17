from dataclasses import dataclass
from authgate.domain.commands import Command
from .model import AdminSettings


@dataclass
class UpdateAdminSettings(Command):
    time_zone: str
    date_format: str
    time_format: str


@dataclass
class OnboardAdmin(Command):
    inferred_settings: AdminSettings
