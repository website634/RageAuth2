from __future__ import annotations
from dataclasses import dataclass
from uuid import UUID
from . import exceptions


class Admin:
    def __init__(self, id, settings, is_onboarded):
        self.id = id
        self.settings = settings
        self.is_onboarded = is_onboarded
        self.events = []


@dataclass
class AdminSettings:
    def __init__(self, time_zone, date_format, time_format):
        self.time_zone = time_zone
        self.date_format = date_format
        self.time_format = time_format


def onboard_admin(admin, inferred_settings):
    if admin.is_onboarded:
        raise exceptions.AlreadyOnboarded()
    admin.settings = inferred_settings
    admin.is_onboarded = True
