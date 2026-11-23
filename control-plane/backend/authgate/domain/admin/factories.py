from uuid import UUID
from . import model


def admin_factory(id):
    default_settings = model.AdminSettings("Etc/UTC", "MM/DD/YYYY", "1:00pm")
    return model.Admin(id, default_settings, False)
