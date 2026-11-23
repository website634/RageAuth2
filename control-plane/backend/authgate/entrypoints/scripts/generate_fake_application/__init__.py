import logging
import random
from datetime import UTC, datetime
from uuid import uuid4
import freezegun
from dateutil.relativedelta import relativedelta
from faker import Faker
from tests import factories as fa
from authgate.domain import protection
from authgate.service_layer.unit_of_work import AbstractUnitOfWork
from .usernames import USERNAMES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
fake = Faker()
VARIABLES = [
    ("API_ENDPOINT", "https://api.myapp.io/v2", False),
    ("CDN_URL", "https://cdn.myapp.io", True),
    ("VERSION", "2.4.1", True),
    ("MIN_CLIENT_VERSION", "2.0.0", True),
    ("MAINTENANCE_MODE", "false", True),
    ("FEATURE_CLOUD_SYNC", "enabled", False),
    ("FEATURE_ANALYTICS", "enabled", False),
    ("UPDATE_CHECK_URL", "https://updates.myapp.io/check", True),
    ("DISCORD_INVITE", "https://discord.gg/myapp", True),
    ("ANNOUNCEMENT", "New update available! Check out the changelog.", True),
]
FILES = [
    ("config.json", "application/json", True, "default_config.json"),
    ("loader.dll", "application/octet-stream", False, "loader_v2.4.1.dll"),
    ("signatures.dat", "application/octet-stream", False, "signatures_20241201.dat"),
    ("changelog.txt", "text/plain", True, "CHANGELOG.txt"),
    ("license_terms.pdf", "application/pdf", True, "license_terms_v3.pdf"),
]


def run_generate_fake_application(uow):
    logger.info("Started generating fake application")
    app = fa.ApplicationFactory(uow=uow, name="Auto Grabber ")
    logger.info(f"Created application_id {app.id}")
    with uow:
        for var_name, var_value, is_public in VARIABLES:
            app.add_variable(var_name, var_value, is_public)
        uow.applications.add(app)
        uow.commit()
    logger.info(f"Added {len(VARIABLES)} variables")
    files = []
    with uow:
        for name, mime_type, is_public, original_filename in FILES:
            file = protection.model.File(
                id=uuid4(),
                application_id=app.id,
                name=name,
                is_public=is_public,
                processing_status=protection.model.ProcessingStatus.COMPLETED,
                mime_type=mime_type,
                original_filename=original_filename,
                store_encrypted=not is_public,
                size_bytes=random.randint(1024, 1024 * 1024),
                storage_path=f"storage/{app.id}/{uuid4()}.bin",
                storage_status=(
                    protection.model.StorageStatus.STORED_ENCRYPTED
                    if not is_public
                    else protection.model.StorageStatus.STORED_PLAIN
                ),
            )
            files.append(file)
            uow.files.add(file)
        uow.commit()
    logger.info(f"Created {len(files)} files")
    users = []
    for u in USERNAMES:
        users.append(fa.UserFactory.create(username=u, application=app, uow=uow))
    activate_licenses = [False, True, True, True] + [
        random.randrange(0, 4) > 1 for _ in range(0, 75)
    ]
    licenses = []
    for u, activate_license in zip(users, activate_licenses):
        if activate_license:
            num_activations = random.randrange(2, 6)
            user_licenses = fa.LicenseFactory.build_batch(
                num_activations, limited_to_minutes=60 * 24 * 30, application=app
            )
            for i, l in enumerate(user_licenses):
                activated_at = datetime.now() - relativedelta(
                    months=num_activations - (i + 1), days=1
                )
                with freezegun.freeze_time(activated_at):
                    protection.model.activate_license(l, u)
            assert u.membership.is_active
            licenses.extend(user_licenses)
    for u in users:
        if u.membership.is_active:
            num_devices = random.randint(1, min(3, u.allowed_number_of_devices + 2))
            for _ in range(num_devices):
                hardware_id = fake.hexify(
                    "^^^^^^^^-^^^^-^^^^-^^^^-^^^^^^^^^^^^"
                ).upper()
                gpu_hardware_id = f"GPU-{fake.hexify('^^^^^^^^^^^^^^^^').upper()}"
                device = protection.model.Device(
                    id=uuid4(),
                    user_id=u.id,
                    application_id=app.id,
                    hardware_id=hardware_id,
                    gpu_hardware_id=gpu_hardware_id,
                    registered_at=datetime.now(UTC)
                    - relativedelta(days=random.randint(1, 90)),
                )
                u.registered_devices.append(device)
            num_ips = random.randint(1, 5)
            for _ in range(num_ips):
                ip = fake.ipv4_public()
                known_ip = protection.model.KnownIpAddress(
                    id=uuid4(),
                    user_id=u.id,
                    application_id=app.id,
                    ip_address=ip,
                    last_seen_at=datetime.now(UTC)
                    - relativedelta(days=random.randint(0, 30)),
                )
                u.known_ip_addresses.append(known_ip)
    user_variables = []
    for u in users:
        if u.membership.is_active:
            preferences_var = protection.model.UserVariable(
                id=uuid4(),
                application_id=app.id,
                user_id=u.id,
                name="preferences",
                value=f'{"theme": "{random.choice(["dark","light"])}", "language": "{random.choice(["en","de","fr","es"])}", "notifications": {str(random.choice([True,False])).lower()}} ',
            )
            user_variables.append(preferences_var)
            beta_access_var = protection.model.UserVariable(
                id=uuid4(),
                application_id=app.id,
                user_id=u.id,
                name="beta_access",
                value=random.choice(["true", "false"]),
            )
            user_variables.append(beta_access_var)
            avatar_url_var = protection.model.UserVariable(
                id=uuid4(),
                application_id=app.id,
                user_id=u.id,
                name="avatar_url",
                value=f"https://api.dicebear.com/7.x/avataaars/svg?seed={fake.user_name()}",
            )
            user_variables.append(avatar_url_var)
    with uow:
        for u in users:
            uow.users.add(u)
        for l in licenses:
            uow.licenses.add(l)
        for uv in user_variables:
            uow.user_variables.add(uv)
        uow.commit()
    logger.info(
        f"Created {len(users)} username/password users with {len(licenses)} license activations"
    )
    logger.info(f"Created {len(user_variables)} user variables")
    license_code_users = []
    for _ in range(5):
        license = fa.LicenseFactory.create(
            application=app,
            is_credentials_license=True,
            limited_to_minutes=60 * 24 * 30,
            uow=uow,
        )
        user = fa.create_license_code_user(app, license, uow=uow)
        license_code_users.append(user)
    logger.info(
        f"Created {len(license_code_users)} license code users with 1 license activation each"
    )
    bans = []
    ban_reasons = [
        "Sharing license with multiple users",
        "Automated abuse detected",
        "Terms of service violation",
        "Chargeback/refund abuse",
        "Suspicious activity pattern",
    ]
    users_to_ban = random.sample(
        [u for u in users if u.membership.is_active], min(3, len(users))
    )
    for user in users_to_ban:
        reason = random.choice(ban_reasons)
        ban = protection.model.Ban(
            id=uuid4(),
            application_id=app.id,
            type=protection.model.BanType.USER,
            identifier=str(user.id),
            decisions=[],
            is_deleted=False,
        )
        ban.report(reason, protection.model.DecidedBy.ADMIN)
        bans.append(ban)
    for _ in range(5):
        ip = fake.ipv4_public()
        reason = random.choice(ban_reasons)
        ban = protection.model.Ban(
            id=uuid4(),
            application_id=app.id,
            type=protection.model.BanType.IP_ADDRESS,
            identifier=ip,
            decisions=[],
            is_deleted=False,
        )
        ban.report(reason, protection.model.DecidedBy.SYSTEM)
        bans.append(ban)
    for _ in range(3):
        hardware_id = f"{fake.hexify("^^^^^^^^-^^^^-^^^^-^^^^-^^^^^^^^^^^^").upper()}"
        reason = random.choice(ban_reasons)
        ban = protection.model.Ban(
            id=uuid4(),
            application_id=app.id,
            type=protection.model.BanType.HARDWARE_ID,
            identifier=hardware_id,
            decisions=[],
            is_deleted=False,
        )
        ban.report(reason, protection.model.DecidedBy.ADMIN)
        bans.append(ban)
    with uow:
        for ban in bans:
            uow.bans.add(ban)
        uow.commit()
    logger.info(f"Created {len(bans)} bans")
    unused_licenses = []
    with uow:
        for _ in range(3):
            license = fa.LicenseFactory.build(application=app, limited_to_minutes=None)
            unused_licenses.append(license)
            uow.licenses.add(license)
        for _ in range(10):
            license = fa.LicenseFactory.build(
                application=app, limited_to_minutes=60 * 24 * 30
            )
            unused_licenses.append(license)
            uow.licenses.add(license)
        for _ in range(5):
            license = fa.LicenseFactory.build(
                application=app, limited_to_minutes=60 * 24 * 7
            )
            unused_licenses.append(license)
            uow.licenses.add(license)
        uow.commit()
    logger.info(f"Created {len(unused_licenses)} unused licenses in the license pool")
    logger.info("Generating fake application finished")
    logger.info(f"Application: {app.id} / {app.name}")
