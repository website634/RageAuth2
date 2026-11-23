"Script to import KeyAuth users with their subscriptions."

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4
from authgate.domain.protection import factories, model
from authgate.service_layer.unit_of_work import AbstractUnitOfWork
from . import uow_factory


def calculate_minutes_until_expiry(expiry_timestamp):
    try:
        expiry_datetime = datetime.fromtimestamp(int(expiry_timestamp), UTC)
        now = datetime.now(UTC)
        if expiry_datetime <= now:
            return
        delta = expiry_datetime - now
        return int(delta.total_seconds() / 60)
    except (ValueError, TypeError):
        return


def extract_user_subscription_data(keyauth_data):
    user_subscriptions = {}
    for subscription in keyauth_data.get("subscription", []):
        username = subscription.get("user")
        if username:
            user_subscriptions[username] = {
                "subscription_name": subscription.get("subscription"),
                "expiry": subscription.get("expiry"),
                "paused": subscription.get("paused", 0),
            }
    return user_subscriptions


def import_keyauth_users(json_file_path, application_id, uow):
    try:
        with open(json_file_path, "r") as f:
            keyauth_data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Error reading JSON file: {e}")
        return 0, 0
    user_subscriptions = extract_user_subscription_data(keyauth_data)
    imported_count = 0
    skipped_count = 0
    with uow:
        for user_data in keyauth_data.get("users", []):
            username = user_data.get("username")
            if not username:
                skipped_count += 1
                continue
            subscription_info = user_subscriptions.get(username)
            if not subscription_info:
                print(f"No subscription found for user: {username}")
                skipped_count += 1
                continue
            if subscription_info.get("paused", 0) != 0:
                print(f"Skipping paused subscription for user: {username}")
                skipped_count += 1
                continue
            expiry_timestamp = subscription_info.get("expiry")
            if not expiry_timestamp:
                print(f"No expiry timestamp for user: {username}")
                skipped_count += 1
                continue
            minutes_until_expiry = calculate_minutes_until_expiry(expiry_timestamp)
            if minutes_until_expiry is None:
                print(f"Subscription already expired for user: {username}")
                skipped_count += 1
                continue
            try:
                license_code = username
                license = factories.license_factory(
                    id=uuid4(),
                    application_id=application_id,
                    code=license_code,
                    is_credentials_license=True,
                    limited_to_minutes=minutes_until_expiry,
                )
                license_code_credentials = factories.license_code_credentials_factory(
                    license
                )
                user = factories.user_factory(
                    uuid4(), application_id, license_code_credentials
                )
                model.activate_license(license, user)
                uow.licenses.add(license)
                uow.users.add(user)
                print(
                    f"Imported user: {username} with {minutes_until_expiry} minutes remaining"
                )
                imported_count += 1
            except Exception as e:
                print(f"Error importing user {username}: {e}")
                skipped_count += 1
                continue
        uow.commit()
    return imported_count, skipped_count


def main():
    if len(sys.argv) != 3:
        print("Usage: python import_keyauth_users.py <json_file_path> <application_id>")
        print(
            "Example: python import_keyauth_users.py /path/to/KeyAuthUsers.json 123e4567-e89b-12d3-a456-426614174000"
        )
        sys.exit(1)
    json_file_path = sys.argv[1]
    application_id_str = sys.argv[2]
    try:
        application_id = UUID(application_id_str)
    except ValueError:
        print(f"Invalid application ID: {application_id_str}")
        sys.exit(1)
    if not Path(json_file_path).exists():
        print(f"File not found: {json_file_path}")
        sys.exit(1)
    print(f"Starting import from: {json_file_path}")
    print(f"Application ID: {application_id}")
    imported_count, skipped_count = import_keyauth_users(
        json_file_path, application_id, uow_factory()
    )
    print(f"\nImport completed:")
    print(f"  Imported: {imported_count} users")
    print(f"  Skipped: {skipped_count} users")


if __name__ == "__main__":
    main()
