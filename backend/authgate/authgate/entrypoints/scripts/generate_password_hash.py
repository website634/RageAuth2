"\nPassword Hash Generator\n\nThis script generates a password hash suitable for use with the ADMIN_PASSWORD\nenvironment variable in the Authgate selfhosted application.\n\nUsage:\n    python generate_password_hash.py YOUR_PASSWORD\n    or\n    python -m authgate.entrypoints.scripts.generate_password_hash YOUR_PASSWORD\n\nIf no password is provided, it will prompt for one interactively.\n"

import argparse
import logging
from getpass import getpass
from authgate.adapters.password_hasher import PasslibHasher


def main():
    logging.getLogger("passlib").setLevel(logging.ERROR)
    parser = argparse.ArgumentParser(
        description="Generate a password hash for the ADMIN_PASSWORD environment variable."
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="The password to hash. If not provided, you will be prompted to enter it securely.",
    )
    args = parser.parse_args()
    hasher = PasslibHasher()
    if args.password:
        password = args.password
    else:
        password = getpass("Enter password to hash: ")
    password_hash = hasher.get_password_hash(password)
    print(f"\nPassword hash for ADMIN_PASSWORD:\n{password_hash}")
    print("\nUse this hash in your environment variables or .env file.")


if __name__ == "__main__":
    main()
