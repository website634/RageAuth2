import argparse
import base64
import secrets
import sys
from pathlib import Path


def get_project_paths(target_project_root=None):
    """Get project paths, using target_project_root if provided, otherwise derive from script location."""
    if target_project_root:
        project_root = Path(target_project_root).absolute()
    else:
        script_dir = Path(__file__).parent.absolute()
        project_root = script_dir.parent

    docker_dir = project_root / "docker"
    env_file_path = docker_dir / ".env"

    return docker_dir, env_file_path


def hash_password(password):
    try:
        import bcrypt

        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")
    except ImportError:
        print("Error: Could not import bcrypt. Make sure bcrypt is installed.")
        sys.exit(1)


def prompt_user(description, default=None, required=False):
    """Prompt user for input with optional default value."""
    if default:
        prompt = f"{description} ({default}): "
    else:
        prompt = f"{description}: "

    while True:
        user_input = input(prompt).strip()
        if not user_input:
            if default is not None:
                return default
            elif required:
                print("This field is required. Please enter a value.")
                continue
            else:
                return ""
        return user_input


def generate_secret():
    """Generate a secure random hex string for secrets."""
    return secrets.token_hex(32)


def generate_file_crypto_master_key_b64():
    """Generate a secure random base64-encoded string for file encryption."""
    return base64.b64encode(secrets.token_bytes(32)).decode("utf-8")


def read_existing_env(env_file_path):
    """Read existing environment variables from .env file."""
    existing_vars = {}
    if env_file_path.exists():
        with open(env_file_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    value = value.strip("'\"")
                    existing_vars[key] = value
    return existing_vars


def append_env_var(key, value, env_file_path):
    """Append a single environment variable to the .env file."""
    with open(env_file_path, "a") as f:
        if key == "ADMIN_PASSWORD":
            f.write(f"{key}='{value}'\n")
        else:
            f.write(f"{key}={value}\n")


def main():
    parser = argparse.ArgumentParser(description="Setup Authgate environment variables")
    parser.add_argument(
        "--target-dir",
        help="Target project root directory (if different from script location)",
    )
    args = parser.parse_args()

    print("Setting up Authgate environment variables...")

    docker_dir, env_file_path = get_project_paths(args.target_dir)

    if not docker_dir.exists():
        print(f"Error: Docker directory not found at {docker_dir}")
        sys.exit(1)

    existing_vars = read_existing_env(env_file_path)
    new_vars_added = False

    if env_file_path.exists():
        print(f"Found existing .env file at {env_file_path}")
        print("Only missing variables will be added.")
    else:
        print(f"Creating new .env file at {env_file_path}")


    if "POSTGRES_DB" not in existing_vars:
        postgres_db = prompt_user("Database name", default="authgate-prod")
        append_env_var("POSTGRES_DB", postgres_db, env_file_path)
        new_vars_added = True

    if "POSTGRES_USER" not in existing_vars:
        postgres_user = prompt_user("Database username", default="postgres")
        append_env_var("POSTGRES_USER", postgres_user, env_file_path)
        new_vars_added = True

    if "POSTGRES_PASSWORD" not in existing_vars:
        postgres_password_input = prompt_user(
            "Database password (leave blank to auto-generate)"
        )
        postgres_password = (
            postgres_password_input if postgres_password_input else generate_secret()
        )
        append_env_var("POSTGRES_PASSWORD", postgres_password, env_file_path)
        new_vars_added = True

    if "POSTGRES_DATA_PATH" not in existing_vars:
        postgres_data_path = prompt_user(
            "Host path for storing PostgreSQL data", default="./postgres-data"
        )
        append_env_var("POSTGRES_DATA_PATH", postgres_data_path, env_file_path)
        new_vars_added = True

    if "REDIS_PASSWORD" not in existing_vars:
        redis_password_input = prompt_user(
            "Redis password (leave blank to auto-generate)"
        )
        redis_password = (
            redis_password_input if redis_password_input else generate_secret()
        )
        append_env_var("REDIS_PASSWORD", redis_password, env_file_path)
        new_vars_added = True

    if "REDIS_DATA_PATH" not in existing_vars:
        redis_data_path = prompt_user(
            "Host path for storing Redis data", default="./redis-data"
        )
        append_env_var("REDIS_DATA_PATH", redis_data_path, env_file_path)
        new_vars_added = True

    if "ADMIN_USERNAME" not in existing_vars:
        admin_username = prompt_user("Admin user username", default="admin")
        append_env_var("ADMIN_USERNAME", admin_username, env_file_path)
        new_vars_added = True

    if "ADMIN_PASSWORD" not in existing_vars:
        admin_password = prompt_user("Admin user password", required=True)
        hashed_password = hash_password(admin_password)
        append_env_var("ADMIN_PASSWORD", hashed_password, env_file_path)
        new_vars_added = True

    if "SECRET_KEY" not in existing_vars:
        secret_key_input = prompt_user(
            "Application secret key (leave blank to auto-generate)"
        )
        secret_key = secret_key_input if secret_key_input else generate_secret()
        append_env_var("SECRET_KEY", secret_key, env_file_path)
        new_vars_added = True

    if "DATABASE_ECHO" not in existing_vars:
        append_env_var("DATABASE_ECHO", "false", env_file_path)
        new_vars_added = True

    if "FILE_STORAGE_PATH" not in existing_vars:
        file_storage_path = prompt_user(
            "Host path for storing uploaded files", default="./uploaded-files"
        )
        append_env_var("FILE_STORAGE_PATH", file_storage_path, env_file_path)
        new_vars_added = True

    if "FILE_CRYPTO_MASTER_KEY_B64" not in existing_vars:
        file_crypto_master_key_b64 = prompt_user(
            "Base64-encoded master key for file encryption (leave blank to auto-generate)"
        )
        file_crypto_master_key_b64 = (
            file_crypto_master_key_b64
            if file_crypto_master_key_b64
            else generate_file_crypto_master_key_b64()
        )
        append_env_var(
            "FILE_CRYPTO_MASTER_KEY_B64", file_crypto_master_key_b64, env_file_path
        )
        new_vars_added = True

    if "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64" not in existing_vars:
        request_signing_key_crypto_master_key_b64 = prompt_user(
            "Base64-encoded master key for request signing key encryption (leave blank to auto-generate)"
        )
        request_signing_key_crypto_master_key_b64 = (
            request_signing_key_crypto_master_key_b64
            if request_signing_key_crypto_master_key_b64
            else generate_file_crypto_master_key_b64()
        )
        append_env_var(
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            request_signing_key_crypto_master_key_b64,
            env_file_path,
        )
        new_vars_added = True

    if "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64" not in existing_vars:
        response_signing_key_crypto_master_key_b64 = prompt_user(
            "Base64-encoded master key for response signing key encryption (leave blank to auto-generate)"
        )
        response_signing_key_crypto_master_key_b64 = (
            response_signing_key_crypto_master_key_b64
            if response_signing_key_crypto_master_key_b64
            else generate_file_crypto_master_key_b64()
        )
        append_env_var(
            "RESPONSE_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
            response_signing_key_crypto_master_key_b64,
            env_file_path,
        )
        new_vars_added = True

    if "DOMAIN_NAME" not in existing_vars:
        domain_name = prompt_user(
            "Your domain name for the application (e.g., example.com)", required=True
        )
        append_env_var("DOMAIN_NAME", domain_name, env_file_path)
        new_vars_added = True

        if "PUBLIC_URL" not in existing_vars:
            public_url = f"https://{domain_name}"
            append_env_var("PUBLIC_URL", public_url, env_file_path)

        if "DOCS_URL" not in existing_vars:
            docs_url = f"https://{domain_name}/documentation"
            append_env_var("DOCS_URL", docs_url, env_file_path)
    elif "PUBLIC_URL" not in existing_vars:
        domain_name = existing_vars["DOMAIN_NAME"]
        public_url = f"https://{domain_name}"
        append_env_var("PUBLIC_URL", public_url, env_file_path)
        new_vars_added = True

    if "DOCS_URL" not in existing_vars:
        domain_name = existing_vars.get("DOMAIN_NAME") or prompt_user(
            "Your domain name for the application (e.g., example.com)", required=True
        )
        docs_url = f"https://{domain_name}/documentation"
        append_env_var("DOCS_URL", docs_url, env_file_path)
        new_vars_added = True

    if "AUTH_SECRET" not in existing_vars:
        auth_secret_input = prompt_user(
            "Secret key for NextAuth (leave blank to auto-generate)"
        )
        auth_secret = auth_secret_input if auth_secret_input else generate_secret()
        append_env_var("AUTH_SECRET", auth_secret, env_file_path)
        new_vars_added = True

    if "ENABLE_HTTPS" not in existing_vars:
        append_env_var("ENABLE_HTTPS", "true", env_file_path)
        new_vars_added = True

    if "MAX_FILE_UPLOAD_SIZE" not in existing_vars:
        max_file_upload_size = prompt_user(
            "Maximum file upload size for nginx", default="512M"
        )
        append_env_var("MAX_FILE_UPLOAD_SIZE", max_file_upload_size, env_file_path)
        new_vars_added = True

    if new_vars_added:
        print(f"New environment variables added to {env_file_path}")
    else:
        print("All required environment variables already exist. No changes made.")


if __name__ == "__main__":
    main()
