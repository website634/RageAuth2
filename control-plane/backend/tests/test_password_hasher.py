import bcrypt
import os

from authgate.adapters.password_hasher import PasslibHasher
from authgate.entrypoints.scripts.hash_password_file import main


def test_new_passwords_use_argon2id_and_support_long_values():
    hasher = PasslibHasher()
    password = "correct horse battery staple" * 5

    password_hash = hasher.get_password_hash(password)

    assert password_hash.startswith("$argon2id$")
    assert hasher.check_password(password, password_hash)
    assert not hasher.check_password(password + "x", password_hash)


def test_existing_bcrypt_hashes_remain_valid():
    hasher = PasslibHasher()
    password = "legacy-password"
    password_hash = bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt(rounds=4)
    ).decode("ascii")

    assert hasher.check_password(password, password_hash)
    assert not hasher.check_password("wrong-password", password_hash)


def test_unknown_or_malformed_hashes_fail_closed():
    hasher = PasslibHasher()

    assert not hasher.check_password("password", "not-a-password-hash")


def test_password_hash_helper_leaves_read_only_input_cleanup_to_caller(
    tmp_path, monkeypatch
):
    input_path = tmp_path / "password"
    output_path = tmp_path / "password-hash"
    input_path.write_text("a-long-random-bootstrap-password", encoding="utf-8")
    if os.name != "nt":
        input_path.chmod(0o400)
    monkeypatch.setenv("PASSWORD_INPUT_FILE", str(input_path))
    monkeypatch.setenv("PASSWORD_HASH_OUTPUT_FILE", str(output_path))

    main()

    assert input_path.is_file()
    password_hash = output_path.read_text(encoding="utf-8").strip()
    assert password_hash.startswith("$argon2id$")
    assert PasslibHasher().check_password(
        "a-long-random-bootstrap-password", password_hash
    )
