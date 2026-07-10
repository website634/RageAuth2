import bcrypt

from authgate.adapters.password_hasher import PasslibHasher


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
