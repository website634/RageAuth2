import os
import secrets


def _generate_random_string(alphabet, length):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_api_key():
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "AG" + _generate_random_string(alphabet, 30)


def generate_api_secret():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
    return "sk_" + _generate_random_string(alphabet, 29)


def generate_admin_api_key():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "ak_" + _generate_random_string(alphabet, 29)


def generate_file_api_key():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return "fk_" + _generate_random_string(alphabet, 40)


def generate_key():
    return os.urandom(32)
