import re
import secrets
from collections import Counter
from collections.abc import Iterable

LICENSE_CODE_MAX_LENGTH = 64
LICENSE_CODE_PREFIX_MAX_LENGTH = 32
MAX_BULK_LICENSE_GENERATION_COUNT = 1000
MAX_LICENSE_DURATION_MINUTES = 5_256_000
DEFAULT_LICENSE_CODE_PATTERN = "XXXX-XXXX-XXXX-XXXX"
DEFAULT_LICENSE_CODE_CHARACTER_SET = "upper_alnum"
LICENSE_CODE_GENERATION_MIN_ATTEMPTS = 1000
LICENSE_CODE_GENERATION_MAX_ATTEMPTS = 100000
LICENSE_CODE_GENERATION_ATTEMPT_MULTIPLIER = 25
LICENSE_CODE_GENERATION_MIN_ENTROPY_BITS = 80

LICENSE_CODE_CHARACTER_SETS: dict[str, str] = {
    "upper_alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "lower_alnum": "abcdefghijklmnopqrstuvwxyz0123456789",
    "mixed_alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "letters": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "lower_letters": "abcdefghijklmnopqrstuvwxyz",
    "mixed_letters": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "numbers": "0123456789",
    "hex": "0123456789abcdef",
}

_PLACEHOLDER_CHARS = {"x", "X"}
_SAFE_LICENSE_LITERAL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class LicenseCodeGenerationError(ValueError):
    pass


def normalize_license_code_prefix(prefix: str | None) -> str:
    return (prefix or "").strip()


def normalize_license_code_pattern(pattern: str | None) -> str:
    if pattern is None:
        return DEFAULT_LICENSE_CODE_PATTERN
    return pattern.strip()


def count_license_code_placeholders(pattern: str) -> int:
    return sum(1 for character in pattern if character in _PLACEHOLDER_CHARS)


def get_license_code_character_set(character_set_name: str | None) -> str:
    name = character_set_name or DEFAULT_LICENSE_CODE_CHARACTER_SET
    try:
        return LICENSE_CODE_CHARACTER_SETS[name]
    except KeyError:
        supported = ", ".join(sorted(LICENSE_CODE_CHARACTER_SETS))
        raise ValueError(f"Unsupported character set. Choose one of: {supported}")


def validate_license_code_generation_options(
    *,
    prefix: str | None,
    pattern: str | None,
    character_set_name: str | None,
    count: int,
) -> tuple[str, str, str]:
    normalized_prefix = normalize_license_code_prefix(prefix)
    normalized_pattern = normalize_license_code_pattern(pattern)
    character_set = get_license_code_character_set(character_set_name)

    if count < 1:
        raise ValueError("Number of licenses must be at least 1")
    if count > MAX_BULK_LICENSE_GENERATION_COUNT:
        raise ValueError(
            f"Number of licenses must be at most {MAX_BULK_LICENSE_GENERATION_COUNT}"
        )
    if len(normalized_prefix) > LICENSE_CODE_PREFIX_MAX_LENGTH:
        raise ValueError(
            f"Prefix must be {LICENSE_CODE_PREFIX_MAX_LENGTH} characters or fewer"
        )
    if not normalized_pattern:
        raise ValueError("Pattern is required")
    if len(normalized_prefix) + len(normalized_pattern) > LICENSE_CODE_MAX_LENGTH:
        raise ValueError(
            f"Generated license codes must be {LICENSE_CODE_MAX_LENGTH} characters or fewer"
        )
    if not _SAFE_LICENSE_LITERAL_RE.fullmatch(normalized_prefix):
        raise ValueError("Prefix can only contain letters, numbers, hyphens, and underscores")
    if not _SAFE_LICENSE_LITERAL_RE.fullmatch(normalized_pattern):
        raise ValueError("Pattern can only contain letters, numbers, hyphens, and underscores")

    placeholder_count = count_license_code_placeholders(normalized_pattern)
    if placeholder_count == 0:
        raise ValueError("Pattern must contain at least one x placeholder")

    # Codes are looked up case-insensitively. Mixed-case alphabets assign more
    # probability to folded letters than to digits, so bound the maximum probability.
    largest_bucket = max(Counter(c.casefold() for c in character_set).values())
    if len(character_set) ** placeholder_count < (
        (1 << LICENSE_CODE_GENERATION_MIN_ENTROPY_BITS) * largest_bucket ** placeholder_count
    ):
        raise ValueError(
            "License format needs at least 80 bits of randomness. "
            "Increase the number of x placeholders or choose a larger character set."
        )

    return normalized_prefix, normalized_pattern, character_set


def make_license_code(
    *,
    prefix: str | None = None,
    pattern: str | None = None,
    character_set_name: str | None = None,
) -> str:
    normalized_prefix, normalized_pattern, character_set = (
        validate_license_code_generation_options(
            prefix=prefix,
            pattern=pattern,
            character_set_name=character_set_name,
            count=1,
        )
    )
    generated = "".join(
        secrets.choice(character_set) if character in _PLACEHOLDER_CHARS else character
        for character in normalized_pattern
    )
    return f"{normalized_prefix}{generated}"


def make_unique_license_codes(
    *,
    count: int,
    existing_codes: Iterable[str],
    prefix: str | None = None,
    pattern: str | None = None,
    character_set_name: str | None = None,
) -> list[str]:
    validate_license_code_generation_options(
        prefix=prefix,
        pattern=pattern,
        character_set_name=character_set_name,
        count=count,
    )
    existing = {code.casefold() for code in existing_codes}
    generated: list[str] = []
    seen: set[str] = set()
    max_attempts = min(
        LICENSE_CODE_GENERATION_MAX_ATTEMPTS,
        max(
            LICENSE_CODE_GENERATION_MIN_ATTEMPTS,
            count * LICENSE_CODE_GENERATION_ATTEMPT_MULTIPLIER,
        ),
    )

    attempts = 0
    while len(generated) < count:
        if attempts >= max_attempts:
            raise LicenseCodeGenerationError(
                "Unable to generate enough unique license codes. Increase the number of x placeholders or choose a larger character set."
            )
        attempts += 1
        code = make_license_code(
            prefix=prefix,
            pattern=pattern,
            character_set_name=character_set_name,
        )
        normalized_code = code.casefold()
        if normalized_code in existing or normalized_code in seen:
            continue
        seen.add(normalized_code)
        generated.append(code)

    return generated
