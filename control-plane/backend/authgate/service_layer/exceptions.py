class NotFoundException(Exception):
    pass


class ActivatedLicenseImmutable(Exception):
    pass


class LicenseCodeTaken(Exception):
    pass


class LicenseCodeInvalid(Exception):
    pass


class UsernameTaken(Exception):
    pass


class InvalidCredentials(Exception):
    pass


class LicenseUserDeletionNotAllowed(Exception):
    pass


class FilenameAlreadyTaken(Exception):
    pass


class BanAlreadyExists(Exception):
    pass


class InvalidBanType(Exception):
    pass


class UserVariableNameTaken(Exception):
    pass
