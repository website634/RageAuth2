class NoUpgradePossible(Exception):
    pass


class LicenseAlreadyActivated(Exception):
    pass


class LicenseNotActivated(Exception):
    pass


class MembershipAlreadyFrozen(Exception):
    pass


class MembershipNotFrozen(Exception):
    pass


class MembershipFrozenByAnotherLicense(Exception):
    pass


class FrozenMembership(Exception):
    pass


class BannedLicense(Exception):
    pass


class LicenseGateNotFrozen(Exception):
    pass


class LicenseGateAdjustmentNotAllowed(Exception):
    pass


class LicenseGateMutationNotAllowed(Exception):
    pass


class LicenseGateOperationConflict(Exception):
    pass


class LimitedToMinutesMustBePositive(Exception):
    pass


class VariableNameTaken(Exception):
    pass


class VariableNotFound(Exception):
    pass


class VariableLimitReached(Exception):
    pass


class LicenseCannotCreateUser(Exception):
    pass


class InvalidMembershipAdjustmentRequest(Exception):
    pass


class InvalidFileProcessingStatus(Exception):
    pass


class InactiveMembership(Exception):
    pass


class InvalidSessionToken(Exception):
    pass


class SessionExpired(Exception):
    pass


class InvalidApplicationKeys(Exception):
    pass


class AuthMethodDisabled(Exception):
    pass


class RequestSigningDisabled(Exception):
    pass


class SignatureTimestampOutOfWindow(Exception):
    pass


class NonceAlreadyUsed(Exception):
    pass


class InvalidRequestSignature(Exception):
    pass


class ResponseSigningDisabled(Exception):
    pass


class MissingRequestSignature(Exception):
    pass


class DeviceAuthenticationRequired(Exception):
    pass


class MaximumNumberOfDevicesReached(Exception):
    pass


class DeviceAlreadyRegistered(Exception):
    pass


class MaximumNumberOfSimultaneousSessionsReached(Exception):
    pass


class DeviceNotRegistered(Exception):
    pass


class GpuHardwareIdMismatch(Exception):
    pass
