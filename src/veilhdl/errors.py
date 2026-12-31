class IEEE1735Error(Exception):
    """Base class for expected, user-facing IEEE 1735 toolkit failures."""


class MalformedEnvelopeError(IEEE1735Error):
    """Protected data or pragma syntax is structurally invalid."""


class UnsupportedFeatureError(IEEE1735Error):
    """A recognized construct is outside the supported V1 profile."""


class PolicyError(IEEE1735Error):
    """Input policy or recipient-key metadata violates safety rules."""


class DecryptionError(IEEE1735Error):
    """No supplied private key can validly decrypt an envelope."""


class KeyringError(IEEE1735Error):
    """A keyring or key file is invalid."""


class KeySourceError(IEEE1735Error):
    """A vendor key source could not be read or normalized."""


class RegistryError(IEEE1735Error):
    """The vendor-key registry is invalid or has a conflict."""
