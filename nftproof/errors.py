"""Exceptions used across nftproof."""


class NftproofError(Exception):
    """Base class for every error the tool reports to a user."""


class ParseError(NftproofError):
    """The ruleset is not valid syntax for the subset we understand."""

    def __init__(self, message, line=None):
        self.line = line
        self.message = message
        super().__init__(f"line {line}: {message}" if line else message)


class Unsupported(NftproofError):
    """The ruleset uses a construct the verifier does not model.

    Raised rather than ignored: silently dropping a rule would make every
    downstream verdict wrong in the direction of "safe".
    """

    def __init__(self, message, line=None):
        self.line = line
        self.message = message
        super().__init__(f"line {line}: {message}" if line else message)


class ProfileError(NftproofError):
    """The zone profile is missing or malformed."""
