"""Split and reconstruct secrets with Shamir secret sharing."""

from lupaxa.shamir_secret_sharing.sharing import create_shares, describe_share, reconstruct_secret, replace_share
from lupaxa.shamir_secret_sharing.version import __version__, get_version

__all__ = ["__version__", "create_shares", "describe_share", "get_version", "reconstruct_secret", "replace_share"]
