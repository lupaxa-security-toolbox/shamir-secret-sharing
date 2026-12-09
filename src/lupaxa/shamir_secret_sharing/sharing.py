"""Shamir secret sharing over the prime field 257.

Each secret byte is an independent polynomial. Share indices are the field
elements 1 through 256, so a split can have at most 256 shares. Coefficients
are chosen with ``secrets`` and every evaluation is reduced modulo 257, so a
share below the threshold does not reveal the byte.

The shared payload is the secret followed by its SHA-256 digest. Reconstruction
checks that digest, so too few shares or a changed share fails instead of
returning other bytes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from collections.abc import Sequence
from typing import NamedTuple

PRIME = 257
MAX_SHARES = PRIME - 1
MAX_SECRET_BYTES = 4096
_DIGEST_BYTES = 32
_HOLDER = re.compile(r"[A-Za-z0-9._-]{0,64}")
_SHARE_LINE = re.compile(r"sss1:(\d+):([tb]):(\d+):([A-Za-z0-9._-]{0,64}):([A-Za-z0-9+/]+=*)")
_COMMITMENT_HEADER = re.compile(r"sss1c:(\d+):([tb]):(\d+)")
_COMMITMENT_ENTRY = re.compile(r"(\d+):([A-Za-z0-9._-]{0,64}):([0-9a-f]{64})")


class Share(NamedTuple):
    """One share of a split."""

    share_index: int
    threshold: int
    binary: bool
    holder: str
    values: tuple[int, ...]


class CommitmentEntry(NamedTuple):
    """One share listed in a commitment."""

    share_index: int
    holder: str
    digest: str


class Commitment(NamedTuple):
    """Public record of the share lines from one split."""

    threshold: int
    binary: bool
    secret_bytes: int
    entries: tuple[CommitmentEntry, ...]


def create_shares(secret: str | bytes, *, shares: int, threshold: int, holders: Sequence[str] = ()) -> list[Share]:
    """Split a secret into shares.

    Parameters
    ----------
    secret:
        Text is encoded as UTF-8 and marked as text. ``bytes`` are shared unchanged and marked as raw bytes.
    shares:
        How many shares to create. Must be from ``threshold`` up to 256.
    threshold:
        How many shares are required to reconstruct the secret. Must be at least 2.
    holders:
        One public name for each share, in index order. Omit it to leave the names empty.

    Returns
    -------
    list of Share
        Shares ``1`` through ``shares``. Each one records the threshold and its holder.
    """
    _require_split(shares, threshold)
    names = _holder_names(shares, holders)
    if isinstance(secret, bytes):
        binary = True
        payload = secret
    else:
        binary = False
        payload = secret.encode("utf-8")
    if len(payload) > MAX_SECRET_BYTES:
        message = f"Secret is too long. Maximum length is {MAX_SECRET_BYTES} bytes."
        raise ValueError(message)
    body = payload + hashlib.sha256(payload).digest()
    indexes = list(range(1, shares + 1))
    columns = [_share_byte(byte, indexes, threshold) for byte in body]
    built: list[Share] = []
    for position, index in enumerate(indexes):
        values = tuple(column[position] for column in columns)
        built.append(Share(index, threshold, binary, names[position], values))
    return built


def reconstruct_secret(shares: Sequence[Share]) -> str | bytes:
    """Reconstruct a secret from shares of one split.

    Parameters
    ----------
    shares:
        Shares produced by :func:`create_shares`. There must be at least as many as the threshold stored in the shares, and they must agree on that threshold.

    Returns
    -------
    str or bytes
        The original secret. Text shares return ``str``. Raw-byte shares return ``bytes``.

    Raises
    ------
    ValueError
        The shares are too few, disagree, or do not check out.
    """
    points = _validated_shares(shares)
    width = len(points[0].values)
    recovered = [_interpolate([(share.share_index, share.values[position]) for share in points]) for position in range(width)]
    if any(value > 255 for value in recovered):
        message = "Shares are inconsistent."
        raise ValueError(message)
    payload = bytes(recovered)
    secret, digest = payload[:-_DIGEST_BYTES], payload[-_DIGEST_BYTES:]
    if not hmac.compare_digest(hashlib.sha256(secret).digest(), digest):
        message = "Shares are inconsistent."
        raise ValueError(message)
    if points[0].binary:
        return secret
    return secret.decode("utf-8")


def replace_share(shares: Sequence[Share], *, share_index: int, holder: str = "") -> Share:
    """Mint one new share of an existing split.

    Parameters
    ----------
    shares:
        At least a threshold of shares from one split.
    share_index:
        Index of the new share. It must not already be present.
    holder:
        Public name stored on the new share.

    Returns
    -------
    Share
        A share that combines with the original split. The secret is not returned.
    """
    points = _validated_shares(shares)
    _require_holder(holder)
    if share_index < 1 or share_index > MAX_SHARES:
        message = f"Share index must be from 1 to {MAX_SHARES}."
        raise ValueError(message)
    if any(share.share_index == share_index for share in points):
        message = f"Share index {share_index} is already present."
        raise ValueError(message)
    width = len(points[0].values)
    values = tuple(_interpolate_at(share_index, [(share.share_index, share.values[position]) for share in points]) for position in range(width))
    share = Share(share_index, points[0].threshold, points[0].binary, holder, values)
    _require_share(share)
    return share


def describe_share(share: Share) -> str:
    """Return the public description of one share.

    Parameters
    ----------
    share:
        A parsed share.

    Returns
    -------
    str
        Index, threshold, mode, secret length, and holder. One field per line.
    """
    _require_share(share)
    mode = "binary" if share.binary else "text"
    length = len(share.values) - _DIGEST_BYTES
    return f"index: {share.share_index}\nthreshold: {share.threshold}\nmode: {mode}\nbytes: {length}\nholder: {share.holder}"


def commitment_for(shares: Sequence[Share]) -> Commitment:
    """Build the public commitment for a split.

    Parameters
    ----------
    shares:
        The shares to record. The digest is the SHA-256 of each share line.

    Returns
    -------
    Commitment
        Threshold, mode, secret length, and one digest per share.
    """
    if not shares:
        message = "At least one share is required."
        raise ValueError(message)
    first = shares[0]
    _require_share(first)
    entries: list[CommitmentEntry] = []
    seen: set[int] = set()
    for share in shares:
        _require_share(share)
        if share.threshold != first.threshold or share.binary != first.binary or len(share.values) != len(first.values):
            message = "Shares do not belong to one split."
            raise ValueError(message)
        if share.share_index in seen:
            message = f"Share index {share.share_index} is repeated."
            raise ValueError(message)
        seen.add(share.share_index)
        entries.append(CommitmentEntry(share.share_index, share.holder, _share_digest(share)))
    entries.sort(key=lambda entry: entry.share_index)
    return Commitment(first.threshold, first.binary, len(first.values) - _DIGEST_BYTES, tuple(entries))


def verify_share(share: Share, commitment: Commitment) -> None:
    """Reject a share that disagrees with a commitment.

    Parameters
    ----------
    share:
        The share to check.
    commitment:
        The commitment written for its split.

    Raises
    ------
    ValueError
        The share was changed, renamed, or is from another split.
    """
    _require_share(share)
    if share.threshold != commitment.threshold or share.binary != commitment.binary:
        message = "Share does not match the commitment."
        raise ValueError(message)
    if len(share.values) - _DIGEST_BYTES != commitment.secret_bytes:
        message = "Share does not match the commitment."
        raise ValueError(message)
    digest = _share_digest(share)
    for entry in commitment.entries:
        if entry.share_index != share.share_index:
            continue
        if entry.holder != share.holder or not hmac.compare_digest(entry.digest, digest):
            message = "Share does not match the commitment."
            raise ValueError(message)
        return
    message = f"Share index {share.share_index} is not in the commitment."
    raise ValueError(message)


def include_share(commitment: Commitment, share: Share) -> Commitment:
    """Return a commitment that records one additional or replacement share.

    Parameters
    ----------
    commitment:
        The commitment to update.
    share:
        The share to record. An existing entry with the same index is replaced.
    """
    verify_length = share.threshold == commitment.threshold and share.binary == commitment.binary
    if not verify_length or len(share.values) - _DIGEST_BYTES != commitment.secret_bytes:
        message = "Share does not match the commitment."
        raise ValueError(message)
    _require_share(share)
    entry = CommitmentEntry(share.share_index, share.holder, _share_digest(share))
    kept = tuple(item for item in commitment.entries if item.share_index != share.share_index)
    entries = tuple(sorted((*kept, entry), key=lambda item: item.share_index))
    return Commitment(commitment.threshold, commitment.binary, commitment.secret_bytes, entries)


def format_share(share: Share) -> str:
    """Return the single-line text form of a share.

    Parameters
    ----------
    share:
        A share index, threshold, mode, holder, and its y values.
    """
    mode = "b" if share.binary else "t"
    raw = b"".join(value.to_bytes(2, "big") for value in share.values)
    body = base64.b64encode(raw).decode("ascii")
    return f"sss1:{share.threshold}:{mode}:{share.share_index}:{share.holder}:{body}"


def parse_share(text: str) -> Share:
    """Parse one share line.

    Parameters
    ----------
    text:
        ``sss1:<threshold>:<t or b>:<index>:<holder>:<base64>``.
    """
    match = _SHARE_LINE.fullmatch(text.strip())
    if match is None:
        message = "Share text must be an sss1 line."
        raise ValueError(message)
    threshold = int(match.group(1))
    binary = match.group(2) == "b"
    index = int(match.group(3))
    holder = match.group(4)
    try:
        raw = base64.b64decode(match.group(5), validate=True)
    except ValueError as exc:
        message = "Share values are not valid base64."
        raise ValueError(message) from exc
    if len(raw) % 2 != 0:
        message = "Share is truncated."
        raise ValueError(message)
    values = tuple(int.from_bytes(raw[offset : offset + 2], "big") for offset in range(0, len(raw), 2))
    share = Share(index, threshold, binary, holder, values)
    _require_share(share)
    return share


def format_commitment(commitment: Commitment) -> str:
    """Return the text form of a commitment.

    Parameters
    ----------
    commitment:
        A commitment built for one split.
    """
    mode = "b" if commitment.binary else "t"
    lines = [f"sss1c:{commitment.threshold}:{mode}:{commitment.secret_bytes}"]
    lines.extend(f"{entry.share_index}:{entry.holder}:{entry.digest}" for entry in commitment.entries)
    return "\n".join(lines) + "\n"


def parse_commitment(text: str) -> Commitment:
    """Parse a commitment document.

    Parameters
    ----------
    text:
        The text returned by :func:`format_commitment`.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        message = "Commitment text is empty."
        raise ValueError(message)
    header = _COMMITMENT_HEADER.fullmatch(lines[0])
    if header is None:
        message = "Commitment text must be an sss1c document."
        raise ValueError(message)
    entries: list[CommitmentEntry] = []
    seen: set[int] = set()
    for line in lines[1:]:
        match = _COMMITMENT_ENTRY.fullmatch(line)
        if match is None:
            message = "Commitment entry is not valid."
            raise ValueError(message)
        share_index = int(match.group(1))
        if share_index in seen:
            message = f"Share index {share_index} is repeated."
            raise ValueError(message)
        seen.add(share_index)
        entries.append(CommitmentEntry(share_index, match.group(2), match.group(3)))
    if not entries:
        message = "Commitment does not list any shares."
        raise ValueError(message)
    threshold = int(header.group(1))
    if threshold < 2 or threshold > MAX_SHARES:
        message = f"Share threshold must be from 2 to {MAX_SHARES}."
        raise ValueError(message)
    entries.sort(key=lambda entry: entry.share_index)
    return Commitment(threshold, header.group(2) == "b", int(header.group(3)), tuple(entries))


def _require_split(shares: int, threshold: int) -> None:
    if threshold < 2:
        message = "Threshold must be at least 2."
        raise ValueError(message)
    if shares < threshold:
        message = "Threshold must be less than or equal to the number of shares."
        raise ValueError(message)
    if shares > MAX_SHARES:
        message = f"A split can have at most {MAX_SHARES} shares."
        raise ValueError(message)


def _require_share(share: Share) -> None:
    if share.threshold < 2 or share.threshold > MAX_SHARES:
        message = f"Share threshold must be from 2 to {MAX_SHARES}."
        raise ValueError(message)
    if share.share_index < 1 or share.share_index > MAX_SHARES:
        message = f"Share index must be from 1 to {MAX_SHARES}."
        raise ValueError(message)
    if len(share.values) < _DIGEST_BYTES:
        message = "Share is truncated."
        raise ValueError(message)
    if any(value < 0 or value >= PRIME for value in share.values):
        message = f"Share values must be from 0 to {PRIME - 1}."
        raise ValueError(message)
    _require_holder(share.holder)


def _validated_shares(shares: Sequence[Share]) -> list[Share]:
    if not shares:
        message = "At least one share is required."
        raise ValueError(message)
    threshold = shares[0].threshold
    binary = shares[0].binary
    if any(share.threshold != threshold for share in shares):
        message = "Shares do not use the same threshold."
        raise ValueError(message)
    if any(share.binary != binary for share in shares):
        message = "Shares do not use the same mode."
        raise ValueError(message)
    count = len(shares)
    if count < threshold:
        noun = "share" if count == 1 else "shares"
        message = f"{count} {noun} supplied, {threshold} required."
        raise ValueError(message)
    normalised: list[Share] = []
    seen: set[int] = set()
    width: int | None = None
    for share in shares:
        _require_share(share)
        if share.share_index in seen:
            message = f"Share index {share.share_index} is repeated."
            raise ValueError(message)
        if width is None:
            width = len(share.values)
        elif len(share.values) != width:
            message = "Shares do not have the same number of values."
            raise ValueError(message)
        seen.add(share.share_index)
        normalised.append(share)
    return normalised


def _share_byte(value: int, indexes: list[int], threshold: int) -> list[int]:
    coefficients = [value] + [secrets.randbelow(PRIME) for _ in range(threshold - 1)]
    return [_evaluate(index, coefficients) for index in indexes]


def _evaluate(index: int, coefficients: list[int]) -> int:
    total = 0
    power = 1
    for coefficient in coefficients:
        total = (total + coefficient * power) % PRIME
        power = (power * index) % PRIME
    return total


def _holder_names(shares: int, holders: Sequence[str]) -> list[str]:
    if not holders:
        return [""] * shares
    if len(holders) != shares:
        message = "Provide one holder for every share, or none."
        raise ValueError(message)
    for holder in holders:
        _require_holder(holder)
    return list(holders)


def _require_holder(holder: str) -> None:
    if _HOLDER.fullmatch(holder) is None:
        message = "A holder is 0 to 64 characters of letters, digits, '.', '_' or '-'."
        raise ValueError(message)


def _share_digest(share: Share) -> str:
    return hashlib.sha256(format_share(share).encode("ascii")).hexdigest()


def _interpolate(points: Sequence[tuple[int, int]]) -> int:
    return _interpolate_at(0, points)


def _interpolate_at(target: int, points: Sequence[tuple[int, int]]) -> int:
    secret = 0
    for position, (index, value) in enumerate(points):
        numerator = 1
        denominator = 1
        for other, (other_index, _) in enumerate(points):
            if other == position:
                continue
            numerator = numerator * (target - other_index) % PRIME
            denominator = denominator * (index - other_index) % PRIME
        secret = (secret + value * numerator * pow(denominator, -1, PRIME)) % PRIME
    return secret
