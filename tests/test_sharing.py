"""Shamir split and reconstruct."""

import pytest

from lupaxa.shamir_secret_sharing import create_shares, reconstruct_secret, replace_share
from lupaxa.shamir_secret_sharing.sharing import MAX_SECRET_BYTES, commitment_for, format_share, parse_share, verify_share


def test_threshold_shares_round_trip() -> None:
    secret = "mySecretPassword1234567890\nsecond line"
    shares = create_shares(secret, shares=5, threshold=3)

    assert len(shares) == 5
    assert reconstruct_secret(shares[:3]) == secret
    assert reconstruct_secret(shares[2:]) == secret


def test_too_few_shares_are_rejected() -> None:
    secret = "mySecretPassword1234567890"
    shares = create_shares(secret, shares=5, threshold=3)
    with pytest.raises(ValueError, match="1 share supplied, 3 required"):
        reconstruct_secret(shares[:1])
    with pytest.raises(ValueError, match="2 shares supplied, 3 required"):
        reconstruct_secret(shares[:2])


def test_secret_too_long() -> None:
    secret = "a" * (MAX_SECRET_BYTES + 1)
    with pytest.raises(ValueError, match=f"Maximum length is {MAX_SECRET_BYTES} bytes"):
        create_shares(secret, shares=5, threshold=3)


def test_split_limits() -> None:
    with pytest.raises(ValueError, match="at least 2"):
        create_shares("secret", shares=5, threshold=1)
    with pytest.raises(ValueError, match="less than or equal"):
        create_shares("secret", shares=2, threshold=3)


def test_share_text_round_trip() -> None:
    share = create_shares("token", shares=3, threshold=2)[0]
    assert parse_share(format_share(share)) == share


def test_duplicate_index_is_rejected() -> None:
    shares = create_shares("token", shares=3, threshold=2)
    with pytest.raises(ValueError, match="repeated"):
        reconstruct_secret([shares[0], shares[0]])


def test_tampered_share_is_rejected() -> None:
    shares = create_shares("secret", shares=3, threshold=2)
    values = list(shares[0].values)
    values[0] = (values[0] + 1) % 257
    tampered = shares[0]._replace(values=tuple(values))
    with pytest.raises(ValueError, match="inconsistent"):
        reconstruct_secret([tampered, shares[1]])


def test_binary_round_trip() -> None:
    secret = bytes(range(256))
    shares = create_shares(secret, shares=3, threshold=2)
    assert shares[0].binary is True
    assert reconstruct_secret(shares[:2]) == secret


def test_share_line_is_compact() -> None:
    line = format_share(create_shares("token", shares=2, threshold=2)[0])
    assert line.startswith("sss1:2:t:1::")
    assert "," not in line


def test_holder_round_trip() -> None:
    shares = create_shares("token", shares=2, threshold=2, holders=["office-safe", "bank"])
    assert parse_share(format_share(shares[0])).holder == "office-safe"
    assert reconstruct_secret(shares) == "token"


def test_replacement_matches_the_original_split() -> None:
    secret = "correct horse"
    shares = create_shares(secret, shares=5, threshold=3, holders=["a", "b", "c", "d", "e"])
    replacement = replace_share(shares[:3], share_index=6, holder="lawyer")
    assert reconstruct_secret([replacement, shares[3], shares[4]]) == secret


def test_commitment_rejects_a_changed_share() -> None:
    shares = create_shares("token", shares=2, threshold=2, holders=["office-safe", "bank"])
    commitment = commitment_for(shares)
    values = list(shares[0].values)
    values[0] = (values[0] + 1) % 257
    tampered = shares[0]._replace(values=tuple(values))
    with pytest.raises(ValueError, match="does not match the commitment"):
        verify_share(tampered, commitment)
