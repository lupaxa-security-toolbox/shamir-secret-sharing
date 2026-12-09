"""Command-line interface."""

import io
import sys
from pathlib import Path

import pytest

from lupaxa.shamir_secret_sharing.cli import main
from lupaxa.shamir_secret_sharing.sharing import format_share, parse_share
from lupaxa.shamir_secret_sharing.version import __version__


def test_create_and_reconstruct_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("correct horse\n", encoding="utf-8")
    directory = tmp_path / "out"

    assert main(["--create-file", str(secret_file), "--shares", "4", "--threshold", "2", "--shares-directory", str(directory)]) == 0
    captured = capsys.readouterr()
    assert "share-1.txt" in captured.err

    paths = sorted(directory.glob("share-*.txt"))
    assert (directory / "share-1.txt").stat().st_mode & 0o777 == 0o600
    assert (directory / "commitment.txt").stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o777 == 0o700
    assert main(["--reconstruct", "--output", str(paths[0]), str(paths[2])]) == 0
    assert capsys.readouterr().out.strip() == "correct horse"


def test_stdout_shares_can_be_reconstructed(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--create", "desk", "--shares", "3", "--threshold", "2", "--output"]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert main(["--reconstruct", "--output", lines[0], lines[2]]) == 0
    assert capsys.readouterr().out.strip() == "desk"


def test_missing_split_options() -> None:
    assert main(["--create", "desk"]) == 2


def test_reconstruct_share_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / "out"
    assert main(["--create", "desk", "--shares", "3", "--threshold", "2", "--shares-directory", str(directory)]) == 0
    capsys.readouterr()
    assert main(["--reconstruct", "--output", str(directory)]) == 0
    assert capsys.readouterr().out.strip() == "desk"


def test_binary_file_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    secret_file = tmp_path / "key.bin"
    secret_file.write_bytes(b"\x00\xff\n")
    directory = tmp_path / "out"
    assert main(["--binary", "--create-file", str(secret_file), "--shares", "3", "--threshold", "2", "--shares-directory", str(directory)]) == 0
    assert main(["--reconstruct", str(directory)]) == 0
    assert (tmp_path / "reconstructed-secret.bin").read_bytes() == b"\x00\xff\n"
    assert (tmp_path / "reconstructed-secret.bin").stat().st_mode & 0o777 == 0o600


def test_create_from_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    stdin = io.StringIO("from stdin\n")
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(stdin, "isatty", lambda: False)
    assert main(["--create", "-", "--shares", "3", "--threshold", "2", "--output"]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert main(["--reconstruct", "--output", lines[0], lines[1]]) == 0
    assert capsys.readouterr().out.strip() == "from stdin"


def test_stdin_on_a_terminal_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = io.StringIO("")
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    assert main(["--create", "-", "--shares", "2", "--threshold", "2"]) == 1


def test_inspect_and_replace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / "out"
    created = main(["--create", "correct horse", "--shares", "3", "--threshold", "2", "--holder", "office-safe", "--holder", "bank", "--holder", "lawyer", "--shares-directory", str(directory)])
    assert created == 0
    capsys.readouterr()

    assert main(["--inspect", str(directory / "share-1.txt")]) == 0
    inspected = capsys.readouterr().out
    assert "index: 1" in inspected
    assert "threshold: 2" in inspected
    assert "mode: text" in inspected
    assert "bytes: 13" in inspected
    assert "holder: office-safe" in inspected
    assert "commitment: ok" in inspected

    assert main(["--replace", "--index", "4", "--holder", "spare", str(directory), "--shares-directory", str(directory)]) == 0
    capsys.readouterr()
    assert main(["--reconstruct", "--output", str(directory / "share-4.txt"), str(directory / "share-3.txt")]) == 0
    assert capsys.readouterr().out.strip() == "correct horse"
    assert "4:spare:" in (directory / "commitment.txt").read_text(encoding="utf-8")


def test_inspect_rejects_a_changed_share(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / "out"
    assert main(["--create", "desk", "--shares", "2", "--threshold", "2", "--shares-directory", str(directory)]) == 0
    path = directory / "share-1.txt"
    share = parse_share(path.read_text(encoding="utf-8"))
    values = list(share.values)
    values[0] = (values[0] + 1) % 257
    path.write_text(format_share(share._replace(values=tuple(values))) + "\n", encoding="utf-8")
    assert main(["--inspect", str(path)]) == 1


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == __version__
