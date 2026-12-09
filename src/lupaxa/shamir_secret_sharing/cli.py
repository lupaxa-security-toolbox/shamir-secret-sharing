"""Command-line interface for shamir-secret-sharing."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from lupaxa.shamir_secret_sharing.sharing import (
    Share,
    commitment_for,
    create_shares,
    describe_share,
    format_commitment,
    format_share,
    include_share,
    parse_commitment,
    parse_share,
    reconstruct_secret,
    replace_share,
    verify_share,
)
from lupaxa.shamir_secret_sharing.version import __version__


def build_parser() -> argparse.ArgumentParser:
    """Return the command-line parser."""
    parser = argparse.ArgumentParser(prog="shamir-secret-sharing", description="Split a secret into shares and reconstruct it from a threshold.")
    parser.add_argument("--version", action="version", version=__version__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--create", metavar="SECRET", help="Secret text to split. Use - to read stdin.")
    mode.add_argument("--create-file", metavar="PATH", type=Path, help="File to split. Use - to read stdin.")
    mode.add_argument("--reconstruct", action="store_true", help="Reconstruct a secret from the share arguments.")
    mode.add_argument("--inspect", action="store_true", help="Show a share and check it against the commitment.")
    mode.add_argument("--replace", action="store_true", help="Mint a new share of an existing split.")
    parser.add_argument("share_values", nargs="*", metavar="SHARE", help="Share files, share lines, or a directory of share-*.txt.")
    parser.add_argument("--binary", action="store_true", help="Read and write the secret as raw bytes.")
    parser.add_argument("--holder", action="append", default=[], metavar="NAME", help="Public holder name. Repeat once per share when creating.")
    parser.add_argument("--index", type=int, help="Index of the share created by --replace.")
    parser.add_argument("--commitment", type=Path, help="Commitment file. Defaults to commitment.txt beside the shares.")
    parser.add_argument("--shares", type=int, help="Number of shares to create.")
    parser.add_argument("--threshold", type=int, help="Shares required to reconstruct.")
    parser.add_argument("--output", action="store_true", help="Print shares or the secret to stdout.")
    parser.add_argument("--shares-directory", type=Path, default=Path("shares"), help="Directory for share files. Default: shares.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one create, inspect, replace, or reconstruct command.

    Parameters
    ----------
    argv:
        Arguments to parse. Defaults to the process arguments.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.inspect:
            return _inspect_command(args)
        if args.replace:
            return _replace_command(args)
        if args.reconstruct:
            return _reconstruct_command(args)
        return _create_command(args)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _create_command(args: argparse.Namespace) -> int:
    refused = _refuse(args.share_values, "Share arguments are used with --reconstruct, --inspect, or --replace.")
    refused = refused or _refuse(args.index is not None, "--index is used with --replace.")
    if refused:
        return refused
    if args.shares is None or args.threshold is None:
        print("Creating shares requires --shares and --threshold.", file=sys.stderr)
        return 2
    secret = _read_secret(args.create, args.create_file, binary=args.binary)
    shares = create_shares(secret, shares=args.shares, threshold=args.threshold, holders=args.holder)
    _emit_shares(shares, directory=args.shares_directory, to_stdout=args.output, commitment=args.commitment)
    return 0


def _reconstruct_command(args: argparse.Namespace) -> int:
    refused = _refuse(not args.share_values, "Reconstructing requires share files, a share directory, or share lines.")
    refused = refused or _refuse(bool(args.holder), "--holder is used when creating or replacing a share.")
    refused = refused or _refuse(args.index is not None, "--index is used with --replace.")
    if refused:
        return refused
    _reconstruct(args.share_values, to_stdout=args.output)
    return 0


def _inspect_command(args: argparse.Namespace) -> int:
    refused = _refuse(not args.share_values, "Inspecting requires a share file, a share directory, or a share line.")
    refused = refused or _refuse(bool(args.holder), "--holder is used when creating or replacing a share.")
    refused = refused or _refuse(args.index is not None, "--index is used with --replace.")
    if refused:
        return refused
    commitment_path = _commitment_path(args.share_values, args.commitment)
    commitment = parse_commitment(commitment_path.read_text(encoding="utf-8")) if commitment_path is not None else None
    blocks: list[str] = []
    for share in _collect_shares(args.share_values):
        if commitment is not None:
            verify_share(share, commitment)
        status = "ok" if commitment is not None else "not checked"
        blocks.append(f"{describe_share(share)}\ncommitment: {status}")
    print("\n\n".join(blocks))
    return 0


def _replace_command(args: argparse.Namespace) -> int:
    refused = _refuse(not args.share_values, "Replacing a share requires a threshold of existing shares.")
    refused = refused or _refuse(args.index is None, "Replacing a share requires --index.")
    refused = refused or _refuse(len(args.holder) > 1, "Replacement takes one --holder.")
    refused = refused or _refuse(args.shares is not None or args.threshold is not None, "The existing shares already record the threshold.")
    if refused:
        return refused
    holder = args.holder[0] if args.holder else ""
    shares = _collect_shares(args.share_values)
    replacement = replace_share(shares, share_index=args.index, holder=holder)
    line = format_share(replacement)
    if args.output:
        print(line)
    else:
        _private_directory(args.shares_directory)
        destination = args.shares_directory / f"share-{replacement.share_index}.txt"
        _write_private_text(destination, f"{line}\n")
        print(f"Share {replacement.share_index} written to {destination}", file=sys.stderr)
    _update_commitment(args, replacement)
    return 0


def _refuse(failed: bool, message: str) -> int:
    if not failed:
        return 0
    print(message, file=sys.stderr)
    return 2


def _read_secret(text: str | None, path: Path | None, *, binary: bool) -> str | bytes:
    if path is not None:
        if path.name == "-" and path.parent == Path():
            return _read_stdin(binary)
        if binary:
            return path.read_bytes()
        return _strip_trailing_newline(path.read_text(encoding="utf-8"))
    if text is None:
        message = "A secret is required."
        raise ValueError(message)
    if text == "-":
        return _read_stdin(binary)
    if binary:
        return text.encode("utf-8")
    return text


def _read_stdin(binary: bool) -> str | bytes:
    if sys.stdin.isatty():
        message = "No secret on stdin."
        raise ValueError(message)
    if binary:
        return sys.stdin.buffer.read()
    return _strip_trailing_newline(sys.stdin.read())


def _strip_trailing_newline(text: str) -> str:
    if text.endswith("\n"):
        return text[:-1]
    return text


def _emit_shares(shares: list[Share], *, directory: Path, to_stdout: bool, commitment: Path | None) -> None:
    lines = [format_share(share) for share in shares]
    document = format_commitment(commitment_for(shares))
    if to_stdout:
        print("\n".join(lines))
    else:
        _private_directory(directory)
        for number, line in enumerate(lines, start=1):
            destination = directory / f"share-{number}.txt"
            _write_private_text(destination, f"{line}\n")
            print(f"Share {number} written to {destination}", file=sys.stderr)
    if commitment is not None:
        commitment_path = commitment
    elif to_stdout:
        return
    else:
        commitment_path = directory / "commitment.txt"
    commitment_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private_text(commitment_path, document)
    print(f"Commitment written to {commitment_path}", file=sys.stderr)


def _update_commitment(args: argparse.Namespace, replacement: Share) -> None:
    paths = _commitment_targets(args)
    for path in paths:
        updated = include_share(parse_commitment(path.read_text(encoding="utf-8")), replacement)
        _write_private_text(path, format_commitment(updated))
        print(f"Commitment updated at {path}", file=sys.stderr)


def _commitment_targets(args: argparse.Namespace) -> list[Path]:
    if args.commitment is not None:
        if not args.commitment.is_file():
            message = "Commitment file not found."
            raise ValueError(message)
        return [args.commitment]
    found: list[Path] = []
    discovered = _commitment_path(args.share_values, None)
    if discovered is not None:
        found.append(discovered)
    if not args.output:
        candidate = args.shares_directory / "commitment.txt"
        if candidate.is_file() and all(candidate.resolve() != path.resolve() for path in found):
            found.append(candidate)
    return found


def _reconstruct(tokens: list[str], *, to_stdout: bool) -> None:
    secret = reconstruct_secret(_collect_shares(tokens))
    if isinstance(secret, bytes):
        if to_stdout:
            sys.stdout.buffer.write(secret)
            return
        destination = Path("reconstructed-secret.bin")
        _write_private_bytes(destination, secret)
        print(f"Reconstructed secret written to {destination}", file=sys.stderr)
        return
    if to_stdout:
        print(secret)
        return
    destination = Path("reconstructed-secret.txt")
    _write_private_text(destination, secret)
    print(f"Reconstructed secret written to {destination}", file=sys.stderr)


def _collect_shares(tokens: list[str]) -> list[Share]:
    found: list[Share] = []
    for token in tokens:
        path = Path(token)
        if path.is_dir():
            files = sorted(path.glob("share-*.txt"))
            if not files:
                message = f"No share files in {path}."
                raise ValueError(message)
            found.extend(parse_share(file.read_text(encoding="utf-8")) for file in files)
            continue
        if path.is_file():
            found.append(parse_share(path.read_text(encoding="utf-8")))
            continue
        found.append(parse_share(token))
    return found


def _commitment_path(tokens: list[str], explicit: Path | None) -> Path | None:
    if explicit is not None:
        if not explicit.is_file():
            message = "Commitment file not found."
            raise ValueError(message)
        return explicit
    directories: set[Path] = set()
    for token in tokens:
        path = Path(token)
        if path.is_dir():
            directories.add(path.resolve())
        elif path.is_file():
            directories.add(path.resolve().parent)
        else:
            return None
    if len(directories) != 1:
        return None
    candidate = directories.pop() / "commitment.txt"
    if candidate.is_file():
        return candidate
    return None


def _private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)


def _write_private_text(path: Path, text: str) -> None:
    _write_private_bytes(path, text.encode("utf-8"))


def _write_private_bytes(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o600)
