<p align="center">
  <a href="https://github.com/lupaxa-security-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/security-toolbox/readme-logo.png" alt="Security Toolbox" />
  </a>
</p>

<h1 align="center">Shamir Secret Sharing</h1>

Shamir Secret Sharing splits a secret into shares. The secret can be reconstructed when a threshold of those shares is combined. Fewer shares, or a share that was changed, are rejected.

The library import is `lupaxa.shamir_secret_sharing`. The command is `shamir-secret-sharing`.

## Install

Python 3.11 or newer. There are no runtime dependencies.

```bash
pip install lupaxa-shamir-secret-sharing
```

## Quick Start

Split a secret into 5 shares, any 3 of which reconstruct it:

```bash
shamir-secret-sharing --create "correct horse" --shares 5 --threshold 3 \
  --holder office-safe --holder bank --holder lawyer --holder home --holder travel
```

Share files and `commitment.txt` are written under `shares/`. That directory is mode `0700`. Each share file, the commitment, and a reconstructed secret are mode `0600`.

Reconstruct from the directory, from files, or from the printed lines:

```bash
shamir-secret-sharing --reconstruct --output shares/
```

`--output` prints the secret to stdout. Without it, a text secret is written to `reconstructed-secret.txt`. A raw-byte secret is written to `reconstructed-secret.bin`.

Read the secret from stdin when it should stay off the command line:

```bash
printf '%s' 'correct horse' | shamir-secret-sharing --create - --shares 5 --threshold 3 --output --commitment commitment.txt
```

`--output` prints the share lines and does not create `shares/`. Pass `--commitment` when you still want the commitment file.

`--binary` splits a file as raw bytes:

```bash
shamir-secret-sharing --binary --create-file key.bin --shares 5 --threshold 3
```

A share line looks like `sss1:3:t:1:office-safe:<base64>`. `3` is the threshold, `t` is text (`b` is raw bytes), `1` is the share index, and `office-safe` is the holder.

The holder may be empty. It is 0 to 64 characters of letters, digits, `.`, `_`, or `-`. The base64 data is the y value of each byte.

> **Note:** A secret passed with `--create` can be stored in your shell history. Use `--create -` or `--create-file` when that matters. A secret can be at most 4096 bytes, and a split can have at most 256 shares.

## Inspect a Share

Inspect prints the index, threshold, mode, secret length, and holder. It does not reconstruct the secret.

```bash
shamir-secret-sharing --inspect shares/share-1.txt
```

When `commitment.txt` sits beside the share, or you pass `--commitment`, a changed share is rejected. A share line typed on the command line is checked only when you pass `--commitment`.

## Replace a Share

With a threshold of the shares you still have, mint a share at a new index. It combines with the original split. The secret is not written.

```bash
shamir-secret-sharing --replace --index 6 --holder spare shares/
```

The new file is `shares/share-6.txt`. An existing `commitment.txt` beside those shares, or the file given with `--commitment`, is updated to include it.

## Commitment

`commitment.txt` stores the threshold, the mode, the secret length, and the SHA-256 of each share line. It does not contain the secret.

Keep this file, or publish it, away from the shares you hand out. `--inspect` uses it to reject one damaged share before the others are present.

## Library

```python
from lupaxa.shamir_secret_sharing import create_shares, reconstruct_secret, replace_share

holders = ["office-safe", "bank", "lawyer", "home", "travel"]
shares = create_shares(secret, shares=5, threshold=3, holders=holders)
print(reconstruct_secret(shares[:3]))
spare = replace_share(shares[:3], share_index=6, holder="spare")
```

Pass `bytes` to share raw bytes. `reconstruct_secret` then returns `bytes`. Omit `holders` to leave every holder empty.

`lupaxa` is a namespace package. There is no `lupaxa/__init__.py`.

## Command Line Options

| Option                    | Meaning                                                    |
| ------------------------- | ---------------------------------------------------------- |
| `--create SECRET`         | Secret text to split. `-` reads stdin.                     |
| `--create-file PATH`      | File to split. `-` reads stdin. Text unless `--binary`.    |
| `--binary`                | Read and write the secret as raw bytes.                    |
| `--holder NAME`           | Public holder name. Repeat once per share, in index order. |
| `--reconstruct SHARE`     | Share files, share lines, or a directory of `share-*.txt`. |
| `--inspect SHARE`         | Show a share and check it against the commitment.          |
| `--replace SHARE`         | Mint a new share from a threshold of existing shares.      |
| `--index N`               | Index of the share created by `--replace`.                 |
| `--commitment PATH`       | Commitment file to write, update, or check.                |
| `--shares N`              | Number of shares to create.                                |
| `--threshold N`           | Shares required to reconstruct. At least 2.                |
| `--output`                | Print shares, or the reconstructed secret, to stdout.      |
| `--shares-directory PATH` | Directory for share files. Default: `shares`.              |
| `--help`, `-h`            | Print the command summary and exit.                        |
| `--version`               | Print the version and exit.                                |

<a href="https://github.com/the-lupaxa-project">
  <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
