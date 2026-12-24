# edel-03-witness

[简体中文](README_zh.md) · [Protocol v0.1](docs/spec-v0.1.md) · [Verification results](docs/verification-v0.1.md)

Edel Lab 03 is an offline proof-of-process experiment. Each edit adds a blinded document commitment, operation counts and a time offset to a SHA-256 chain. A local Ed25519 key signs the record and the final text digest. A reader can check the text against the record without seeing discarded drafts.

**A valid record cannot establish human authorship or a trusted creation time.**

![Four recordings of the same text in the local verification lab](docs/demo.gif)

## Quick start

Use Python 3.10 or newer (macOS, Linux, or Windows), enter the repository and run the launcher.

```sh
./start.sh
```

The launcher creates `.venv` on first use and installs `cryptography` from `requirements.txt`. Open [the local lab](http://127.0.0.1:8765/). Stop with Ctrl+C or choose another port with `./start.sh --port 8877`. The interface is in Chinese. Once dependencies are installed, the lab runs completely offline with no API key or external service.

1. **Replay** the four scenarios to compare incremental edits, a single paste, a changed digit and steady typing. Each uses the real recorder, signer and verifier with scripted events, a virtual clock and a signed `REPLAY` label.
2. **Write** under 自由写作. Use 导出凭证 to sign, verify and save the credential. Download the separate UTF-8 text with 下载正文. Switching scenes keeps the live session in the current tab.
3. **Verify** with 导入验真. Select both files to preserve exact line endings and any leading BOM. Open 凭证详情 to compare the same credential with another body.
4. **Bind a beacon** before editing via the footer or 新建. Supply a drand round and randomness or a Bitcoin block height and hash. The default `SIMULATED_BEACON` has no external time authority.

## CLI

Once the environment is set up, neither command needs a server or private key. Replace the file names with actual paths.

```sh
.venv/bin/python -m witness inspect edel-03.witness.json
.venv/bin/python -m witness verify edel-03.witness.json edel-03.txt --json
```

`inspect` checks only the record. Both commands accept `--public-key HEX` and `--beacon-hash HEX` for independently obtained 64-digit hexadecimal values. Exit codes are 0 for successful integrity checks, 1 for verification failure and 2 for usage or file errors. Behavioral labels such as `BURST_INJECTION` can accompany a valid signature and an exact body match.

## Trust and storage

- Records omit the text, deleted drafts and private key. Timing, counts, paste ranges and a linkable public key remain visible.
- The loopback service holds the latest document in memory. Refreshing the page loses access to it. Sessions expire after about 30 minutes without edits or issuance. Save both files before leaving.
- The private seed is unencrypted in `.witness/ed25519.key` with mode 0600. Keep it out of archives and version control. Verify public keys through an independent channel.
- A program can mimic human timing and corrections. Beacon comparison does not authenticate the beacon source or establish a deadline for the text. See the [threat model](docs/spec-v0.1.md).

## Tests

After the first launch, run these commands in the repository root.

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Licensed under the [MIT License](LICENSE).
