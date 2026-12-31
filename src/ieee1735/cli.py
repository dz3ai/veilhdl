from __future__ import annotations

import argparse
import json
import os
import re
import sys
import warnings
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from . import crypto
from ._version import __version__
from .api import inspect_protected, protect, unprotect
from .errors import IEEE1735Error, KeyringError, PolicyError
from .fileio import write_files_atomic
from .key_sources import (
    KeyCandidate,
    read_source,
    resolve_imported_keys,
    validate_fingerprint_pin,
)
from .keyring import load_keyring
from .models import Language
from .vendor_registry import (
    FETCHABLE_VENDORS,
    IMPORT_VENDORS,
    RegistryEntry,
    discover_vendor_keys,
    list_registered_keys,
    register_keys,
)

_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class _CliUsageError(Exception):
    pass


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        raise _CliUsageError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="ieee1735",
        description="Protect, inspect, and recover HDL with IEEE 1735 V1 envelopes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen = subparsers.add_parser("keygen", help="generate an RSA key pair for local use")
    keygen.add_argument("--bits", type=int, default=3072, choices=(2048, 3072, 4096))
    keygen.add_argument("--out-dir", default=".")
    keygen.add_argument("--prefix", default="ieee1735")
    keygen.add_argument("--force", action="store_true")
    keygen.set_defaults(handler=_cmd_keygen)

    encrypt = subparsers.add_parser("encrypt", help="protect HDL for one or more recipients")
    encrypt.add_argument("input")
    encrypt.add_argument("--keyring", required=True)
    encrypt.add_argument("--output")
    encrypt.add_argument("--language", choices=("verilog", "vhdl"))
    encrypt.add_argument("--data-method", default="aes128-cbc")
    encrypt.add_argument("--line-length", type=int, default=76)
    encrypt.add_argument("--allow-legacy-rsa", action="store_true")
    encrypt.add_argument("--force", action="store_true")
    encrypt.set_defaults(handler=_cmd_encrypt)

    decrypt = subparsers.add_parser("decrypt", help="recover an HDL document")
    decrypt.add_argument("input")
    decrypt.add_argument("--key", action="append", required=True)
    decrypt.add_argument("--output")
    decrypt.add_argument("--force", action="store_true")
    decrypt.set_defaults(handler=_cmd_decrypt)

    inspect = subparsers.add_parser("inspect", help="show envelope metadata without decrypting")
    inspect.add_argument("input")
    inspect.add_argument("--json", dest="json_output", action="store_true")
    inspect.set_defaults(handler=_cmd_inspect)

    keys = subparsers.add_parser("keys", help="discover, import, and list vendor public keys")
    key_commands = keys.add_subparsers(dest="keys_command", required=True)

    fetch = key_commands.add_parser("fetch", help="discover keys in a local EDA installation")
    fetch.add_argument("--vendor", required=True, choices=FETCHABLE_VENDORS)
    fetch.add_argument("--tool-root")
    fetch.add_argument("--key-name")
    fetch.add_argument("--registry-dir", default="vendor-keys")
    fetch.add_argument("--force", action="store_true")
    fetch.add_argument("--json", dest="json_output", action="store_true")
    fetch.set_defaults(handler=_cmd_keys_fetch)

    import_parser = key_commands.add_parser(
        "import",
        help="import key_public_key blocks or a raw RSA public key",
    )
    import_parser.add_argument("source")
    import_parser.add_argument("--vendor", required=True, choices=IMPORT_VENDORS)
    import_parser.add_argument("--owner")
    import_parser.add_argument("--key-name")
    import_parser.add_argument("--sha256")
    import_parser.add_argument("--registry-dir", default="vendor-keys")
    import_parser.add_argument("--force", action="store_true")
    import_parser.add_argument("--json", dest="json_output", action="store_true")
    import_parser.set_defaults(handler=_cmd_keys_import)

    list_parser = key_commands.add_parser("list", help="list registered vendor public keys")
    list_parser.add_argument("--registry-dir", default="vendor-keys")
    list_parser.add_argument("--json", dest="json_output", action="store_true")
    list_parser.set_defaults(handler=_cmd_keys_list)

    return parser


def _default_output(input_path: Path, tag: str) -> Path:
    return input_path.with_name(f"{input_path.stem}.{tag}{input_path.suffix}")


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(str(left.resolve())) == os.path.normcase(str(right.resolve()))


def _preflight_output(input_path: Path, output_path: Path, force: bool) -> None:
    if _same_path(input_path, output_path):
        raise PolicyError("output must be different from the input path")
    if output_path.exists() and not force:
        raise FileExistsError(f"output already exists: {output_path}; use --force to overwrite")


def _read_text(path: Path) -> str:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise OSError(f"cannot read input {path}: {exc}") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"input {path} is not valid UTF-8") from exc


def _write_text(path: Path, text: str, force: bool, mode: int = 0o644) -> None:
    write_files_atomic({path: (text.encode("utf-8"), mode)}, force)


def _read_private_key(path: Path):
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise KeyringError(f"cannot read private key {path}: {exc}") from exc
    return crypto.load_private_key(data)


def _cmd_keygen(args: argparse.Namespace) -> int:
    prefix = args.prefix
    if not _PREFIX_RE.fullmatch(prefix) or prefix in {".", ".."}:
        raise ValueError("--prefix must contain only letters, digits, '.', '_' or '-'")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    private_key = crypto.generate_rsa_keypair(args.bits)
    private_path = out_dir / f"{prefix}-private.pem"
    public_path = out_dir / f"{prefix}-public.pem"
    write_files_atomic(
        {
            private_path: (crypto.private_key_pem(private_key), 0o600),
            public_path: (crypto.public_key_pem(private_key.public_key()), 0o644),
        },
        args.force,
    )
    print(f"Wrote {private_path} and {public_path}")
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    output_path = Path(args.output) if args.output else _default_output(input_path, "protected")
    _preflight_output(input_path, output_path, args.force)
    source = _read_text(input_path)
    if args.language:
        language = Language(args.language)
    else:
        language = Language.from_suffix(input_path.suffix)
        if language is None:
            raise ValueError(
                f"cannot infer HDL language from {input_path}; use --language verilog or --language vhdl"
            )
    recipients = load_keyring(args.keyring)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", UserWarning)
        protected = protect(
            source,
            recipients,
            language=language,
            data_method=args.data_method,
            line_length=args.line_length,
            allow_legacy_rsa=args.allow_legacy_rsa,
        )
    for item in caught:
        print(f"warning: {item.message}", file=sys.stderr)
    _write_text(output_path, protected, args.force)
    print(f"Wrote {output_path}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    output_path = Path(args.output) if args.output else _default_output(input_path, "decrypted")
    _preflight_output(input_path, output_path, args.force)
    source = _read_text(input_path)
    keys = [_read_private_key(Path(path)) for path in args.key]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", UserWarning)
        plaintext = unprotect(source, keys)
    for item in caught:
        print(f"warning: {item.message}", file=sys.stderr)
    _write_text(output_path, plaintext, args.force, mode=0o600)
    print(f"Wrote {output_path}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    infos = inspect_protected(_read_text(Path(args.input)))
    if args.json_output:
        print(json.dumps({"envelopes": [asdict(info) for info in infos]}, indent=2, ensure_ascii=False))
        return 0
    if not infos:
        print("No IEEE 1735 V1 protected envelopes found.")
        return 0
    for info in infos:
        print(
            f"Envelope {info.index + 1}: version={info.version}, method={info.data_method}, "
            f"lines {info.start_line}-{info.end_line}, data={info.data_bytes} bytes"
        )
        if info.encrypt_agent:
            print(f"  encrypt_agent: {info.encrypt_agent}")
        for block in info.key_blocks:
            print(
                f"  recipient: {block.key_owner} / {block.key_name} "
                f"(method={block.key_method}, key_block={block.payload_bytes} bytes)"
            )
    return 0


def _entry_dict(entry: RegistryEntry) -> dict[str, object]:
    return {
        "key_owner": entry.key_owner,
        "key_name": entry.key_name,
        "fingerprint_sha256": entry.fingerprint,
        "rsa_bits": entry.rsa_bits,
        "file": entry.file,
        "source_kind": entry.source_kind,
        "vendor": entry.vendor,
        "source": entry.source,
        "imported_at": entry.imported_at,
    }


def _print_entries(entries: Sequence[RegistryEntry], json_output: bool) -> None:
    if json_output:
        print(json.dumps({"keys": [_entry_dict(entry) for entry in entries]}, indent=2, ensure_ascii=False))
        return
    if not entries:
        print("No vendor keys registered.")
        return
    for entry in entries:
        print(f"{entry.key_owner} / {entry.key_name}")
        print(f"  rsa_bits: {entry.rsa_bits}")
        print(f"  fingerprint_sha256: {entry.fingerprint}")
        print(f"  vendor: {entry.vendor}")
        print(f"  source ({entry.source_kind}): {entry.source}")
        print(f"  registry_file: {entry.file}")


def _cmd_keys_fetch(args: argparse.Namespace) -> int:
    candidates = discover_vendor_keys(args.vendor, args.tool_root, args.key_name)
    entries = register_keys(Path(args.registry_dir), candidates, force=args.force)
    _print_entries(entries, args.json_output)
    return 0


def _cmd_keys_import(args: argparse.Namespace) -> int:
    text, source_kind, source_value = read_source(args.source)
    keys = resolve_imported_keys(text, args.owner, args.key_name)
    if args.sha256 is not None:
        validate_fingerprint_pin(keys, args.sha256)
    else:
        print(
            "warning: no --sha256 fingerprint pin supplied; verify the key against an official source",
            file=sys.stderr,
        )
    candidates = tuple(
        KeyCandidate(key=key, vendor=args.vendor, source_kind=source_kind, source=source_value)
        for key in keys
    )
    entries = register_keys(Path(args.registry_dir), candidates, force=args.force)
    _print_entries(entries, args.json_output)
    return 0


def _cmd_keys_list(args: argparse.Namespace) -> int:
    _print_entries(list_registered_keys(Path(args.registry_dir)), args.json_output)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except _CliUsageError as exc:
        print(f"ieee1735: error: {exc}", file=sys.stderr)
        return 2
    try:
        return args.handler(args)
    except (IEEE1735Error, OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
