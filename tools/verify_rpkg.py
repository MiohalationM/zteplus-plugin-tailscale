#!/usr/bin/env python3
"""Read-only, offline RPKG v1 verifier (zero pip dependencies). Never extracts or executes."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import posixpath
import re
import stat
import struct
import sys
import tarfile

if __package__:
    from . import ed25519_pure
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ed25519_pure

MAX_PACKAGE = 32 << 20
MAX_EXPANDED = 64 << 20
MAX_MANIFEST = 64 << 10
MAX_SCHEMA = 128 << 10
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
VERSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}$")
LAN_PORT_RE = re.compile(r"^([1-9][0-9]{0,4})/(tcp|udp)$")
ARCH_MAP = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "linux-arm64": "arm64",
    "armv5": "armv5",
    "arm5": "armv5",
    "arm": "armv5",
    "linux-armv5-soft": "armv5",
    "any": "any",
    "all": "any",
    "noarch": "any",
}


def _read(path: Path, limit: int) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
        raise ValueError("invalid input file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        if not os.path.samestat(before, current) or current.st_size != before.st_size:
            raise ValueError("input changed")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if after.st_size != current.st_size or after.st_mtime_ns != current.st_mtime_ns:
            raise ValueError("input changed")
    if len(data) != before.st_size:
        raise ValueError("input changed")
    return data


def _safe_rel(name: str) -> str:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise ValueError(f"invalid archive path: {name!r}")
    clean = posixpath.normpath(name)
    if clean in (".", "..") or clean.startswith("../") or clean.startswith("/"):
        raise ValueError(f"escaping archive path: {name!r}")
    return clean


def _open_tar_bytes(data: bytes) -> bytes:
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            out = gz.read(MAX_EXPANDED + 1)
        if len(out) > MAX_EXPANDED:
            raise ValueError("archive expanded size exceeds limit")
        return out
    if len(data) >= 6 and data[:6] == b"\xfd7zXZ\x00":
        dec = lzma.LZMADecompressor()
        out = dec.decompress(data, max_length=MAX_EXPANDED + 1)
        if len(out) > MAX_EXPANDED or not dec.eof:
            raise ValueError("xz archive expanded size exceeds limit")
        return out
    return data


def _check_entry_elf(raw: bytes, arch: str) -> None:
    if raw.startswith(b"#!"):
        return
    if len(raw) < 20 or raw[:4] != b"\x7fELF":
        if arch == "any":
            return
        raise ValueError("entry is neither an ELF binary nor a #! script")
    ei_class = raw[4]
    e_machine = struct.unpack_from("<H", raw, 18)[0]
    if arch == "arm64" and (ei_class != 2 or e_machine != 183):
        raise ValueError("entry ELF arch mismatch (want arm64)")
    if arch == "armv5" and (ei_class != 1 or e_machine != 40):
        raise ValueError("entry ELF arch mismatch (want armv5)")


def _validate_manifest(manifest: dict) -> dict:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    fmt = manifest.get("format", 1)
    if fmt != 1:
        raise ValueError("unsupported format version")
    pid = str(manifest.get("id", "")).strip()
    if not ID_RE.fullmatch(pid):
        raise ValueError("invalid plugin id")
    name = str(manifest.get("name", "")).strip()
    if not name or len(name) > 64:
        raise ValueError("invalid plugin name")
    ver = str(manifest.get("version", "")).strip()
    if not VERSION_RE.fullmatch(ver):
        raise ValueError("invalid version")
    rev = manifest.get("revision", 1)
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        rev = 1
    arch = ARCH_MAP.get(str(manifest.get("arch", "")).strip().lower())
    if arch not in ("arm64", "armv5", "any"):
        raise ValueError("unsupported arch")
    kind = str(manifest.get("kind") or "service").strip()
    if kind not in ("service", "task", "page"):
        raise ValueError("unsupported kind")
    entry = str(manifest.get("entry") or "").strip()
    web_ui = manifest.get("web_ui")
    if kind == "page":
        if entry:
            raise ValueError("page plugin cannot set entry")
        if not isinstance(web_ui, dict) or (not web_ui.get("static_dir") and not web_ui.get("port")):
            raise ValueError("page plugin requires web_ui.static_dir")
    else:
        entry = _safe_rel(entry)
    mem = manifest.get("memory_mb", 0)
    if not isinstance(mem, int) or isinstance(mem, bool) or not 0 <= mem <= 512:
        raise ValueError("invalid memory_mb")
    cpu_aff = manifest.get("cpu_affinity", "")
    if cpu_aff is not None:
        if not isinstance(cpu_aff, str):
            raise ValueError("invalid cpu_affinity")
        cpu_aff = cpu_aff.strip().lower()
        if cpu_aff not in ("", "auto", "non_cpu0"):
            if not cpu_aff.isdigit() or not 0 <= int(cpu_aff) <= 15 or str(int(cpu_aff)) != cpu_aff:
                raise ValueError("invalid cpu_affinity")
    net = manifest.get("network")
    if net is not None:
        if not isinstance(net, dict):
            raise ValueError("invalid network object")
        for key in ("dns_port", "redirect_tcp_port", "redirect_udp_port"):
            port = net.get(key, 0)
            if port and (not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535):
                raise ValueError(f"invalid {key}")
        for spec in net.get("lan_ports") or []:
            m = LAN_PORT_RE.fullmatch(str(spec).strip().lower())
            if not m or not 1 <= int(m.group(1)) <= 65535:
                raise ValueError("invalid lan_port")
        for hook in ("net_up", "net_down"):
            val = net.get(hook)
            if val:
                if not manifest.get("privileged"):
                    raise ValueError(f"{hook} requires privileged=true")
                _safe_rel(str(val))
    return {
        "id": pid,
        "name": name,
        "version": ver,
        "revision": rev,
        "arch": arch,
        "kind": kind,
        "entry": entry,
        "publisher": str(manifest.get("publisher") or ""),
        "privileged": bool(manifest.get("privileged", False)),
    }


def verify_package(data: bytes, public: bytes | None = None) -> dict:
    if not 0 < len(data) <= MAX_PACKAGE:
        raise ValueError("invalid package size")
    if public is not None and len(public) != 32:
        raise ValueError("invalid public key length")
    tar_bytes = _open_tar_bytes(data)
    files: dict[str, bytes] = {}
    expanded = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError(f"unsupported archive member type: {member.name!r}")
                clean = _safe_rel(member.name)
                if clean in files:
                    raise ValueError(f"duplicate archive member: {clean!r}")
                if member.size < 0 or expanded + member.size > MAX_EXPANDED:
                    raise ValueError("expanded size exceeds limit")
                stream = tf.extractfile(member)
                if stream is None:
                    raise ValueError("cannot read member")
                payload = stream.read(member.size + 1)
                if len(payload) != member.size:
                    raise ValueError("truncated member")
                expanded += member.size
                files[clean] = payload
    except tarfile.TarError as exc:
        raise ValueError(f"invalid tar archive: {exc}") from exc

    manifest_raw = files.get("manifest.json")
    if not manifest_raw or len(manifest_raw) > MAX_MANIFEST:
        raise ValueError("missing or oversized manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    info = _validate_manifest(manifest)
    if "files" in manifest:
        actual = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()
                  if name not in ("manifest.json", "signature.sig")}
        if manifest["files"] != actual:
            raise ValueError("package file digest mismatch")

    if "ui-schema.json" in files:
        if len(files["ui-schema.json"]) > MAX_SCHEMA:
            raise ValueError("ui-schema.json too large")
        json.loads(files["ui-schema.json"].decode("utf-8"))

    entry = info["entry"]
    if entry:
        if entry in files:
            _check_entry_elf(files[entry], info["arch"])
        elif entry + ".xz" in files:
            dec = lzma.LZMADecompressor()
            raw_entry = dec.decompress(files[entry + ".xz"], max_length=MAX_EXPANDED + 1)
            if len(raw_entry) > MAX_EXPANDED or not dec.eof:
                raise ValueError("decompressed entry exceeds limit")
            _check_entry_elf(raw_entry, info["arch"])
        else:
            raise ValueError("missing declared entry")

    sig_raw = files.get("signature.sig")
    if sig_raw is not None:
        if len(sig_raw) != 64:
            raise ValueError("invalid signature length")
        if public is not None:
            if not ed25519_pure.verify(public, b"rpkg-v1\n" + manifest_raw, sig_raw):
                raise ValueError("invalid Ed25519 signature")
            pub_hash = hashlib.sha256(public).hexdigest()
            if info["publisher"] and info["publisher"] != pub_hash:
                raise ValueError("publisher digest mismatch")
            sig_status = "verified"
            publisher = pub_hash
        else:
            sig_status = "signed_unverified"
            publisher = info["publisher"]
    else:
        if public is not None:
            raise ValueError("package is unsigned but --pub was provided")
        sig_status = "unsigned"
        publisher = ""

    return {
        "id": info["id"],
        "version": info["version"],
        "revision": info["revision"],
        "arch": info["arch"],
        "kind": info["kind"],
        "publisher": publisher,
        "signature_status": sig_status,
        "package_bytes": len(data),
        "expanded_bytes": expanded,
        "package_sha256": hashlib.sha256(data).hexdigest(),
        "files": sorted(files.keys()),
    }


def parse_public_key(raw: bytes) -> bytes:
    s = raw.strip()
    if s.startswith(b"rpkg-v1-public "):
        s = s[len(b"rpkg-v1-public "):].strip()
    if not re.fullmatch(rb"[0-9a-fA-F]{64}", s):
        raise ValueError("invalid public key")
    return bytes.fromhex(s.decode("ascii"))


def verify_files(path: Path, pub: Path | None = None, current: Path | None = None) -> dict:
    public = parse_public_key(_read(pub, 128)) if pub is not None else None
    report = verify_package(_read(path, MAX_PACKAGE), public)
    if current is not None:
        old = verify_package(_read(current, MAX_PACKAGE), public)
        if report["id"] != old["id"] or report["arch"] != old["arch"]:
            raise ValueError("incompatible package identity or arch")
        if public is not None and report["publisher"] != old["publisher"]:
            raise ValueError("publisher changed")
        if report["revision"] <= old["revision"]:
            raise ValueError("not a newer revision")
        report["previous_sha256"] = old["package_sha256"]
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--in", dest="package", type=Path, required=True, help="local .rpkg file")
    parser.add_argument("--pub", type=Path, help="optional Ed25519 publisher public key")
    parser.add_argument("--current", type=Path, help="optional current .rpkg to check upgrade compatibility")
    args = parser.parse_args()
    try:
        result = verify_files(args.package, args.pub, args.current)
    except (OSError, ValueError, TypeError, KeyError, UnicodeDecodeError, lzma.LZMAError):
        print("RPKG verification failed. Check the package, public key and upgrade compatibility.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
