"""Backup, restore, and health for one full-edition node.

Never deletes a campaign except by moving the whole data directory aside during a confirmed restore.
Never calls a license server. Never follows symlinks into a backup.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


LAYOUT = (
    "campaigns",
    "vulnerabilities",
    "infrastructure",
    "reports",
    "full",
    "full/live",
    "full/backups",
)


def data_dir() -> Path:
    return Path(os.environ.get("DARKMOON_DATA_DIR") or "darkmoon-settings")


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def ensure_layout(root: Path) -> List[str]:
    made = []
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    for rel in LAYOUT:
        path = root.joinpath(*rel.split("/"))
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            made.append(str(path))
        os.chmod(path, 0o700)
    return made


def ensure_secret(root: Path) -> str:
    """Create the at-rest key if neither the env nor the file is present. Does not print it."""
    if os.environ.get("DARKMOON_SECRET_KEY", "").strip():
        return "env"
    path = root / "full" / "secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and len(path.read_bytes().strip()) >= 16:
        os.chmod(path, 0o600)
        return "file"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, os.urandom(32).hex().encode("ascii") + b"\n")
    finally:
        os.close(fd)
    return "created"


def _secret_ok(root: Path) -> tuple:
    if os.environ.get("DARKMOON_SECRET_KEY", "").strip():
        return True, "env"
    path = root / "full" / "secret.key"
    if not path.exists():
        return False, "missing"
    mode = path.stat().st_mode & 0o777
    size = len(path.read_bytes().strip())
    if mode & 0o077:
        return False, "group or world readable"
    if size < 16:
        return False, "too short"
    return True, "file"


def _mem_available() -> Optional[int]:
    try:
        text = Path("/proc/meminfo").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    return None


def health(root: Optional[Path] = None) -> Dict[str, Any]:
    root = root or data_dir()
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str, required: bool = True) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail, "required": required})

    add("data_dir", root.is_dir() and os.access(root, os.W_OK), str(root))
    add("control_plane", (root / "full").is_dir(), str(root / "full"))
    secret_ok, secret_detail = _secret_ok(root)
    add("secret", secret_ok, secret_detail)
    try:
        usage = shutil.disk_usage(root if root.exists() else Path("."))
        free = usage.free
        add("disk", free >= 1 << 30, f"{free / (1024 ** 3):.1f} GiB free")
    except OSError as exc:
        add("disk", False, exc.__class__.__name__)
    mem = _mem_available()
    if mem is None:
        add("memory", True, "unknown", required=False)
    else:
        add("memory", mem >= 256 * 1024 * 1024, f"{mem / (1024 ** 2):.0f} MiB available")
    provider = root / "full" / "provider.env"
    if provider.exists():
        mode = provider.stat().st_mode & 0o777
        add("provider_env", mode & 0o077 == 0, oct(mode))
    else:
        add("provider_env", True, "absent", required=False)
    add("docker", shutil.which("docker") is not None, "optional", required=False)
    add("license_server", True, "not used")
    required_ok = all(row["ok"] for row in checks if row["required"])
    return {"ok": required_ok, "edition": "full", "license_required": False, "checks": checks}


def _skip(rel: Path) -> bool:
    return len(rel.parts) >= 2 and rel.parts[0] == "full" and rel.parts[1] == "backups"


def backup(root: Path, dest: Optional[Path] = None) -> Dict[str, Any]:
    if not root.is_dir():
        raise ValueError("data dir missing")
    dest_dir = dest or (root / "full" / "backups")
    dest_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    archive = dest_dir / f"darkmoon-backup-{_stamp()}.tar.gz"
    digest = hashlib.sha256()
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root)
            if _skip(rel) or path.is_symlink():
                continue
            tar.add(path, arcname=str(Path("data") / rel), recursive=False)
    with archive.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    os.chmod(archive, 0o600)
    manifest = archive.with_suffix(archive.suffix + ".sha256")
    manifest.write_text(digest.hexdigest() + "  " + archive.name + "\n", encoding="utf-8")
    os.chmod(manifest, 0o600)
    signature = _sign(archive, root)
    return {"archive": str(archive), "sha256": digest.hexdigest(), "signature": signature, "bytes": archive.stat().st_size}


def _signing_key(root: Path) -> bytes:
    raw = os.environ.get("DARKMOON_SECRET_KEY", "").strip()
    if not raw:
        path = root / "full" / "secret.key"
        if not path.is_file():
            raise ValueError("no signing key")
        raw = path.read_text(encoding="utf-8").strip()
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _mac(archive: Path, root: Path) -> str:
    mac = hmac.new(_signing_key(root), b"", hashlib.sha256)
    with archive.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            mac.update(chunk)
    return mac.hexdigest()


def _sign(archive: Path, root: Path) -> str:
    digest = _mac(archive, root)
    path = Path(str(archive) + ".sig")
    path.write_text(digest + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return digest


def verify_signature(archive: Path, root: Path) -> None:
    path = Path(str(archive) + ".sig")
    if not path.is_file():
        raise ValueError("backup is not signed")
    expected = path.read_text(encoding="utf-8").strip()
    actual = _mac(archive, root)
    if not hmac.compare_digest(expected, actual):
        raise ValueError("backup signature does not match")


def _safe_member(member: tarfile.TarInfo) -> bool:
    name = member.name.replace("\\", "/")
    if name.startswith("/") or name.startswith("../") or "/../" in name or name == "..":
        return False
    parts = Path(name).parts
    if ".." in parts:
        return False
    if member.issym() or member.islnk():
        return False
    return name == "data" or name.startswith("data/")


def restore(archive: Path, root: Path, confirm: bool = False) -> Dict[str, Any]:
    if confirm is not True:
        raise ValueError("restore requires confirm=true")
    if not archive.is_file():
        raise ValueError("backup not found")
    verify_signature(archive, root)
    stamp = _stamp()
    staging = root.parent / f".{root.name}.restore-{stamp}"
    previous = root.parent / f"{root.name}.previous-{stamp}"
    staging.mkdir(mode=0o700)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            if not members or any(not _safe_member(member) for member in members):
                raise ValueError("backup contains an unsafe path")
            tar.extractall(staging, members=members)
        payload = staging / "data"
        if not payload.is_dir():
            raise ValueError("backup has no data directory")
        if root.exists():
            os.rename(root, previous)
        os.rename(payload, root)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    os.chmod(root, 0o700)
    return {"restored": str(root), "previous": str(previous) if previous.exists() else None}


def drill(archive: Path, root: Path) -> Dict[str, Any]:
    """Check a signed backup under the temp dir. Does not replace the live data directory."""
    verify_signature(archive, root)
    staging = Path(tempfile.mkdtemp(prefix="dm-drill-"))
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            if not members or any(not _safe_member(member) for member in members):
                raise ValueError("backup contains an unsafe path")
            tar.extractall(staging, members=members)
        payload = staging / "data"
        if not payload.is_dir():
            raise ValueError("backup has no data directory")
        files = sum(1 for path in payload.rglob("*") if path.is_file())
        return {"ok": True, "archive": archive.name, "files": files, "replaced": False}
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def drill_latest(root: Path) -> Dict[str, Any]:
    folder = root / "full" / "backups"
    archives = sorted(folder.glob("darkmoon-backup-*.tar.gz")) if folder.is_dir() else []
    if not archives:
        return {"ok": False, "reason": "no backup", "replaced": False}
    return drill(archives[-1], root)


def update_plan(dirty: bool, behind: int, diverged: bool) -> Dict[str, Any]:
    """Fast-forward only. A dirty tree or a fork that diverged is refused, not merged."""
    if dirty:
        return {"action": "refuse", "reason": "working tree is dirty"}
    if diverged:
        return {"action": "refuse", "reason": "histories diverged; fast-forward only"}
    if behind <= 0:
        return {"action": "noop", "reason": "already contains the upstream tip"}
    return {"action": "fast-forward", "reason": f"{behind} commits behind"}
