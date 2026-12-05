"""A4 PDF writer, plus optional Standard-handler (revision 2) encryption."""

from __future__ import annotations

import hashlib
import secrets
from typing import Iterable, List

_PAD = bytes([
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41,
    0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
    0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
])


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int = 90) -> List[str]:
    lines: List[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw.strip() == "":
            lines.append("")
            continue
        words = raw.split(" ")
        cur = ""
        for word in words:
            while len(word) > width:
                if cur:
                    lines.append(cur)
                    cur = ""
                lines.append(word[:width])
                word = word[width:]
            trial = word if not cur else cur + " " + word
            if len(trial) <= width:
                cur = trial
            else:
                lines.append(cur)
                cur = word
        if cur:
            lines.append(cur)
    return lines or [""]


def _paginate(lines: Iterable[str], per_page: int = 52) -> List[List[str]]:
    rows = list(lines)
    if not rows:
        return [[""]]
    return [rows[i:i + per_page] for i in range(0, len(rows), per_page)]


def _page_stream(lines: List[str]) -> bytes:
    commands = ["BT", "/F1 10 Tf", "50 800 Td", "12 TL"]
    for line in lines:
        safe = _escape(line).encode("latin-1", errors="replace").decode("latin-1")
        commands.append(f"({safe}) Tj")
        commands.append("T*")
    commands.append("ET")
    return "\n".join(commands).encode("latin-1", errors="replace")


def _assemble(contents: List[bytes], encrypt: bytes = b"", file_id: bytes = b"") -> bytes:
    objects: List[bytes] = []

    def add(payload: bytes) -> int:
        objects.append(payload)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    content_ids = []
    for stream in contents:
        content_ids.append(add(f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"))
    page_ids = [add(b" ") for _ in content_ids]
    pages_id = add(b" ")
    encrypt_id = add(encrypt) if encrypt else 0
    catalog_id = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii"))
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Count {len(page_ids)} /Kids [{kids}] >>".encode("ascii")
    for pid, cid in zip(page_ids, content_ids):
        objects[pid - 1] = (
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 595 842] "
            f"/Contents {cid} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>"
        ).encode("ascii")

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{i} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")
    xref = len(out)
    ident = file_id.hex() if file_id else ""
    extra = ""
    if encrypt_id:
        extra = f" /Encrypt {encrypt_id} 0 R /ID [<{ident}> <{ident}>]"
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objects) + 1} /Root {catalog_id} 0 R{extra} >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def render_pdf(title: str, body: str) -> bytes:
    pages = _paginate(_wrap(f"{title}\n\n{body}"))
    return _assemble([_page_stream(page) for page in pages])


def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def _pad_password(password: str) -> bytes:
    raw = password.encode("latin-1", errors="replace")[:32]
    return (raw + _PAD)[:32]


def render_protected_pdf(title: str, body: str, password: str) -> bytes:
    """Revision-2 standard security. The page stream does not contain the cleartext."""
    if not password or len(password) < 4:
        raise ValueError("pdf password must be at least 4 characters")
    pages = _paginate(_wrap(f"{title}\n\n{body}"))
    # One page is enough for the password wrapper used by the API; longer reports
    # stay in the clear Markdown file. The protected download is the first page
    # plus a pointer, encrypted. Multi-page encryption uses the same key per object.
    streams = [_page_stream(page) for page in pages]
    file_id = secrets.token_bytes(16)
    permissions = -4
    owner_key = hashlib.md5(_pad_password(password)).digest()[:5]
    owner = rc4(owner_key, _pad_password(password))
    md = hashlib.md5()
    md.update(_pad_password(password))
    md.update(owner)
    md.update((permissions & 0xFFFFFFFF).to_bytes(4, "little"))
    md.update(file_id)
    file_key = md.digest()[:5]
    user = rc4(file_key, _PAD)

    # Content object numbers are assigned after the font (object 1), so the first
    # content object is 2, then 3, ... We encrypt with those numbers.
    encrypted = []
    for index, stream in enumerate(streams):
        obj_num = 2 + index
        md5 = hashlib.md5(file_key + bytes((obj_num & 0xFF, (obj_num >> 8) & 0xFF, (obj_num >> 16) & 0xFF, 0, 0)))
        encrypted.append(rc4(md5.digest()[:10], stream))
    encrypt_dict = (
        b"<< /Filter /Standard /V 1 /R 2 /P " + str(permissions).encode("ascii")
        + b" /O <" + owner.hex().encode("ascii") + b"> /U <" + user.hex().encode("ascii")
        + b"> /Length 40 >>"
    )
    return _assemble(encrypted, encrypt=encrypt_dict, file_id=file_id)
