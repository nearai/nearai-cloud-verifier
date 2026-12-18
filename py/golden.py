"""Lookups against a published allowlist file (version 1).

The file lists container images, compose files, OS images and a few identifiers that are
accepted for a deployment. An entry is accepted when ``valid_from <= now`` and it has no
``revoked_at`` (or ``now < revoked_at``). Times are RFC 3339 UTC and end in ``Z``.

This module does no network access, except for the optional https load in ``load`` and
the injectable ``fetch`` used by ``fetch_compose_file``.
"""

import json
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Callable, List, Optional, Tuple

import requests

ACCEPTED = "accepted"
NOT_LISTED = "not listed"
NOT_YET_VALID = "not yet valid"
REVOKED = "revoked"
MISMATCH = "mismatch"

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_REQUIRED_MAPS = ("images", "compose_files", "os_images", "keys")
_IMAGE_REF = re.compile(r"([A-Za-z0-9][A-Za-z0-9._:/-]*)@sha256:([0-9a-fA-F]{64})")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_REPO_URL = re.compile(r"^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$")
OS_KINDS = ("cloud_api", "inference")


class AllowlistError(Exception):
    """The allowlist could not be loaded, or a check against it failed."""


@dataclass(frozen=True)
class Lookup:
    """Outcome of one lookup. ``status`` is one of the module constants."""

    status: str
    what: str
    entry: Optional[dict] = None
    detail: str = ""

    @property
    def accepted(self) -> bool:
        return self.status == ACCEPTED

    def message(self) -> str:
        text = f"{self.what}: {self.status}"
        return f"{text} ({self.detail})" if self.detail else text


def parse_time(value: str) -> datetime:
    """Parse an RFC 3339 UTC time ending in ``Z``."""
    if not isinstance(value, str):
        raise AllowlistError(f"time must be a string, got {type(value).__name__}")
    try:
        return datetime.strptime(value, _TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise AllowlistError(f"invalid time {value!r}: expected YYYY-MM-DDTHH:MM:SSZ") from None


def _now(now: Optional[datetime]) -> datetime:
    return now if now is not None else datetime.now(timezone.utc)


def entry_status(entry: Any, now: Optional[datetime] = None) -> str:
    """Return ACCEPTED, NOT_YET_VALID or REVOKED for one entry."""
    now = _now(now)
    if not isinstance(entry, dict) or "valid_from" not in entry:
        raise AllowlistError("entry has no valid_from")
    if parse_time(entry["valid_from"]) > now:
        return NOT_YET_VALID
    if "revoked_at" in entry and not now < parse_time(entry["revoked_at"]):
        return REVOKED
    return ACCEPTED


def is_accepted(entry: Any, now: Optional[datetime] = None) -> bool:
    return entry_status(entry, now) == ACCEPTED


def canonical_image_name(ref: str) -> str:
    """Lower case, no ``docker.io/library/`` or ``docker.io/`` prefix, no tag or digest."""
    name = ref.strip().lower().split("@", 1)[0]
    for prefix in ("docker.io/library/", "docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    head, slash, last = name.rpartition("/")
    if ":" in last:
        last = last.split(":", 1)[0]
    return head + slash + last


def extract_image_refs(text: str) -> List[Tuple[str, str]]:
    """Every ``name@sha256:<64 hex>`` in a compose or YAML text, as (canonical name, "sha256:...").

    Duplicates are removed; order of first appearance is kept.
    """
    seen = set()
    found = []
    for match in _IMAGE_REF.finditer(text):
        item = (canonical_image_name(match.group(1)), "sha256:" + match.group(2).lower())
        if item not in seen:
            seen.add(item)
            found.append(item)
    return found


class Allowlist:
    def __init__(self, data: dict, now: Optional[datetime] = None):
        self.data = data
        self.now = now

    # lookups -------------------------------------------------------------

    def _judge(self, what: str, entry: Optional[dict], now: Optional[datetime]) -> Lookup:
        if entry is None:
            return Lookup(NOT_LISTED, what)
        status = entry_status(entry, now if now is not None else self.now)
        detail = ""
        if status == NOT_YET_VALID:
            detail = f"valid from {entry['valid_from']}"
        elif status == REVOKED:
            detail = f"revoked at {entry['revoked_at']}"
        return Lookup(status, what, entry, detail)

    def image(self, name_or_ref: str, digest: Optional[str] = None, now: Optional[datetime] = None) -> Lookup:
        """Look up an image. ``name_or_ref`` may be a full ``name[:tag]@sha256:...`` reference."""
        if digest is None:
            if "@" not in name_or_ref:
                raise ValueError("a digest is required")
            digest = name_or_ref.split("@", 1)[1]
        digest = digest.lower()
        if not digest.startswith("sha256:"):
            digest = "sha256:" + digest
        name = canonical_image_name(name_or_ref)
        entry = (self.data["images"].get(name) or {}).get(digest)
        return self._judge(f"image {name}@{digest}", entry, now)

    def compose_file(self, file_sha256: str, now: Optional[datetime] = None) -> Lookup:
        key = file_sha256.lower().removeprefix("sha256:")
        return self._judge(f"compose file sha256:{key}", self.data["compose_files"].get(key), now)

    def os_image(self, os_image_hash: str, now: Optional[datetime] = None) -> Lookup:
        key = os_image_hash.lower().removeprefix("0x")
        return self._judge(f"OS image {key}", self.data["os_images"].get(key), now)

    # combined checks -----------------------------------------------------

    def check_os_image(
        self,
        kind: str,
        os_image_hash: str,
        mrtd: str,
        rtmr0: str,
        rtmr1: str,
        rtmr2: str,
        now: Optional[datetime] = None,
    ) -> Lookup:
        """The OS image must be accepted, of the given kind, and one of its shapes must match all four registers."""
        result = self.os_image(os_image_hash, now)
        if not result.accepted:
            return result
        entry = result.entry
        if entry.get("kind") != kind:
            return Lookup(MISMATCH, result.what, entry, f"listed as kind {entry.get('kind')!r}, expected {kind!r}")
        wanted = tuple(str(v).lower().removeprefix("0x") for v in (mrtd, rtmr0, rtmr1, rtmr2))
        for shape in entry.get("shapes", []):
            if tuple(str(shape.get(k, "")).lower() for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2")) == wanted:
                return result
        return Lookup(MISMATCH, result.what, entry, "mrtd/rtmr0..2 match none of the listed shapes")

    def check_app_id(self, kind: str, app_id: str) -> Lookup:
        """``app_id`` must equal the listed id for ``kind`` (``cloud_api`` or ``inference``)."""
        listed = (self.data["keys"].get("app_ids") or {}).get(kind)
        what = f"app_id for {kind}"
        if listed is None:
            return Lookup(NOT_LISTED, what)
        if str(app_id).lower().removeprefix("0x") != str(listed).lower().removeprefix("0x"):
            return Lookup(MISMATCH, what, None, "differs from the listed app_id")
        return Lookup(ACCEPTED, what)

    def check_images_in_text(self, text: str, now: Optional[datetime] = None) -> List[Lookup]:
        """One lookup per ``image@sha256`` in ``text``."""
        return [self.image(name, digest, now) for name, digest in extract_image_refs(text)]


def validate_shape(data: Any) -> dict:
    if not isinstance(data, dict):
        raise AllowlistError("allowlist must be a JSON object")
    if data.get("schema_version") != 1:
        raise AllowlistError(f"unsupported schema_version {data.get('schema_version')!r}: expected 1")
    for name in _REQUIRED_MAPS:
        if not isinstance(data.get(name), dict):
            raise AllowlistError(f"allowlist is missing the {name!r} map")
    return data


def load(source: str, now: Optional[datetime] = None, get: Callable[[str], bytes] = None) -> Allowlist:
    """Load the file from a local path or an https URL."""
    if source.lower().startswith("https://"):
        try:
            raw = (get or _http_get)(source)
        except requests.RequestException as e:
            raise AllowlistError(f"could not download the allowlist: {type(e).__name__}") from None
    elif "://" in source:
        raise AllowlistError("allowlist URL must use https")
    else:
        try:
            with open(source, "rb") as handle:
                raw = handle.read()
        except OSError as e:
            raise AllowlistError(f"could not read the allowlist file: {e.strerror}") from None
    try:
        data = json.loads(raw)
    except ValueError:
        raise AllowlistError("allowlist is not valid JSON") from None
    return Allowlist(validate_shape(data), now)


def _http_get(url: str) -> bytes:
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    return response.content


def compose_file_url(repo: str, commit: str, path: str) -> str:
    """https://raw.githubusercontent.com/<owner>/<repo>/<commit>/<path> for a repo URL from an entry."""
    match = _REPO_URL.match(repo or "")
    if not match:
        raise AllowlistError("listed repo is not a https://github.com/<owner>/<repo> URL")
    if not _COMMIT.match(commit or ""):
        raise AllowlistError("commit must be 40 lowercase hex characters")
    if not path or path.startswith("/") or ".." in path.split("/"):
        raise AllowlistError("file path must be relative and must not contain '..'")
    owner, name = match.groups()
    return f"https://raw.githubusercontent.com/{owner}/{name}/{commit}/{urllib.parse.quote(path)}"


def fetch_compose_file(
    entry: dict, commit: str, path: str, expected_sha256: str, fetch: Callable[[str], bytes] = None
) -> Tuple[Optional[bytes], Lookup]:
    """Fetch the YAML named by an action and compare its hash. Returns (bytes or None, result)."""
    what = f"compose file download sha256:{expected_sha256}"
    try:
        url = compose_file_url(entry.get("repo"), commit, path)
    except AllowlistError as e:
        return None, Lookup(MISMATCH, what, entry, str(e))
    try:
        body = (fetch or _http_get)(url)
    except requests.RequestException as e:
        return None, Lookup(MISMATCH, what, entry, f"download failed ({type(e).__name__})")
    digest = sha256(body).hexdigest()
    if digest != expected_sha256.lower().removeprefix("sha256:"):
        return None, Lookup(MISMATCH, what, entry, "downloaded bytes hash to a different value")
    return body, Lookup(ACCEPTED, what, entry)
