"""Offline inspection of the managed YRL CLI's public build capabilities."""
import json
import re
import selectors
import subprocess
from dataclasses import dataclass
from time import monotonic

MANAGED_CLIENT = "/opt/yrl/current/yrl"
MAX_DOCUMENT = 16_384
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,95}", re.ASCII)


class BuildInfoError(Exception):
    pass


@dataclass(frozen=True)
class BuildInfo:
    version: str
    revision: str
    clean: bool
    target: str
    lock: str


def parse(data: bytes) -> BuildInfo:
    if len(data) > MAX_DOCUMENT:
        raise BuildInfoError("The build information exceeds the size limit.")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = value
        return result

    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        if (not isinstance(obj, dict) or type(obj.get("schema_version")) is not int
                or obj["schema_version"] != 1 or obj.get("component_role") != "client"
                or obj.get("target_os") != "linux" or obj.get("effective_policy", False) is not None
                or type(obj.get("source_tree_clean")) is not bool):
            raise ValueError("Unexpected client schema")
        fields = [obj[name] for name in ("yrl_version", "git_commit", "target", "cargo_lock_sha256")]
        if not all(isinstance(value, str) and TOKEN.fullmatch(value) for value in fields):
            raise ValueError("Invalid metadata fields")
        version, revision, target, lock = fields
        if not re.fullmatch(r"[a-f0-9]{40}|unknown", revision) or not re.fullmatch(r"[a-f0-9]{64}", lock):
            raise ValueError("Invalid digests")
        if revision == "unknown" and obj["source_tree_clean"]:
            raise ValueError("Unknown source cannot be clean")
        return BuildInfo(version, revision, obj["source_tree_clean"], target, lock)
    except (ValueError, KeyError, TypeError, RecursionError):
        # The raw response is never shown or logged by the GUI.
        raise BuildInfoError("The CLI did not return recognized Linux client metadata.") from None


def inspect_managed_client() -> BuildInfo:
    """No shell, config files, account data, or connection; bounded child output."""
    try:
        proc = subprocess.Popen([MANAGED_CLIENT, "build-capabilities"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env={"LC_ALL": "C"},
                                close_fds=True)
    except FileNotFoundError:
        raise BuildInfoError("The managed YRL CLI is not installed.") from None
    except OSError:
        raise BuildInfoError("The managed YRL CLI could not start.") from None
    limit = monotonic() + 3.0
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while len(data) <= MAX_DOCUMENT:
                remaining = limit - monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise BuildInfoError("The CLI did not finish in time.")
                chunk = proc.stdout.read1(min(4096, MAX_DOCUMENT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
        if len(data) > MAX_DOCUMENT:
            raise BuildInfoError("The build information exceeds the size limit.")
        if proc.wait(timeout=max(0, limit - monotonic())) != 0:
            raise BuildInfoError("The CLI could not report its build information.")
        return parse(data)
    except subprocess.TimeoutExpired:
        raise BuildInfoError("The CLI did not finish in time.") from None
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()
