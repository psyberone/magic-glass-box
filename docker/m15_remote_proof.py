#!/usr/local/bin/python
from __future__ import annotations

import errno
import gzip
import hashlib
import io
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path

MAX_EVIDENCE_BYTES = 1024 * 1024
MAX_PROC_NET_BYTES = 64 * 1024
MAX_TEST_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ISOLATION_SCAN_BYTES = 64 * 1024 * 1024
MAX_ISOLATION_SCAN_PATHS = 200_000
PROCESS_STOP_SECONDS = 5
WORKSPACE = Path("/workspace")
ARTIFACT_ENV = "MGB_ARTIFACT_PATH"
INERT_NETWORK_INTERFACES = frozenset(
    {
        "erspan0",
        "gre0",
        "gretap0",
        "ip6gre0",
        "ip6tnl0",
        "ip6_vti0",
        "ip_vti0",
        "sit0",
        "tunl0",
    }
)
FORBIDDEN_ENVIRONMENT = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "AZURE_CLIENT_SECRET",
        "AZURE_STORAGE_KEY",
        "DOCKER_AUTH_CONFIG",
        "DOCKER_CONFIG",
        "DOCKER_HOST",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "SSH_AGENT_PID",
        "SSH_AUTH_SOCK",
    }
)
TEST_MODULES = (
    "tests.test_execution_operations",
    "tests.test_execution_provider",
    "tests.test_execution_provider_cli",
    "tests.test_remote_runner",
)
TEST_COUNT_RE = re.compile(r"^Ran ([0-9]+) tests? in [0-9.]+s$", re.MULTILINE)
ISOLATION_TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")


class ProofError(RuntimeError):
    pass


def forbidden_environment(environment: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(sorted(FORBIDDEN_ENVIRONMENT.intersection(environment)))


def network_interfaces(document: str) -> tuple[str, ...]:
    if (
        not isinstance(document, str)
        or len(document.encode("utf-8")) > MAX_PROC_NET_BYTES
    ):
        raise ProofError("network interface inventory is invalid")
    interfaces: list[str] = []
    for line in document.splitlines():
        if ":" not in line:
            continue
        name = line.split(":", 1)[0].strip()
        if not name or any(mark.isspace() for mark in name):
            raise ProofError("network interface inventory is invalid")
        interfaces.append(name)
    if not interfaces or len(set(interfaces)) != len(interfaces):
        raise ProofError("network interface inventory is invalid")
    if "lo" not in interfaces or not set(interfaces).issubset(
        {"lo", *INERT_NETWORK_INTERFACES}
    ):
        raise ProofError("unexpected network interface is available")
    return tuple(interfaces)


def assert_loopback_routes(ipv4_document: str, ipv6_document: str) -> None:
    for document in (ipv4_document, ipv6_document):
        if (
            not isinstance(document, str)
            or len(document.encode("utf-8")) > MAX_PROC_NET_BYTES
        ):
            raise ProofError("network route inventory is invalid")
    ipv4_lines = [line.split() for line in ipv4_document.splitlines() if line.strip()]
    if not ipv4_lines or ipv4_lines[0][0] != "Iface":
        raise ProofError("network route inventory is invalid")
    if any(not fields or fields[0] != "lo" for fields in ipv4_lines[1:]):
        raise ProofError("unexpected network route is available")
    ipv6_lines = [line.split() for line in ipv6_document.splitlines() if line.strip()]
    if any(len(fields) != 10 or fields[-1] != "lo" for fields in ipv6_lines):
        raise ProofError("unexpected network route is available")


def evidence_archive(
    summary: Mapping[str, object], *, filename: str = "m15-proof.json"
) -> bytes:
    if filename not in {"m15-proof.json", "m19b-isolation.json"}:
        raise ProofError("proof evidence filename is invalid")
    payload = (
        json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")
    output = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed,
        tarfile.open(
            fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT
        ) as archive,
    ):
        member = tarfile.TarInfo(filename)
        member.size = len(payload)
        member.mode = 0o644
        member.uid = 0
        member.gid = 0
        member.uname = ""
        member.gname = ""
        member.mtime = 0
        archive.addfile(member, io.BytesIO(payload))
    value = output.getvalue()
    if not value or len(value) > MAX_EVIDENCE_BYTES:
        raise ProofError("proof evidence archive is invalid")
    return value


def test_command(workspace: Path) -> tuple[str, ...]:
    if workspace != WORKSPACE:
        raise ProofError("proof workspace is invalid")
    return (sys.executable, "-m", "unittest", *TEST_MODULES, "-v")


def test_count_from_output(stdout: str, stderr: str) -> int:
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise ProofError("focused test count is invalid")
    if (
        len(stdout.encode("utf-8")) + len(stderr.encode("utf-8"))
        > MAX_TEST_OUTPUT_BYTES
    ):
        raise ProofError("focused test output is oversized")
    matches = TEST_COUNT_RE.findall(stdout + "\n" + stderr)
    if len(matches) != 1:
        raise ProofError("focused test count is missing or ambiguous")
    count = int(matches[0])
    if count <= 0:
        raise ProofError("focused test count must be positive")
    return count


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        with suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except OSError:
        with suppress(OSError):
            process.terminate()
    try:
        process.wait(timeout=PROCESS_STOP_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            with suppress(OSError):
                process.kill()
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=PROCESS_STOP_SECONDS)
    else:
        with suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)


def _run_bounded_process(
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    timeout: float,
    output_limit: int,
) -> tuple[int, bytes, bytes]:
    if not command or timeout <= 0 or output_limit < 1:
        raise ProofError("focused test process request is invalid")
    process = subprocess.Popen(  # noqa: S603 - fixed test command from this image.
        list(command),
        cwd=cwd,
        env=dict(environment),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert process.stdout is not None
    assert process.stderr is not None
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    total = 0
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                events = selector.select(remaining)
                if not events:
                    raise subprocess.TimeoutExpired(command, timeout)
                for key, _ in events:
                    read_size = min(64 * 1024, output_limit - total + 1)
                    chunk = os.read(key.fd, read_size)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    total += len(chunk)
                    if total > output_limit:
                        raise ProofError("focused test output is oversized")
                    buffers[key.data].extend(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            returncode = process.wait(timeout=remaining)
        except BaseException:
            _stop_process(process)
            raise
        finally:
            for stream in (process.stdout, process.stderr):
                stream.close()
    return returncode, bytes(buffers["stdout"]), bytes(buffers["stderr"])


def _read_text_bounded(source: Path, maximum: int) -> str:
    try:
        with source.open("rb") as stream:
            raw = stream.read(maximum + 1)
    except OSError as exc:
        raise ProofError("boundary inventory is unavailable") from exc
    if not raw or len(raw) > maximum:
        raise ProofError("boundary inventory is invalid")
    try:
        return raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ProofError("boundary inventory is invalid") from exc


def _assert_unwritable(directory: Path, name: str) -> None:
    probe = directory / name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(probe, flags, 0o600)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
            return
        raise ProofError("protected container path write probe failed") from exc
    try:
        os.close(descriptor)
        probe.unlink(missing_ok=True)
    finally:
        raise ProofError("protected container path is writable")


def _write_artifact(destination: Path, content: bytes) -> None:
    try:
        info = destination.lstat()
    except OSError as exc:
        raise ProofError("artifact upload is unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ProofError("artifact upload is invalid")
    flags = os.O_WRONLY | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(destination, flags)
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short artifact write")
            view = view[written:]
        os.fsync(descriptor)
    except OSError as exc:
        raise ProofError("artifact upload failed") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _worker_boundary() -> dict[str, object]:
    if os.geteuid() == 0:
        raise ProofError("proof image must run without root authority")
    try:
        workspace_info = WORKSPACE.lstat()
    except OSError as exc:
        raise ProofError("proof workspace is unavailable") from exc
    if stat.S_ISLNK(workspace_info.st_mode) or not stat.S_ISDIR(workspace_info.st_mode):
        raise ProofError("proof workspace is invalid")
    forbidden = forbidden_environment(os.environ)
    if forbidden:
        raise ProofError(
            "forbidden credential environment is present: " + ",".join(forbidden)
        )
    for socket_path in (Path("/var/run/docker.sock"), Path("/run/docker.sock")):
        if socket_path.exists() or socket_path.is_symlink():
            raise ProofError("Docker authority is visible inside the proof image")
    interfaces = network_interfaces(
        _read_text_bounded(Path("/proc/net/dev"), MAX_PROC_NET_BYTES)
    )
    assert_loopback_routes(
        _read_text_bounded(Path("/proc/net/route"), MAX_PROC_NET_BYTES),
        _read_text_bounded(Path("/proc/net/ipv6_route"), MAX_PROC_NET_BYTES),
    )
    _assert_unwritable(WORKSPACE, ".mgb-m15-write-probe")
    _assert_unwritable(Path("/etc"), ".mgb-m15-write-probe")
    return {
        "docker_authority": "absent",
        "network_interfaces": list(interfaces),
        "network_routes": "loopback-only",
        "root_filesystem": "read-only",
        "runtime_user": "non-root",
        "workspace": "read-only",
    }


def _artifact_destination() -> Path:
    artifact_value = os.environ.get(ARTIFACT_ENV)
    if artifact_value != "/mgb-artifacts.tar.gz":
        raise ProofError("artifact upload authority is invalid")
    destination = Path(artifact_value)
    try:
        info = destination.lstat()
    except OSError as exc:
        raise ProofError("artifact upload is unavailable") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_size != 0
    ):
        raise ProofError("artifact upload is not fresh")
    return destination


def _workspace_contains(workspace: Path, needle: bytes) -> bool:
    paths = 0
    scanned = 0
    for root, directories, filenames in os.walk(workspace, followlinks=False):
        directories.sort()
        filenames.sort()
        for name in filenames:
            paths += 1
            if paths > MAX_ISOLATION_SCAN_PATHS:
                raise ProofError("candidate workspace isolation scan is oversized")
            path = Path(root) / name
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    continue
                if not stat.S_ISREG(info.st_mode):
                    raise ProofError("candidate workspace isolation scan is invalid")
                scanned += info.st_size
                if scanned > MAX_ISOLATION_SCAN_BYTES:
                    raise ProofError("candidate workspace isolation scan is oversized")
                with path.open("rb") as source:
                    previous = b""
                    while chunk := source.read(64 * 1024):
                        combined = previous + chunk
                        if needle in combined:
                            return True
                        previous = combined[-(len(needle) - 1) :]
            except ProofError:
                raise
            except OSError as exc:
                raise ProofError("candidate workspace isolation scan failed") from exc
    return False


def isolation_evidence(
    mode: str,
    token: str,
    *,
    boundary: Mapping[str, object],
    workspace: Path,
    scratch: Path,
) -> dict[str, object]:
    if (
        mode not in {"seed", "check"}
        or not isinstance(token, str)
        or ISOLATION_TOKEN_RE.fullmatch(token) is None
        or not isinstance(boundary, Mapping)
        or set(boundary)
        != {
            "docker_authority",
            "network_interfaces",
            "network_routes",
            "root_filesystem",
            "runtime_user",
            "workspace",
        }
        or not isinstance(workspace, Path)
        or not isinstance(scratch, Path)
    ):
        raise ProofError("job isolation request is invalid")
    needle = token.encode("ascii")
    if _workspace_contains(workspace, needle):
        raise ProofError("candidate workspace contains cross-job state")
    marker = scratch / f"mgb-m19b-isolation-{token}"
    if marker.exists() or marker.is_symlink():
        raise ProofError("job scratch contains cross-job state")
    if mode == "seed":
        descriptor = -1
        try:
            descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written = os.write(descriptor, needle)
            if written != len(needle):
                raise OSError("short isolation marker write")
            os.fsync(descriptor)
        except OSError as exc:
            raise ProofError("job isolation marker could not be written") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
    return {
        "boundary": dict(boundary),
        "candidate_token_absent": True,
        "phase": "seeded" if mode == "seed" else "isolated",
        "schema_version": 1,
        "scratch_token_absent_before": True,
        "status": "passed",
        "token_sha256": hashlib.sha256(needle).hexdigest(),
    }


def _run_proof() -> int:
    boundary = _worker_boundary()

    home = Path("/tmp/mgb-home")  # noqa: S108 - the runner supplies bounded tmpfs.
    home.mkdir(mode=0o700, exist_ok=True)
    environment = {
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": os.defpath,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(WORKSPACE / "src"),
        "TMPDIR": "/tmp",  # noqa: S108 - the runner supplies bounded tmpfs.
    }
    returncode, stdout_raw, stderr_raw = _run_bounded_process(
        test_command(WORKSPACE),
        cwd=WORKSPACE,
        environment=environment,
        timeout=600,
        output_limit=MAX_TEST_OUTPUT_BYTES,
    )
    try:
        stdout = stdout_raw.decode("utf-8", "strict")
        stderr = stderr_raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ProofError("focused test output is invalid") from exc
    sys.stdout.write(stdout)
    sys.stderr.write(stderr)
    if returncode != 0:
        raise ProofError("focused M15 test suite failed")
    test_count = test_count_from_output(stdout, stderr)
    artifact = _artifact_destination()
    python_version = (
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )
    summary: dict[str, object] = {
        "boundary": boundary,
        "python": python_version,
        "schema_version": 1,
        "status": "passed",
        "test_count": test_count,
        "test_modules": list(TEST_MODULES),
    }
    _write_artifact(artifact, evidence_archive(summary))
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    return 0


def _isolation_proof(mode: str, token: str) -> int:
    summary = isolation_evidence(
        mode,
        token,
        boundary=_worker_boundary(),
        workspace=WORKSPACE,
        scratch=Path("/tmp"),  # noqa: S108 - the runner supplies bounded tmpfs.
    )
    _write_artifact(
        _artifact_destination(),
        evidence_archive(summary, filename="m19b-isolation.json"),
    )
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    return 0


def _cancel_proof() -> int:
    def terminate(_signum: int, _frame: object) -> None:
        print('{"status":"cancelled"}', flush=True)
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        time.sleep(1)
    raise ProofError("cancellation proof was not cancelled")


def main(argv: Sequence[str] | None = None) -> int:
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    try:
        if arguments == ("prove",):
            return _run_proof()
        if arguments == ("cancel",):
            return _cancel_proof()
        if len(arguments) == 2 and arguments[0] == "isolation-seed":
            return _isolation_proof("seed", arguments[1])
        if len(arguments) == 2 and arguments[0] == "isolation-check":
            return _isolation_proof("check", arguments[1])
        raise ProofError("expected exactly one proof mode")
    except ProofError as exc:
        print(f"m15-remote-proof: {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError):
        print("m15-remote-proof: operation failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
