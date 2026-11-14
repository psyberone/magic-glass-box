from __future__ import annotations

import io
import json
import os
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from magic_glass_box.gateway import (
    GATEWAY_FILE_NAMES,
    GATEWAY_REQUEST_NAME,
    GATEWAY_REQUEST_READY_NAME,
    decode_gateway_request_delivery,
)
from magic_glass_box.worker_storage_transport import (
    WorkerStorageTransportError,
    _HashingReader,
    extract_workspace_archive,
    replace_workspace_from_archive,
    write_workspace_archive,
)
from magic_glass_box.worker_transport import (
    WorkerTransportError,
    _await_worker_storage,
    _bounded_binary_read,
    _export_worker_storage,
    _finish_worker_storage,
    _mountinfo_path,
    _read_storage_status,
    _read_worker_gateway_commit,
    _seed_worker_storage,
    _stop_worker_processes,
    _storage_directory,
    _storage_marker,
    _supervise_worker_storage,
    _worker_process_ids,
    _worker_storage_enforcement_evidence,
)


class WorkerStorageArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)

    def archive(self, *, max_bytes: int = 1024, max_inodes: int = 16) -> bytes:
        output = io.BytesIO()
        measurement = write_workspace_archive(
            self.source,
            output,
            max_bytes=max_bytes,
            max_inodes=max_inodes,
        )
        self.assertEqual(measurement["bytes"], 12)
        self.assertEqual(measurement["inodes"], 4)
        self.assertEqual(
            measurement["sha256"],
            "25f7e767df31b7db37cbbb0b37b4806e3e3c70f43ab27a2d125eb2ef9c262082",
        )
        return output.getvalue()

    @staticmethod
    def raw_archive(
        members: list[tuple[str, bytes | None, bytes | None]],
    ) -> bytes:
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            for name, body, link in members:
                member = tarfile.TarInfo(name)
                if link is not None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = link.decode("utf-8")
                    archive.addfile(member)
                elif body is None:
                    member.type = tarfile.FIFOTYPE
                    archive.addfile(member)
                else:
                    member.size = len(body)
                    archive.addfile(member, io.BytesIO(body))
        return output.getvalue()

    def test_round_trip_preserves_files_empty_directories_and_safe_symlinks(
        self,
    ) -> None:
        (self.source / "bin").mkdir()
        executable = self.source / "bin" / "check"
        executable.write_text("hello world\n", encoding="utf-8")
        executable.chmod(0o755)
        (self.source / "empty").mkdir()
        (self.source / "latest").symlink_to("bin/check")

        raw = self.archive(max_bytes=12, max_inodes=4)
        second = self.archive(max_bytes=12, max_inodes=4)
        self.assertEqual(raw, second)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
            members = archive.getmembers()
        self.assertEqual(
            [member.name for member in members],
            ["bin", "bin/check", "empty", "latest"],
        )
        self.assertEqual(
            [
                (
                    member.mode,
                    member.uid,
                    member.gid,
                    member.uname,
                    member.gname,
                    member.mtime,
                )
                for member in members
            ],
            [
                (0o755, 0, 0, "", "", 0),
                (0o755, 0, 0, "", "", 0),
                (0o755, 0, 0, "", "", 0),
                (0o777, 0, 0, "", "", 0),
            ],
        )
        destination = self.root / "destination"
        destination.mkdir(mode=0o700)
        measurement = extract_workspace_archive(
            io.BytesIO(raw),
            destination,
            max_bytes=12,
            max_inodes=4,
        )

        self.assertEqual(
            measurement,
            {
                "bytes": 12,
                "inodes": 4,
                "sha256": (
                    "25f7e767df31b7db37cbbb0b37b4806e3e3c70f43ab27a2d125eb2ef9c262082"
                ),
            },
        )
        self.assertEqual((destination / "bin" / "check").read_bytes(), b"hello world\n")
        self.assertEqual((destination / "bin" / "check").stat().st_mode & 0o777, 0o755)
        self.assertTrue((destination / "empty").is_dir())
        self.assertEqual(os.readlink(destination / "latest"), "bin/check")

    def test_zero_limits_accept_an_empty_workspace_and_invalid_types_are_bounded(
        self,
    ) -> None:
        output = io.BytesIO()
        measurement = write_workspace_archive(
            self.source,
            output,
            max_bytes=0,
            max_inodes=0,
        )
        self.assertEqual(
            measurement,
            {
                "bytes": 0,
                "inodes": 0,
                "sha256": (
                    "e3b0c44298fc1c149afbf4c8996fb924"
                    + "27ae41e4649b934ca495991b7852b855"
                ),
            },
        )
        destination = self.root / "empty-destination"
        destination.mkdir()
        self.assertEqual(
            extract_workspace_archive(
                io.BytesIO(output.getvalue()),
                destination,
                max_bytes=0,
                max_inodes=0,
            ),
            measurement,
        )
        for invalid in (True, "0", None):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(WorkerStorageTransportError, "limit"),
            ):
                write_workspace_archive(
                    self.source,
                    io.BytesIO(),
                    max_bytes=invalid,  # type: ignore[arg-type]
                    max_inodes=0,
                )

    def test_hashing_reader_honors_zero_bounded_and_unbounded_reads(self) -> None:
        reader = _HashingReader(io.BytesIO(b"abcdef"), 6)
        self.assertEqual(reader.read(0), b"")
        self.assertEqual(reader.remaining, 6)
        self.assertEqual(reader.read(2), b"ab")
        self.assertEqual(reader.read(-1), b"cdef")
        self.assertEqual(reader.read(), b"")
        self.assertEqual(reader.remaining, 0)
        self.assertEqual(
            reader.digest.hexdigest(),
            "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721",
        )

    def test_replacement_is_complete_so_worker_deletions_are_preserved(self) -> None:
        (self.source / "kept.txt").write_text("replacement", encoding="utf-8")
        raw = io.BytesIO()
        expected = write_workspace_archive(
            self.source,
            raw,
            max_bytes=1024,
            max_inodes=16,
        )
        workspace = self.root / "workspace"
        workspace.mkdir(mode=0o700)
        (workspace / "deleted.txt").write_text("old", encoding="utf-8")
        (workspace / "kept.txt").write_text("old", encoding="utf-8")

        actual = replace_workspace_from_archive(
            io.BytesIO(raw.getvalue()),
            workspace,
            max_bytes=1024,
            max_inodes=16,
        )

        self.assertEqual(actual, expected)
        self.assertFalse((workspace / "deleted.txt").exists())
        self.assertEqual((workspace / "kept.txt").read_text(), "replacement")

    def test_writer_rejects_byte_inode_type_and_symlink_boundary_violations(
        self,
    ) -> None:
        (self.source / "file").write_bytes(b"12345")
        with self.assertRaisesRegex(WorkerStorageTransportError, "byte limit"):
            write_workspace_archive(
                self.source,
                io.BytesIO(),
                max_bytes=4,
                max_inodes=16,
            )
        with self.assertRaisesRegex(WorkerStorageTransportError, "inode limit"):
            write_workspace_archive(
                self.source,
                io.BytesIO(),
                max_bytes=1024,
                max_inodes=0,
            )

        (self.source / "escape").symlink_to("../outside")
        with self.assertRaisesRegex(WorkerStorageTransportError, "unsafe symlink"):
            write_workspace_archive(
                self.source,
                io.BytesIO(),
                max_bytes=1024,
                max_inodes=16,
            )

        (self.source / "escape").unlink()
        fifo = self.source / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(WorkerStorageTransportError, "file type"):
            write_workspace_archive(
                self.source,
                io.BytesIO(),
                max_bytes=1024,
                max_inodes=16,
            )

    def test_reader_rejects_truncated_and_duplicate_archives_without_mutation(
        self,
    ) -> None:
        (self.source / "file").write_bytes(b"body")
        raw = io.BytesIO()
        write_workspace_archive(
            self.source,
            raw,
            max_bytes=1024,
            max_inodes=16,
        )
        destination = self.root / "destination"
        destination.mkdir(mode=0o700)

        with self.assertRaises(WorkerStorageTransportError):
            extract_workspace_archive(
                io.BytesIO(raw.getvalue()[:700]),
                destination,
                max_bytes=1024,
                max_inodes=16,
            )
        self.assertEqual(list(destination.iterdir()), [])

    def test_archive_boundary_rejects_invalid_roots_limits_and_members(self) -> None:
        with self.assertRaisesRegex(WorkerStorageTransportError, "limit"):
            write_workspace_archive(
                self.source,
                io.BytesIO(),
                max_bytes=True,
                max_inodes=16,
            )
        with self.assertRaisesRegex(WorkerStorageTransportError, "unavailable"):
            write_workspace_archive(
                self.root / "missing",
                io.BytesIO(),
                max_bytes=1024,
                max_inodes=16,
            )
        file_root = self.root / "not-directory"
        file_root.write_text("body", encoding="utf-8")
        with self.assertRaisesRegex(WorkerStorageTransportError, "directory"):
            write_workspace_archive(
                file_root,
                io.BytesIO(),
                max_bytes=1024,
                max_inodes=16,
            )

        cases = (
            (
                "path is unsafe",
                self.raw_archive([("../escape", b"body", None)]),
                1024,
                16,
            ),
            (
                "duplicated or unsorted",
                self.raw_archive([("same", b"one", None), ("same", b"two", None)]),
                1024,
                16,
            ),
            (
                "undeclared parent",
                self.raw_archive([("parent/child", b"body", None)]),
                1024,
                16,
            ),
            (
                "portable aliases",
                self.raw_archive([("A", b"one", None), ("a", b"two", None)]),
                1024,
                16,
            ),
            (
                "inode limit",
                self.raw_archive([("file", b"body", None)]),
                1024,
                0,
            ),
            (
                "byte limit",
                self.raw_archive([("file", b"body", None)]),
                3,
                16,
            ),
            (
                "file type",
                self.raw_archive([("pipe", None, None)]),
                1024,
                16,
            ),
            (
                "unsafe symlink",
                self.raw_archive([("a", b"", b"b"), ("b", b"", b"a")]),
                1024,
                16,
            ),
        )
        for message, raw, max_bytes, max_inodes in cases:
            destination = self.root / "case-destination"
            destination.mkdir(mode=0o700)
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(WorkerStorageTransportError, message),
            ):
                extract_workspace_archive(
                    io.BytesIO(raw),
                    destination,
                    max_bytes=max_bytes,
                    max_inodes=max_inodes,
                )
            self.assertEqual(list(destination.iterdir()), [])
            destination.rmdir()

        nonempty = self.root / "nonempty"
        nonempty.mkdir()
        (nonempty / "existing").touch()
        with self.assertRaisesRegex(WorkerStorageTransportError, "must be empty"):
            extract_workspace_archive(
                io.BytesIO(self.raw_archive([])),
                nonempty,
                max_bytes=1024,
                max_inodes=16,
            )

    def test_failed_atomic_publish_restores_the_original_workspace(self) -> None:
        (self.source / "new.txt").write_text("new", encoding="utf-8")
        raw = io.BytesIO()
        write_workspace_archive(
            self.source,
            raw,
            max_bytes=1024,
            max_inodes=16,
        )
        workspace = self.root / "workspace"
        workspace.mkdir()
        (workspace / "original.txt").write_text("original", encoding="utf-8")
        real_replace = os.replace
        call_count = 0

        def replace(source: object, destination: object) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise OSError("publish failed")
            real_replace(source, destination)

        with (
            mock.patch(
                "magic_glass_box.worker_storage_transport.os.replace",
                side_effect=replace,
            ),
            self.assertRaisesRegex(WorkerStorageTransportError, "could not replace"),
        ):
            replace_workspace_from_archive(
                io.BytesIO(raw.getvalue()),
                workspace,
                max_bytes=1024,
                max_inodes=16,
            )
        self.assertEqual(
            (workspace / "original.txt").read_text(encoding="utf-8"),
            "original",
        )
        self.assertFalse((workspace / "new.txt").exists())


class WorkerStorageContainerProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.workspace = self.root / "workspace"
        self.control = self.root / "control"
        self.gateway = self.root / "gateway"
        for path in (self.source, self.workspace, self.control, self.gateway):
            path.mkdir(mode=0o700)
        (self.source / "work.txt").write_text("seed", encoding="utf-8")
        archive = io.BytesIO()
        write_workspace_archive(
            self.source,
            archive,
            max_bytes=1024,
            max_inodes=16,
        )
        self.archive = archive.getvalue()

    def test_seed_is_one_shot_and_creates_the_quota_backed_gateway_mailbox(
        self,
    ) -> None:
        measurement = _seed_worker_storage(
            io.BytesIO(self.archive),
            workspace=self.workspace,
            control_root=self.control,
            gateway_root=self.gateway,
            max_bytes=1024,
            max_inodes=16,
            uid=os.getuid(),
            gid=os.getgid(),
            workspace_writable=True,
        )

        self.assertEqual((self.workspace / "work.txt").read_text(), "seed")
        self.assertEqual(
            {path.name for path in self.gateway.iterdir()}, GATEWAY_FILE_NAMES
        )
        self.assertTrue(
            all(path.stat().st_mode & 0o777 == 0o600 for path in self.gateway.iterdir())
        )
        self.assertEqual(
            json.loads((self.control / "seed.json").read_text()),
            measurement,
        )
        with self.assertRaisesRegex(WorkerTransportError, "already seeded"):
            _seed_worker_storage(
                io.BytesIO(self.archive),
                workspace=self.workspace,
                control_root=self.control,
                gateway_root=self.gateway,
                max_bytes=1024,
                max_inodes=16,
                uid=os.getuid(),
                gid=os.getgid(),
                workspace_writable=True,
            )

    def test_supervisor_records_exact_exit_and_requires_an_explicit_finish(
        self,
    ) -> None:
        (self.control / "seed.json").write_text("{}\n", encoding="ascii")
        (self.control / "finish").touch()
        completed = subprocess.CompletedProcess(["agent"], 17)

        with (
            mock.patch(
                "magic_glass_box.worker_transport.subprocess.run",
                return_value=completed,
            ) as run,
            mock.patch(
                "magic_glass_box.worker_transport._stop_worker_processes"
            ) as stop_processes,
        ):
            result = _supervise_worker_storage(
                ["agent", "--headless"],
                uid=os.getuid(),
                gid=os.getgid(),
                control_root=self.control,
                workspace=self.workspace,
            )

        self.assertEqual(result, 17)
        self.assertEqual(_await_worker_storage(control_root=self.control), 17)
        self.assertEqual(
            json.loads((self.control / "status.json").read_text()),
            {"exit_code": 17},
        )
        self.assertEqual(run.call_args.args[0], ["agent", "--headless"])
        self.assertEqual(run.call_args.kwargs["cwd"], self.workspace)
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertIs(run.call_args.kwargs["check"], False)
        self.assertTrue(run.call_args.kwargs["start_new_session"])
        self.assertTrue(callable(run.call_args.kwargs["preexec_fn"]))
        stop_processes.assert_called_once_with(os.getuid())

    def test_supervisor_accepts_exact_exit_boundaries_and_maps_signals(self) -> None:
        for index, (returncode, expected) in enumerate(((0, 0), (255, 255), (-9, 137))):
            control = self.root / f"control-{index}"
            control.mkdir()
            (control / "seed.json").write_text("{}\n", encoding="ascii")
            (control / "finish").write_bytes(b"finished\n")
            completed = subprocess.CompletedProcess(["agent"], returncode)
            with (
                self.subTest(returncode=returncode),
                mock.patch(
                    "magic_glass_box.worker_transport.subprocess.run",
                    return_value=completed,
                ),
                mock.patch(
                    "magic_glass_box.worker_transport._stop_worker_processes"
                ) as stop_processes,
            ):
                self.assertEqual(
                    _supervise_worker_storage(
                        ["agent"],
                        uid=1,
                        gid=1,
                        control_root=control,
                        workspace=self.workspace,
                    ),
                    expected,
                )
            stop_processes.assert_called_once_with(1)
            self.assertEqual(
                json.loads((control / "status.json").read_text()),
                {"exit_code": expected},
            )

        (self.control / "seed.json").write_text("{}\n", encoding="ascii")
        (self.control / "finish").write_bytes(b"finished\n")
        for uid, gid in ((0, 1), (1, 0), (True, 1), (1, "1")):
            with (
                self.subTest(uid=uid, gid=gid),
                self.assertRaisesRegex(WorkerTransportError, "identity"),
            ):
                _supervise_worker_storage(
                    ["agent"],
                    uid=uid,  # type: ignore[arg-type]
                    gid=gid,  # type: ignore[arg-type]
                    control_root=self.control,
                    workspace=self.workspace,
                )

    def test_await_polls_until_a_running_worker_publishes_status(self) -> None:
        def publish() -> None:
            time.sleep(0.05)
            _storage_marker(
                self.control / "status.json",
                b'{"exit_code":23}\n',
            )

        publisher = threading.Thread(target=publish)
        publisher.start()
        try:
            self.assertEqual(
                _await_worker_storage(control_root=self.control),
                23,
            )
        finally:
            publisher.join()

    def test_control_marker_is_invisible_until_complete_atomic_publish(
        self,
    ) -> None:
        target = self.control / "status.json"
        replacing = threading.Event()
        release = threading.Event()
        real_replace = os.replace

        def replace(source: object, destination: object) -> None:
            replacing.set()
            release.wait(1)
            real_replace(source, destination)

        failures: list[BaseException] = []

        def publish() -> None:
            try:
                _storage_marker(target, b'{"exit_code":17}\n')
            except BaseException as exc:
                failures.append(exc)

        with mock.patch(
            "magic_glass_box.worker_transport.os.replace", side_effect=replace
        ):
            publisher = threading.Thread(target=publish)
            publisher.start()
            self.assertTrue(replacing.wait(1))
            self.assertFalse(target.exists())
            release.set()
            publisher.join(1)

        self.assertFalse(publisher.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(target.read_bytes(), b'{"exit_code":17}\n')

    def test_mount_evidence_comes_from_exact_tmpfs_kernel_limits(self) -> None:
        mountinfo = self.root / "mountinfo"
        mountinfo.write_text(
            "36 25 0:32 / "
            f"{self.workspace} rw,nosuid,nodev - tmpfs tmpfs "
            "rw,size=1048576,nr_inodes=16\n"
            "37 25 0:33 / "
            f"{self.gateway} rw,nosuid,nodev,noexec - tmpfs tmpfs "
            "rw,size=4096,nr_inodes=8\n",
            encoding="ascii",
        )

        def statvfs(path: Path) -> object:
            if path == self.workspace:
                return SimpleNamespace(f_frsize=4096, f_blocks=256, f_files=16)
            return SimpleNamespace(f_frsize=4096, f_blocks=1, f_files=8)

        with mock.patch(
            "magic_glass_box.worker_transport.os.statvfs", side_effect=statvfs
        ):
            evidence = _worker_storage_enforcement_evidence(
                workspace=self.workspace,
                gateway_root=self.gateway,
                workspace_bytes=1024 * 1024,
                workspace_inodes=16,
                gateway_bytes=4096,
                gateway_inodes=8,
                mountinfo_path=mountinfo,
            )

        self.assertEqual(
            evidence,
            {
                "workspace": {
                    "filesystem": "tmpfs",
                    "max_bytes": 1024 * 1024,
                    "max_inodes": 16,
                },
                "gateway_request": {
                    "filesystem": "tmpfs",
                    "max_bytes": 4096,
                    "max_inodes": 8,
                },
            },
        )

    def test_mount_evidence_rejects_wrong_filesystem_or_kernel_limit(self) -> None:
        mountinfo = self.root / "mountinfo"
        statvfs = SimpleNamespace(f_frsize=4096, f_blocks=256, f_files=16)
        cases = (
            ("ext4", 1024 * 1024, 16, "tmpfs"),
            ("tmpfs", 2 * 1024 * 1024, 16, "byte"),
            ("tmpfs", 1024 * 1024, 17, "inode"),
        )
        for filesystem, max_bytes, max_inodes, message in cases:
            with self.subTest(filesystem=filesystem, message=message):
                mountinfo.write_text(
                    f"36 25 0:32 / {self.workspace} rw - {filesystem} source rw\n",
                    encoding="ascii",
                )
                with (
                    mock.patch(
                        "magic_glass_box.worker_transport.os.statvfs",
                        return_value=statvfs,
                    ),
                    self.assertRaisesRegex(WorkerTransportError, message),
                ):
                    _worker_storage_enforcement_evidence(
                        workspace=self.workspace,
                        gateway_root=None,
                        workspace_bytes=max_bytes,
                        workspace_inodes=max_inodes,
                        gateway_bytes=0,
                        gateway_inodes=0,
                        mountinfo_path=mountinfo,
                    )

    def test_storage_boundary_helpers_enforce_exact_shapes_and_limits(self) -> None:
        regular = self.root / "regular"
        regular.write_text("body", encoding="utf-8")
        link = self.root / "directory-link"
        link.symlink_to(self.control, target_is_directory=True)
        for path in (regular, link):
            with (
                self.subTest(path=path.name),
                self.assertRaisesRegex(WorkerTransportError, "unsafe"),
            ):
                _storage_directory(path, label="test directory")

        bounded = self.root / "bounded"
        bounded.write_bytes(b"1234")
        self.assertEqual(
            _bounded_binary_read(bounded, 4, label="bounded input"),
            b"1234",
        )
        bounded.write_bytes(b"12345")
        with self.assertRaisesRegex(WorkerTransportError, "size limit"):
            _bounded_binary_read(bounded, 4, label="bounded input")

        self.assertEqual(
            _mountinfo_path(r"/workspace\040with\011tabs\012and\134slashes"),
            "/workspace with\ttabs\nand\\slashes",
        )

        status = self.control / "status.json"
        status.write_text('{"exit_code":255}\n', encoding="ascii")
        self.assertEqual(_read_storage_status(self.control), 255)
        for value in (True, -1, 256, "0"):
            status.write_text(json.dumps({"exit_code": value}) + "\n", encoding="ascii")
            with (
                self.subTest(exit_code=value),
                self.assertRaisesRegex(WorkerTransportError, "status"),
            ):
                _read_storage_status(self.control)
        status.write_text('{"exit_code":0,"extra":1}\n', encoding="ascii")
        with self.assertRaisesRegex(WorkerTransportError, "status"):
            _read_storage_status(self.control)

    def test_storage_enforcement_rejects_partial_or_invalid_authority(self) -> None:
        cases = (
            {"workspace_bytes": True},
            {"workspace_inodes": "16"},
            {"workspace_bytes": 0},
            {"workspace_inodes": 0},
            {"gateway_root": self.gateway, "gateway_bytes": 0, "gateway_inodes": 8},
            {"gateway_root": self.gateway, "gateway_bytes": 4096, "gateway_inodes": 0},
            {"gateway_root": None, "gateway_bytes": 4096, "gateway_inodes": 8},
        )
        defaults: dict[str, object] = {
            "workspace": self.workspace,
            "gateway_root": None,
            "workspace_bytes": 1024 * 1024,
            "workspace_inodes": 16,
            "gateway_bytes": 0,
            "gateway_inodes": 0,
            "mountinfo_path": self.root / "missing-mountinfo",
        }
        for changes in cases:
            with (
                self.subTest(changes=changes),
                self.assertRaises(WorkerTransportError),
            ):
                _worker_storage_enforcement_evidence(  # type: ignore[arg-type]
                    **(defaults | changes)
                )

    def test_worker_process_cleanup_finds_kills_and_waits_for_agent_uid(self) -> None:
        proc = self.root / "proc"
        proc.mkdir()
        worker_uid = 501
        for pid, state, uid in (
            (101, "S", worker_uid),
            (102, "Z", worker_uid),
            (103, "S", 0),
        ):
            directory = proc / str(pid)
            directory.mkdir()
            (directory / "status").write_text(
                f"Name:\tagent\nState:\t{state} (state)\n"
                f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
                encoding="ascii",
            )
        self.assertEqual(
            _worker_process_ids(worker_uid, proc_root=proc),
            (101,),
        )

        with (
            mock.patch(
                "magic_glass_box.worker_transport._worker_process_ids",
                side_effect=((201, 202), ()),
            ),
            mock.patch("magic_glass_box.worker_transport.os.kill") as kill,
            mock.patch("magic_glass_box.worker_transport.time.sleep"),
        ):
            _stop_worker_processes(worker_uid)
        self.assertEqual(
            [call.args for call in kill.call_args_list],
            [(201, 9), (202, 9)],
        )

        with (
            mock.patch(
                "magic_glass_box.worker_transport.WORKER_PROCESS_CLEANUP_ROUNDS", 2
            ),
            mock.patch(
                "magic_glass_box.worker_transport._worker_process_ids",
                return_value=(201,),
            ),
            mock.patch("magic_glass_box.worker_transport.os.kill"),
            mock.patch("magic_glass_box.worker_transport.time.sleep") as sleep,
            self.assertRaisesRegex(WorkerTransportError, "did not stop"),
        ):
            _stop_worker_processes(worker_uid)
        sleep.assert_called_once()

    def test_read_only_seed_remains_root_owned_and_non_writable(self) -> None:
        real_chown = os.chown
        ownership: list[tuple[int, int, bool]] = []

        def chown(
            path: object,
            uid: int,
            gid: int,
            *,
            follow_symlinks: bool = True,
        ) -> None:
            ownership.append((uid, gid, follow_symlinks))
            if uid != 0 or gid != 0:
                real_chown(path, uid, gid, follow_symlinks=follow_symlinks)

        with mock.patch("magic_glass_box.worker_transport.os.chown", side_effect=chown):
            _seed_worker_storage(
                io.BytesIO(self.archive),
                workspace=self.workspace,
                control_root=self.control,
                gateway_root=self.gateway,
                max_bytes=1024,
                max_inodes=16,
                uid=os.getuid(),
                gid=os.getgid(),
                workspace_writable=False,
            )

        self.assertTrue(ownership)
        self.assertTrue(all((uid, gid) == (0, 0) for uid, gid, _ in ownership))
        self.assertEqual(self.workspace.stat().st_mode & 0o777, 0o555)
        self.assertEqual((self.workspace / "work.txt").stat().st_mode & 0o777, 0o444)
        self.workspace.chmod(0o700)
        (self.workspace / "work.txt").chmod(0o600)

    def test_export_is_bounded_and_finish_is_one_shot(self) -> None:
        _seed_worker_storage(
            io.BytesIO(self.archive),
            workspace=self.workspace,
            control_root=self.control,
            gateway_root=self.gateway,
            max_bytes=1024,
            max_inodes=16,
            uid=os.getuid(),
            gid=os.getgid(),
            workspace_writable=True,
        )
        (self.control / "status.json").write_text('{"exit_code":0}\n', encoding="ascii")
        (self.workspace / "work.txt").write_text("changed", encoding="utf-8")
        output = io.BytesIO()

        measurement = _export_worker_storage(
            output,
            workspace=self.workspace,
            control_root=self.control,
            max_bytes=1024,
            max_inodes=16,
        )
        destination = self.root / "exported"
        destination.mkdir()
        self.assertEqual(
            extract_workspace_archive(
                io.BytesIO(output.getvalue()),
                destination,
                max_bytes=1024,
                max_inodes=16,
            ),
            measurement,
        )
        self.assertEqual((destination / "work.txt").read_text(), "changed")
        _finish_worker_storage(control_root=self.control)
        self.assertEqual((self.control / "finish").read_bytes(), b"finished\n")
        with self.assertRaisesRegex(WorkerTransportError, "already finished"):
            _finish_worker_storage(control_root=self.control)

    def test_gateway_commit_relay_reads_only_the_quota_backed_mailbox(self) -> None:
        _seed_worker_storage(
            io.BytesIO(self.archive),
            workspace=self.workspace,
            control_root=self.control,
            gateway_root=self.gateway,
            max_bytes=1024,
            max_inodes=16,
            uid=os.getuid(),
            gid=os.getgid(),
            workspace_writable=True,
        )
        request = b'{"operation":"run.describe"}\n'
        marker = b'{"sequence":1,"sha256":"' + b"a" * 64 + b'","size":29}\n'
        (self.gateway / GATEWAY_REQUEST_NAME).write_bytes(request)
        (self.gateway / GATEWAY_REQUEST_READY_NAME).write_bytes(marker)

        frame = _read_worker_gateway_commit(gateway_root=self.gateway)

        assert frame is not None
        self.assertEqual(decode_gateway_request_delivery(frame), (request, marker))
        (self.gateway / GATEWAY_REQUEST_READY_NAME).write_bytes(b"")
        self.assertIsNone(_read_worker_gateway_commit(gateway_root=self.gateway))


if __name__ == "__main__":
    unittest.main()
