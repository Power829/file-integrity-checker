"""Tests for hasher.py. Run with: python -m unittest -v"""
import contextlib
import io
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hasher


class TestHasher(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_known_sha256_values(self):
        self.assertEqual(
            hasher.hash_file(self.write("empty.txt", b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(
            hasher.hash_file(self.write("abc.txt", b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_same_file_same_hash(self):
        f = self.write("a.txt", b"hello")
        self.assertEqual(hasher.hash_file(f), hasher.hash_file(f))

    def test_folder_hashes_identical_on_two_runs(self):
        self.write("a.txt", b"one")
        self.write("b.txt", b"two")
        self.assertEqual(hasher.hash_folder(self.dir), hasher.hash_folder(self.dir))

    def test_one_character_changes_hash(self):
        f = self.write("a.txt", b"cat")
        before = hasher.hash_file(f)
        f.write_bytes(b"bat")
        self.assertNotEqual(before, hasher.hash_file(f))

    def test_chunked_matches_all_at_once(self):
        data = b"x" * (hasher.CHUNK_SIZE * 3 + 17)  # spans several chunks
        f = self.write("big.bin", data)
        self.assertEqual(hasher.hash_file(f), hashlib.sha256(data).hexdigest())

    def test_sha1_option(self):
        f = self.write("abc.txt", b"abc")
        self.assertEqual(hasher.hash_file(f, "sha1"), hashlib.sha1(b"abc").hexdigest())

    def test_missing_file_does_not_crash(self):
        self.assertIsNone(hasher.hash_file(self.dir / "nope.txt"))

    def test_directory_does_not_crash(self):
        self.assertIsNone(hasher.hash_file(self.dir))

    def test_permission_error_does_not_crash(self):
        with mock.patch("builtins.open", side_effect=PermissionError):
            self.assertIsNone(hasher.hash_file(self.dir / "x.txt"))

    def test_missing_folder_does_not_crash(self):
        self.assertEqual(hasher.hash_folder(self.dir / "ghost"), (None, None))

    def test_empty_folder(self):
        self.assertEqual(hasher.hash_folder(self.dir), ({}, []))

    def test_baseline_roundtrip_and_all_statuses(self):
        self.write("same.txt", b"steady")
        self.write("edit.txt", b"before")
        self.write("gone.txt", b"bye")
        hashes, _ = hasher.hash_folder(self.dir)
        # keep the baseline OUT of the scanned folder, in its own temp dir
        other = tempfile.TemporaryDirectory()
        baseline_file = Path(other.name) / "baseline.json"
        self.assertTrue(hasher.save_baseline(hashes, "sha256", baseline_file))
        algorithm, old = hasher.load_baseline(baseline_file)
        self.assertEqual(algorithm, "sha256")

        self.write("edit.txt", b"after")
        (self.dir / "gone.txt").unlink()
        self.write("fresh.txt", b"new")
        new, unreadable = hasher.hash_folder(self.dir)
        statuses = {name: s for s, name, _, _ in hasher.compare(old, new, unreadable)}
        self.assertEqual(statuses, {"same.txt": "UNCHANGED", "edit.txt": "MODIFIED",
                                    "gone.txt": "DELETED", "fresh.txt": "ADDED"})
        other.cleanup()

    def test_damaged_baseline_does_not_crash(self):
        bad = self.write("baseline.json", b"{ not json")
        self.assertIsNone(hasher.load_baseline(bad))

    def test_bits_different(self):
        self.assertEqual(hasher.bits_different("ff", "00"), 8)
        self.assertEqual(hasher.bits_different("0f", "0f"), 0)

    def test_symlink_is_skipped(self):
        target = self.write("real.txt", b"data")
        try:
            (self.dir / "link.txt").symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported here")
        hashes, _ = hasher.hash_folder(self.dir)
        self.assertEqual(list(hashes), ["real.txt"])

    def test_single_file_option(self):
        f = self.write("abc.txt", b"abc")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = hasher.main(["--file", str(f)])
        self.assertEqual(code, 0)
        self.assertIn(hashlib.sha256(b"abc").hexdigest(), out.getvalue())

    def test_single_file_missing_returns_error(self):
        self.assertEqual(hasher.main(["--file", str(self.dir / "nope.txt")]), 1)


def test_recursive_folder_hashes_use_relative_paths(tmp_path):
    (tmp_path / "top.txt").write_text("top", encoding="utf-8")
    nested = tmp_path / "docs" / "drafts"
    nested.mkdir(parents=True)
    (nested / "note.txt").write_text("nested", encoding="utf-8")

    hashes, unreadable = hasher.hash_folder(tmp_path)

    assert set(hashes) == {"top.txt", "docs/drafts/note.txt"}
    assert unreadable == []


def test_baseline_file_keeps_relative_paths(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "item.txt").write_text("content", encoding="utf-8")
    hashes, _ = hasher.hash_folder(folder)
    baseline_path = tmp_path / "baseline.json"

    assert hasher.save_baseline(hashes, "sha256", baseline_path)
    saved = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert set(saved["hashes"]) == {"item.txt"}
    assert hasher.load_baseline(baseline_path) == ("sha256", hashes)


def test_compare_finds_added_modified_and_deleted_files():
    old = {"same.txt": "same", "edit.txt": "before", "gone.txt": "old"}
    new = {"same.txt": "same", "edit.txt": "after", "new.txt": "new"}

    results = hasher.compare(old, new)

    assert {name: status for status, name, _, _ in results} == {
        "same.txt": "UNCHANGED",
        "edit.txt": "MODIFIED",
        "gone.txt": "DELETED",
        "new.txt": "ADDED",
    }


def test_change_report_has_separate_sections(capsys):
    results = [
        ("ADDED", "new.txt", "-", "new-hash"),
        ("MODIFIED", "edit.txt", "old-hash", "new-hash"),
        ("DELETED", "gone.txt", "old-hash", "-"),
    ]

    hasher.print_comparison(results)
    output = capsys.readouterr().out

    assert "Added:" in output
    assert "Modified:" in output
    assert "Deleted:" in output
    assert output.index("Added:") < output.index("Modified:") < output.index("Deleted:")


def test_baseline_then_unchanged_check(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "test_folder"
    folder.mkdir()
    (folder / "sample.txt").write_text("stable", encoding="utf-8")
    baseline_path = tmp_path / "baseline.json"
    monkeypatch.setattr(hasher, "TEST_FOLDER", folder)
    monkeypatch.setattr(hasher, "BASELINE", baseline_path)

    assert hasher.main(["baseline"]) == 0
    assert baseline_path.exists()
    assert hasher.main(["check"]) == 0
    assert "No changes detected." in capsys.readouterr().out


def test_check_reports_added_edited_and_deleted_files(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "test_folder"
    folder.mkdir()
    (folder / "edit.txt").write_text("before", encoding="utf-8")
    (folder / "gone.txt").write_text("remove", encoding="utf-8")
    baseline_path = tmp_path / "baseline.json"
    monkeypatch.setattr(hasher, "TEST_FOLDER", folder)
    monkeypatch.setattr(hasher, "BASELINE", baseline_path)

    assert hasher.main(["baseline"]) == 0
    (folder / "edit.txt").write_text("after", encoding="utf-8")
    (folder / "gone.txt").unlink()
    (folder / "new.txt").write_text("added", encoding="utf-8")

    assert hasher.main(["check"]) == 0
    output = capsys.readouterr().out
    assert "Added:" in output and "new.txt" in output
    assert "Modified:" in output and "edit.txt" in output
    assert "Deleted:" in output and "gone.txt" in output


if __name__ == "__main__":
    unittest.main()
