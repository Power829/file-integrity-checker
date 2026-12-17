"""Tests for hasher.py. Run with: python -m unittest -v"""
import contextlib
import io
import hashlib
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
        baseline_file = Path(other.name) / "hashes.json"
        self.assertTrue(hasher.save_baseline(hashes, "sha256", baseline_file))
        algorithm, old = hasher.load_baseline(baseline_file)
        self.assertEqual(algorithm, "sha256")

        self.write("edit.txt", b"after")
        (self.dir / "gone.txt").unlink()
        self.write("fresh.txt", b"new")
        new, unreadable = hasher.hash_folder(self.dir)
        statuses = {name: s for s, name, _, _ in hasher.compare(old, new, unreadable)}
        self.assertEqual(statuses, {"same.txt": "UNCHANGED", "edit.txt": "MODIFIED",
                                    "gone.txt": "MISSING", "fresh.txt": "NEW"})
        other.cleanup()

    def test_damaged_baseline_does_not_crash(self):
        bad = self.write("hashes.json", b"{ not json")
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


if __name__ == "__main__":
    unittest.main()
