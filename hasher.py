"""File integrity checker.

Hashes the files in test_folder, saves a baseline, and compares later runs
against it. Only ever looks at its own test_folder.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
TEST_FOLDER = HERE / "test_folder"
BASELINE = HERE / "hashes.json"
CHUNK_SIZE = 65536  # 64 KB at a time, so big files never fill up memory


def hash_file(path, algorithm="sha256"):
    """Return the hex hash of a file, or None if it can't be read."""
    h = hashlib.new(algorithm)
    try:
        with open(path, "rb") as f:  # "rb" = raw bytes, same result on every OS
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:  # empty bytes means end of file
                    break
                h.update(chunk)
    except FileNotFoundError:
        print(f"[!] Not found: {path}", file=sys.stderr)
    except PermissionError:
        print(f"[!] Permission denied: {path}", file=sys.stderr)
    except IsADirectoryError:
        print(f"[!] This is a folder, not a file: {path}", file=sys.stderr)
    except OSError as err:
        print(f"[!] Could not read {path}: {err}", file=sys.stderr)
    else:
        return h.hexdigest()
    return None


def hash_folder(folder, algorithm="sha256"):
    """Hash every regular file in a folder (no subfolders, no symlinks).

    Returns (hashes, unreadable): a {filename: hash} dict and a list of
    the names that could not be read. Returns (None, None) if the folder
    itself is missing or unreadable.
    """
    folder = Path(folder)
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        print(f"[!] Cannot open folder: {folder}", file=sys.stderr)
        print("    Run 'python make_samples.py' to create it.", file=sys.stderr)
        return None, None

    hashes = {}
    unreadable = []
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            continue  # a symlink could point outside our folder, so skip it
        digest = hash_file(entry, algorithm)
        if digest is None:
            unreadable.append(entry.name)
        else:
            hashes[entry.name] = digest
    return hashes, unreadable


def save_baseline(hashes, algorithm, path=BASELINE):
    """Write the hashes (and which algorithm made them) to a JSON file."""
    data = {"algorithm": algorithm, "hashes": hashes}
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
    except OSError as err:
        print(f"[!] Could not save baseline: {err}", file=sys.stderr)
        return False
    return True


def load_baseline(path=BASELINE):
    """Read the baseline back. Returns (algorithm, hashes) or None."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data["algorithm"], data["hashes"]
    except FileNotFoundError:
        print("[!] No baseline yet. Run: python hasher.py --save", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError) as err:
        print(f"[!] Baseline file is unreadable or damaged: {err}", file=sys.stderr)
    return None


def compare(old, new, unreadable=()):
    """Compare a saved baseline with the current hashes.

    Returns a list of (status, filename, old_hash, new_hash).
    """
    results = []
    for name in sorted(set(old) | set(new) | set(unreadable)):
        old_hash = old.get(name, "-")
        new_hash = new.get(name, "-")
        if name in unreadable:
            status = "UNREADABLE"
        elif name not in old:
            status = "NEW"
        elif name not in new:
            status = "MISSING"
        elif old[name] == new[name]:
            status = "UNCHANGED"
        else:
            status = "MODIFIED"
        results.append((status, name, old_hash, new_hash))
    return results


def bits_different(hash_a, hash_b):
    """Count how many bits differ between two hex hashes."""
    xor = int(hash_a, 16) ^ int(hash_b, 16)  # 1 wherever the bits differ
    return bin(xor).count("1")


def run_demo(algorithm):
    """Change ONE character of a sentence (in memory) and compare the hashes."""
    original = "The quick brown fox jumps over the lazy dog"
    changed = "The quick brown fox jumps over the lazy cog"  # d -> c

    h1 = hashlib.new(algorithm, original.encode()).hexdigest()
    h2 = hashlib.new(algorithm, changed.encode()).hexdigest()

    total_bits = len(h1) * 4
    diff_bits = bits_different(h1, h2)
    diff_chars = sum(a != b for a, b in zip(h1, h2))

    print(f"Original: {original}")
    print(f"Changed : {changed}\n")
    print(f"Hash 1: {h1}")
    print(f"Hash 2: {h2}\n")
    print(f"Hex characters different: {diff_chars}/{len(h1)}")
    print(f"Bits different          : {diff_bits}/{total_bits} "
          f"({diff_bits / total_bits * 100:.1f}%)")


def print_hashes(hashes, algorithm):
    print(f"Algorithm: {algorithm.upper()}\n")
    if not hashes:
        print("No readable files found in test_folder.")
        return
    width = max(len(name) for name in hashes)
    for name in sorted(hashes):
        print(f"{name.ljust(width)}  {hashes[name]}")


def print_comparison(results):
    if not results:
        print("Nothing to compare.")
        return
    width = max(len(r[1]) for r in results)
    for status, name, old_hash, new_hash in results:
        print(f"{status:<10}  {name.ljust(width)}")
        if status == "MODIFIED":
            print(f"            old: {old_hash}")
            print(f"            new: {new_hash}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Hash the files in test_folder and detect changes.",
        epilog="examples: python hasher.py | --save | --compare | --demo | --algorithm sha1",
    )
    parser.add_argument("--algorithm", choices=["sha256", "sha1"],
                        help="hash algorithm (default: sha256)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--save", action="store_true", help="save a baseline to hashes.json")
    mode.add_argument("--compare", action="store_true", help="compare against the baseline")
    mode.add_argument("--demo", action="store_true", help="show the avalanche effect")
    mode.add_argument("--file", metavar="PATH", help="hash a single file")
    args = parser.parse_args(argv)

    algorithm = args.algorithm or "sha256"
    if algorithm == "sha1":
        print("Warning: SHA-1 is broken for security use. Prefer SHA-256.\n",
              file=sys.stderr)

    if args.demo:
        run_demo(algorithm)
        return 0
    
    if args.file:
        digest = hash_file(args.file, algorithm)
        if digest is None:
            return 1
        print(f"{digest}  {args.file}")
        return 0
    

    if args.compare:
        baseline = load_baseline()
        if baseline is None:
            return 1
        saved_algorithm, old_hashes = baseline
        if args.algorithm and args.algorithm != saved_algorithm:
            print(f"Note: baseline was made with {saved_algorithm}, using that.\n")
        algorithm = saved_algorithm  # hashes only match if the algorithm matches
        new_hashes, unreadable = hash_folder(TEST_FOLDER, algorithm)
        if new_hashes is None:
            return 1
        print(f"Algorithm: {algorithm.upper()}\n")
        print_comparison(compare(old_hashes, new_hashes, unreadable))
        return 0

    hashes, unreadable = hash_folder(TEST_FOLDER, algorithm)
    if hashes is None:
        return 1
    print_hashes(hashes, algorithm)
    if args.save:
        if not save_baseline(hashes, algorithm):
            return 1
        print("\nBaseline saved to hashes.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
