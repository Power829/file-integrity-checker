
![Python](https://img.shields.io/badge/python-3.8%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green)

A small Python tool that fingerprints files with SHA-256 and shows how changing
a single character gives a completely different fingerprint. I built it while
learning the basics of file integrity monitoring

This tool hashes its local `test_folder` and also supports checking one file
with `--file`. It does not scan networks or other people's machines. Only use
it on files you own or are authorised to check.


- Recursively hashes files in `test_folder`, including subfolders
- Reads files in 64 KB chunks, so large files do not eat memory
- `baseline` saves relative paths and hashes to `baseline.json`
- `check` reports added, modified and deleted files in separate sections
- `--demo` flips one character and shows how many hash bits change
- `--algorithm sha1` is available (with a warning), SHA-256 is the default
- Bad files (missing, locked, folders) are reported and skipped, never a crash

## How This project works

A hash function turns any input into a fixed-size fingerprint. SHA-256 always
gives 256 bits (64 hex characters), whether the input is 5 bytes or 5 GB. The
same input always gives the same hash, and you cannot work backwards from the
hash to the file. The avalanche works every tiny change in the input and  flips about half of the output bits. Changing `dog` to `cog` is a one-letter edit, but the two hashes would look completely unrelated. That is why even a sneaky one-character edit to any of the files gets noticed.

## The Project structure

```
hasher.py          main program
make_samples.py    creates the files in test_folder
test_hasher.py     unit tests
test_folder/       6 small text files
screenshots/       demo images
```

## stack flow 

```
python make_samples.py              # create the sample files (once)
python hasher.py                    # hash every file
python hasher.py baseline           # save a baseline (baseline.json)
python hasher.py check              # compare with the baseline
python hasher.py --save             # legacy alias for baseline
python hasher.py --compare          # legacy alias for check
python hasher.py --demo             # avalanche effect demo
python hasher.py --algorithm sha1   # use SHA-1 instead
python -m pytest -v                 # run the tests
python hasher.py --file PATH        # hash one file you choose
```

(On other operating system like Linux/macOS you may need `python3` instead of `python`.)


## My own Personal addition: --file

Besides hashing the test folder, I added a `--file` option that hashes one
file you choose. I use it to check a downloaded file against the checksum
published on the download page. It reuses `hash_file()`, so it gets the same
chunked reading and error handling.


## Walkthrough: change one character

1. `python hasher.py baseline`
2. Open `test_folder/notes.txt`, change one character, save
3. `python hasher.py check` -> `notes.txt` appears in the Modified section with old and new hashes
4. Run `python hasher.py` twice with no edits: the hashes are identical both times


## Screenshots

![Baseline hashes](screenshots/baseline%20hashes.png)
![One character changed](screenshots/02-modified.png)
![Avalanche effect](screenshots/03-avalanche.png)
![Verified with sha256sum](screenshots/04-verified.png)


## Why SHA-256 and not SHA-1

SHA-1 gives a 160-bit hash, SHA-256 gives 256 bits. In 2017 Google and CWI
published the SHAttered attack: two different PDFs with the same SHA-1 hash.
That breaks the idea that "same hash means same file". NIST has deprecated
SHA-1 and browsers and certificate authorities stopped trusting it. SHA-256
(SHA-2 family) has no known practical collision attack. SHA-1 still shows up
in legacy systems and Git, but should not be used for security.


## Limitations

- If an attacker can edit a file, they can also edit `baseline.json`. A real tool
  keeps the baseline somewhere protected or signs it (HMAC / digital signature).
- Scans one configured folder, with no real-time monitoring.
- Ideas for later: HMAC and watching for changes live.

## Author

[EMMANUEL GOD'SPOWER NASARASOKO ] - MIT License
