# Alaska Dupes

[![Tests](https://github.com/alaskagood/alaska-dupes/actions/workflows/tests.yml/badge.svg)](https://github.com/alaskagood/alaska-dupes/actions/workflows/tests.yml)

**Find byte-identical files. Review a clear offline report. Keep control of every deletion.**

Python 3.11+ · zero runtime dependencies · Windows / Linux / macOS · early release

Alaska Dupes scans a folder, groups files by size, hashes candidates with SHA-256 and produces an HTML report plus machine-readable JSON. It never moves or deletes source files.

## Try it

```sh
python dupes.py examples --html audit.html --json audit.json
```

Open `audit.html` in your browser. The included fixtures produce one duplicate group. For your own files:

A generated sample is included as [demo.html](demo.html), with the corresponding [JSON evidence](demo.json). Download the HTML and open it locally.

```sh
python dupes.py "path/to/documents" --html documents.html --json documents.json
```

Output paths must not already exist. This prevents a report from overwriting one of your documents. Reports include relative file names; inspect them before sharing.

## What the audit explains

- Which files have identical byte content, even if their names or extensions differ.
- SHA-256 evidence for each group.
- Redundant logical bytes, ranked largest first.
- Files that could not be read, or changed during hashing.
- Hard links are counted once; symlink files and symlink directories are skipped.

The report is a standalone document with no network requests, external fonts, analytics or JavaScript. User-controlled file names are escaped before rendering.

## Scope and limitations

This is an exact-file audit, not OCR or perceptual deduplication. Rescanned PDFs, recompressed photographs and visually similar documents will not match unless their bytes match. Empty duplicate files are listed but contribute zero redundant bytes. Logical bytes do not represent guaranteed disk savings on compressed, sparse or deduplicated storage.

Metadata checks detect ordinary changes during hashing; they do not provide a filesystem snapshot. Scan a stable folder and inspect files before any manual cleanup. The tool is not hardened against another process maliciously swapping paths during a scan. Windows junction behavior can differ from symlinks. Very large directory trees still require memory proportional to the file inventory.

Exit code 0 means the scan completed without recorded warnings; 1 means some entries could not be scanned; 2 indicates invalid arguments. Reports are created only after the scan completes.

## Tests

```sh
python -m unittest -v
```

Includes byte comparisons, different files with the same size, empty files, nested paths, hard links, read errors and HTML escaping.

## Research and positioning

[Paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) is a much broader document-management product. Discussions about [duplicate document workflows](https://www.reddit.com/r/Paperlessngx/comments/1veq8zn/duplicates_finder/) motivated exploring a lightweight, review-first report. Current Paperless documentation already describes duplicate handling; this project does not claim that capability is missing upstream.

[Czkawka](https://github.com/qarmin/czkawka) offers a more extensive duplicate-finding toolkit. Alaska Dupes trades those features for a small dependency-free script and portable HTML evidence. No performance superiority is claimed.

Original implementation by the Alaska portfolio; no upstream code copied. Not affiliated with Paperless or Czkawka.

## Contributing

Send a minimal synthetic example, OS/Python version and expected output. Do not upload private documents. Next steps: incremental scans, cancellation with partial reports, and optional text similarity in a separately labeled mode.

MIT licensed. See [LICENSE](LICENSE).
