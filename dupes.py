"""Read-only duplicate file audit with an offline HTML report."""
import argparse
from collections import defaultdict
import hashlib
import html
import json
import os
from pathlib import Path
import stat


def fingerprint(path):
    before = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise OSError('Not a regular file')
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    after = path.stat(follow_symlinks=False)
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise OSError('File changed during scan')
    return digest.hexdigest()


def scan(root, excluded=()):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError('Choose an existing directory')
    excluded = {Path(p).resolve() for p in excluded}
    sizes, errors, identities = defaultdict(list), [], set()
    files = 0
    def walk_error(error):
        errors.append({'path': str(error.filename), 'reason': type(error).__name__})
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            path = Path(directory) / name
            if path.is_symlink() or path.resolve() in excluded:
                continue
            try:
                info = path.stat(follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode):
                    continue
                identity = (info.st_dev, info.st_ino)
                if info.st_ino and identity in identities:
                    continue
                identities.add(identity)
                files += 1
                sizes[info.st_size].append(path)
            except OSError as exc:
                errors.append({'path': str(path.relative_to(root)), 'reason': type(exc).__name__})
    groups = []
    for size, paths in sizes.items():
        if len(paths) < 2:
            continue
        hashes = defaultdict(list)
        for path in paths:
            try:
                hashes[fingerprint(path)].append(path.relative_to(root).as_posix())
            except OSError as exc:
                errors.append({'path': str(path.relative_to(root)), 'reason': str(exc)})
        for digest, members in hashes.items():
            if len(members) > 1:
                groups.append({'sha256': digest, 'size': size, 'files': sorted(members), 'redundant_bytes': size * (len(members) - 1)})
    groups.sort(key=lambda g: (-g['redundant_bytes'], g['files']))
    return {'files_scanned': files, 'groups': groups, 'redundant_bytes': sum(g['redundant_bytes'] for g in groups), 'errors': errors}


def render(report):
    cards = []
    for group in report['groups']:
        members = ''.join('<li>' + html.escape(p) + '</li>' for p in group['files'])
        cards.append(f"<article><h2>{len(group['files'])} identical files</h2><p>{group['size']:,} bytes each · {group['redundant_bytes']:,} redundant bytes</p><ul>{members}</ul><details><summary>SHA-256 evidence</summary><code>{group['sha256']}</code></details></article>")
    issues = ''.join('<li>' + html.escape(e['path'] + ': ' + e['reason']) + '</li>' for e in report['errors'])
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Alaska Dupes · Audit</title>
<style>body{background:#101924;color:#e8f0f4;font:17px/1.6 system-ui;margin:auto;max-width:950px;padding:36px}header{border-bottom:1px solid #395065;padding-bottom:24px}h1{font-size:52px;letter-spacing:-2px;margin:8px 0}small{color:#66dfc0}article{background:#192a3b;border:1px solid #395065;padding:24px;margin:18px 0;border-radius:16px}code,li{overflow-wrap:anywhere}summary{cursor:pointer;color:#66dfc0}.stats{font-size:23px}footer{color:#9cb0c4}</style>
<header><small>ALASKA / LOCAL FILE TOOLS</small><h1>Duplicate audit.</h1><p>Review the evidence. Keep control of your files.</p></header>''' + f"<p class='stats'>{report['files_scanned']} files · {len(report['groups'])} groups · {report['redundant_bytes']:,} redundant bytes</p>" + ''.join(cards) + ('' if cards else '<p>No byte-identical duplicates found.</p>') + ('<h2>Scan warnings</h2><ul>' + issues + '</ul>' if issues else '') + '<footer>Read-only scan. No files moved or deleted. SHA-256 matches identify byte-identical content, not visual similarity. Redundant bytes are logical sizes, not guaranteed reclaimable disk space.</footer></html>'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    parser.add_argument('--html', default='duplicates.html')
    parser.add_argument('--json', default='duplicates.json')
    args = parser.parse_args()
    targets = [Path(args.html), Path(args.json)]
    if targets[0].resolve() == targets[1].resolve():
        parser.error('HTML and JSON outputs must be different')
    if any(p.exists() for p in targets):
        parser.error('Output already exists; choose new output paths to avoid overwriting files')
    try:
        report = scan(args.directory, targets)
    except ValueError as exc:
        parser.error(str(exc))
    with targets[0].open('x', encoding='utf-8') as out:
        out.write(render(report))
    with targets[1].open('x', encoding='utf-8') as out:
        json.dump(report, out, ensure_ascii=False, indent=2)
    print(f"{len(report['groups'])} groups; {report['redundant_bytes']} redundant bytes; {len(report['errors'])} warnings")
    return 1 if report['errors'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
