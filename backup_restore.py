"""Validated SQLite backup/restore helpers for LeadPilot AI.

Restore is intentionally an offline operation: stop Streamlit before restoring.
"""
from __future__ import annotations
import argparse
import os
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

MAX_RESTORE_FILES = 5000
MAX_RESTORE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024


def _sqlite_integrity(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise ValueError(f"SQLite integrity check failed for {path.name}: {result}")
    finally:
        conn.close()


def create_backup(data_dir: str | Path, output_path: str | Path) -> Path:
    data_dir, output_path = Path(data_dir).resolve(), Path(output_path).resolve()
    if not data_dir.exists():
        raise FileNotFoundError(f"Data directory not found: {data_dir}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sources = [p for p in data_dir.rglob('*') if p.is_file() and not p.is_symlink() and 'backups' not in p.parts and not p.name.endswith(('.backup_tmp', '-wal', '-shm')) and (p.suffix in {'.sqlite3', '.db', '.json'})]
    if not sources:
        raise ValueError("No database or JSON settings files were found to back up.")
    with tempfile.TemporaryDirectory(prefix='leadpilot_backup_') as tmpdir:
        tmp = Path(tmpdir)
        staged: list[tuple[Path, str]] = []
        for source in sources:
            relative = source.relative_to(data_dir)
            staged_path = tmp / relative
            staged_path.parent.mkdir(parents=True, exist_ok=True)
            if source.suffix in {'.sqlite3', '.db'}:
                _sqlite_integrity(source)
                src_conn = sqlite3.connect(str(source), timeout=15)
                dst_conn = sqlite3.connect(str(staged_path))
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close(); src_conn.close()
                _sqlite_integrity(staged_path)
            else:
                shutil.copy2(source, staged_path)
            staged.append((staged_path, (Path('data') / relative).as_posix()))
        with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as archive:
            for staged_path, arcname in staged:
                archive.write(staged_path, arcname)
    return output_path


def restore_backup(archive_path: str | Path, data_dir: str | Path) -> list[str]:
    """Validate all archive entries first, then restore atomically per file with rollback copies."""
    archive_path, data_dir = Path(archive_path).resolve(), Path(data_dir).resolve()
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)
    data_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='leadpilot_restore_') as tmpdir:
        staging = Path(tmpdir) / 'stage'
        staging.mkdir()
        accepted: list[tuple[Path, Path]] = []
        with zipfile.ZipFile(archive_path) as archive:
            file_infos = [info for info in archive.infolist() if not info.is_dir()]
            if len(file_infos) > MAX_RESTORE_FILES:
                raise ValueError(f"Backup contains too many files (limit {MAX_RESTORE_FILES}).")
            total_uncompressed = sum(info.file_size for info in file_infos)
            if total_uncompressed > MAX_RESTORE_UNCOMPRESSED_BYTES:
                raise ValueError("Backup exceeds the maximum uncompressed size allowed for restore.")
            seen_paths: set[str] = set()
            for info in archive.infolist():
                if info.is_dir():
                    continue
                raw = PurePosixPath(info.filename)
                if raw.is_absolute() or '..' in raw.parts or not raw.parts or raw.parts[0] != 'data':
                    raise ValueError(f"Unsafe archive path: {info.filename}")
                rel = Path(*raw.parts[1:])
                normalized_rel = rel.as_posix().casefold()
                if normalized_rel in seen_paths:
                    raise ValueError(f"Duplicate archive path: {info.filename}")
                seen_paths.add(normalized_rel)
                if not rel.parts or rel.suffix not in {'.sqlite3', '.db', '.json'}:
                    raise ValueError(f"Unsupported file in backup: {info.filename}")
                target = (data_dir / rel).resolve()
                if data_dir != target and data_dir not in target.parents:
                    raise ValueError(f"Archive path escapes data directory: {info.filename}")
                staged = staging / rel
                staged.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as src, staged.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
                if staged.suffix in {'.sqlite3', '.db'}:
                    _sqlite_integrity(staged)
                accepted.append((staged, target))
        if not accepted:
            raise ValueError("The archive contains no restorable data files.")
        rollback = Path(tmpdir) / 'rollback'
        rollback.mkdir()
        prior: list[tuple[Path, Path | None]] = []
        try:
            for staged, target in accepted:
                target.parent.mkdir(parents=True, exist_ok=True)
                old_copy = None
                if target.exists():
                    old_copy = rollback / f"{len(prior)}_{target.name}"
                    shutil.copy2(target, old_copy)
                prior.append((target, old_copy))
                replacement = target.with_suffix(target.suffix + '.restore_tmp')
                shutil.copy2(staged, replacement)
                os.replace(replacement, target)
        except Exception:
            for target, old_copy in reversed(prior):
                if old_copy and old_copy.exists():
                    shutil.copy2(old_copy, target)
                elif target.exists():
                    target.unlink()
            raise
        return [str(target) for _, target in accepted]


def main() -> None:
    parser = argparse.ArgumentParser(description='LeadPilot AI offline backup/restore utility')
    sub = parser.add_subparsers(dest='command', required=True)
    backup = sub.add_parser('backup'); backup.add_argument('--data-dir', default='data'); backup.add_argument('--output', default='data/backups/leadpilot_backup.zip')
    restore = sub.add_parser('restore'); restore.add_argument('--archive', required=True); restore.add_argument('--data-dir', default='data')
    args = parser.parse_args()
    if args.command == 'backup':
        print(f"Backup created: {create_backup(args.data_dir, args.output)}")
    else:
        print('WARNING: Stop Streamlit and back up the current data directory before continuing.')
        answer = input('Type RESTORE to replace matching database/settings files: ').strip()
        if answer != 'RESTORE':
            raise SystemExit('Restore cancelled.')
        restored = restore_backup(args.archive, args.data_dir)
        print('Restored files:')
        for item in restored: print(f' - {item}')

if __name__ == '__main__':
    main()
