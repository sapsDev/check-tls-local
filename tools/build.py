"""Build a reproducible Python application archive from the source tree."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]


def build(output: Path) -> None:
    """Include only source modules, the entry point and the MIT license."""
    output.parent.mkdir(parents=True, exist_ok=True)
    files = {"__main__.py": ROOT / "check_tls_local.py", "LICENSE": ROOT / "LICENSE"}
    for module in sorted((ROOT / "checktls").glob("*.py")):
        files[module.relative_to(ROOT).as_posix()] = module

    # Fixed timestamps, mode and line endings give stable builds across systems.
    with ZipFile(output, "w") as archive:
        for name, path in files.items():
            info = ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_text(encoding="utf-8").encode("utf-8"))


if __name__ == "__main__":
    target = ROOT / "dist" / "check-tls-local.pyz"
    build(target)
    print(target)
