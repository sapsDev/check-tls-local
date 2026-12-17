"""Optional testssl.sh installation, scan execution and result parsing."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from .model import GRADE_ORDER, KNOWN_SEVERITIES, Finding, ScanError, TestsslEngine, TestsslResult
from .runtime import run_command, save_private_report

try:
    import fcntl
except ImportError:
    fcntl = None

DEFAULT_TESTSSL_PATHS = (
    "/opt/testssl.sh/testssl.sh",
    "/usr/local/lib/testssl.sh/testssl.sh",
    "/usr/local/testssl.sh/testssl.sh",
)

DEFAULT_TESTSSL_REPOSITORY = "https://github.com/testssl/testssl.sh.git"
DEFAULT_TESTSSL_BRANCH = "3.3dev"
TESTSSL_CACHE_KEEP_VERSIONS = 3


def find_testssl(explicit_path: str | None) -> str:
    """Resolve either an executable or a testssl.sh checkout directory."""
    if explicit_path:
        candidates = [explicit_path]
    else:
        resolved = shutil.which("testssl.sh")
        candidates = ([resolved] if resolved else []) + list(DEFAULT_TESTSSL_PATHS)
    for candidate in candidates:
        path = Path(candidate).expanduser()
        if path.is_dir():
            path /= "testssl.sh"
        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())
        if path.name == candidate:
            found = shutil.which(candidate)
            if found:
                return str(Path(found).resolve())
    raise ScanError(
        f"Cannot find an executable testssl.sh at {explicit_path or 'the usual locations'}"
    )


def default_testssl_cache_dir() -> Path:
    """Do not require a writable home directory just to render --help."""
    base = os.environ.get("XDG_CACHE_HOME") or "~/.cache"
    return Path(os.path.expanduser(base)) / "check-tls" / "testssl.sh"


@contextmanager
def testssl_cache_lock(cache_dir: Path) -> Iterable[None]:
    """Serialize updates. Some Unix builds provide lockf without flock."""
    lock = getattr(fcntl, "flock", None) or getattr(fcntl, "lockf", None)
    if lock is None:
        raise ScanError("File locking is unavailable. Use --testssl with a local executable.")
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (cache_dir / ".update.lock").open("a+", encoding="utf-8") as stream:
        stream.seek(0)
        lock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            lock(stream.fileno(), fcntl.LOCK_UN)


def _command_detail(process: subprocess.CompletedProcess[str]) -> str:
    output = process.stderr.strip() or process.stdout.strip()
    return " | ".join(output.splitlines()[-5:]) or f"exit code {process.returncode}"


def read_testssl_version(testssl_path: str) -> str:
    """Use one version check for installed, downloaded and cached executables."""
    try:
        result = run_command([testssl_path, "--version"], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError(
            f"Cannot start testssl.sh. Check Bash and the executable path. {exc}"
        ) from exc
    if result.returncode:
        raise ScanError(f"testssl.sh --version failed. {_command_detail(result)}")
    lines = (result.stdout + "\n" + result.stderr).splitlines()
    return next((normalise_text(line) for line in lines if line.strip()), "-")


def git_output(command: list[str], *, timeout: int = 60) -> str:
    """Never request credentials interactively during an unattended update."""
    try:
        result = run_command(
            command, timeout=timeout, env=dict(os.environ, GIT_TERMINAL_PROMPT="0")
        )
    except FileNotFoundError as exc:
        raise ScanError(
            "Automatic testssl.sh updates need Git. Alternatively, use --testssl."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanError("Git operation timed out") from exc
    except OSError as exc:
        raise ScanError(f"Cannot run Git. {exc}") from exc
    if result.returncode:
        raise ScanError(f"Git failed. {_command_detail(result)}")
    return result.stdout.strip()


def _commit_id(value: str) -> bool:
    return re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value, re.I) is not None


def remote_branch_commit(repository: str, branch: str) -> str:
    ref = f"refs/heads/{branch}"
    output = git_output(["git", "ls-remote", "--exit-code", "--", repository, ref], timeout=45)
    fields = output.split()
    if len(fields) != 2 or fields[1] != ref or not _commit_id(fields[0]):
        raise ScanError(f"Cannot identify the remote commit for branch {branch!r}")
    return fields[0].lower()


def cached_testssl_engine(cache_dir: Path, branch: str, repository: str) -> TestsslEngine | None:
    """Only accept a cache pointer to an executable inside a managed version."""
    current = cache_dir / "current"
    try:
        version_dir = current.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    commit = version_dir.name
    if version_dir.parent != cache_dir.resolve() / "versions" or not _commit_id(commit):
        return None
    script = version_dir / "testssl.sh"
    if script.is_symlink() or not script.is_file() or not os.access(script, os.X_OK):
        return None
    # Do not contact a remote or require Git to read a cached single-branch clone.
    # A Git executable is only needed when fetching or activating an update.
    import configparser

    try:
        git_dir = version_dir / ".git"
        config = configparser.RawConfigParser(strict=False)
        config.read(git_dir / "config", encoding="utf-8")
        if config.get('remote "origin"', "url") != repository:
            return None
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head != f"ref: refs/heads/{branch}":
            return None
        version = read_testssl_version(str(script))
    except (configparser.Error, OSError, UnicodeError, ScanError):
        return None
    return TestsslEngine(
        path=str(script),
        source="managed-cache",
        version=version,
        commit=commit,
        branch=branch,
        repository=repository,
    )


def validate_testssl_checkout(
    checkout_dir: Path, *, expected_commit: str | None = None
) -> tuple[str, str]:
    """Verify the selected revision before running its version command."""
    script = checkout_dir / "testssl.sh"
    if checkout_dir.is_symlink() or script.is_symlink() or not script.is_file():
        raise ScanError("The checkout does not contain a regular testssl.sh file")
    commit = git_output(
        ["git", "-C", str(checkout_dir), "rev-parse", "--verify", "HEAD"], timeout=15
    )
    if not _commit_id(commit) or (
        expected_commit is not None and commit.lower() != expected_commit
    ):
        raise ScanError("The testssl.sh revision changed during the update. Retry the update.")
    if not os.access(script, os.X_OK):
        script.chmod(script.stat().st_mode | 0o100)
    return commit.lower(), read_testssl_version(str(script))


def activate_testssl_version(cache_dir: Path, version_dir: Path) -> None:
    current = cache_dir / "current"
    temporary_link = cache_dir / f".current-{os.getpid()}-{time.time_ns()}"
    os.symlink(os.path.relpath(version_dir, cache_dir), temporary_link)
    try:
        os.replace(temporary_link, current)
    finally:
        temporary_link.unlink(missing_ok=True)


def cleanup_testssl_versions(cache_dir: Path, active_commit: str) -> None:
    """Only prune managed checkouts. Leave unrelated directories untouched."""
    versions = cache_dir / "versions"
    if versions.is_symlink() or not versions.is_dir():
        return
    candidates = [
        entry
        for entry in versions.iterdir()
        if _commit_id(entry.name)
        and entry.name != active_commit
        and not entry.is_symlink()
        and (entry / ".git").is_dir()
        and (entry / "testssl.sh").is_file()
    ]
    candidates.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    for path in candidates[max(0, TESTSSL_CACHE_KEEP_VERSIONS - 1) :]:
        shutil.rmtree(path, ignore_errors=True)


def testssl_update_due(cache_dir: Path, policy: str, cached: TestsslEngine | None) -> bool:
    if policy == "never":
        return False
    if policy == "always" or cached is None:
        return True
    try:
        age = time.time() - (cache_dir / ".last-update-check").stat().st_mtime
    except OSError:
        return True
    return age < 0 or age >= 86400


def _install_testssl(cache_dir: Path, repository: str, branch: str, commit: str) -> TestsslEngine:
    versions = cache_dir / "versions"
    if versions.is_symlink():
        raise ScanError("Expected a regular versions directory in the testssl.sh cache")
    versions.mkdir(exist_ok=True)
    destination = versions / commit
    if destination.exists():
        _, version = validate_testssl_checkout(destination, expected_commit=commit)
    else:
        with tempfile.TemporaryDirectory(prefix=".clone-", dir=versions) as temp:
            checkout = Path(temp) / "source"
            git_output(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--branch",
                    branch,
                    "--",
                    repository,
                    str(checkout),
                ],
                timeout=180,
            )
            _, version = validate_testssl_checkout(checkout, expected_commit=commit)
            os.replace(checkout, destination)
    activate_testssl_version(cache_dir, destination)
    engine = TestsslEngine(
        path=str(destination / "testssl.sh"),
        source="managed-download",
        version=version,
        commit=commit,
        branch=branch,
        repository=repository,
        updated=True,
    )
    try:
        cleanup_testssl_versions(cache_dir, commit)
    except OSError as exc:
        engine.update_warning = f"Could not remove old testssl.sh versions. {exc}"
    return engine


def provision_testssl(
    *,
    explicit_path: str | None,
    cache_dir: Path,
    repository: str,
    branch: str,
    update_policy: str,
    require_update: bool,
) -> TestsslEngine:
    """Return a local executable or prepare the optional Unix grading engine."""
    if sys.platform == "win32":
        raise ScanError(
            "testssl.sh grading requires a Unix shell. Use --tls-scan off on Windows "
            "or run the scanner inside Windows Subsystem for Linux (WSL)."
        )
    if explicit_path:
        path = find_testssl(explicit_path)
        return TestsslEngine(path=path, source="explicit", version=read_testssl_version(path))
    if (
        any(
            not value.strip() or value.startswith("-") or re.search(r"[\x00-\x1f]", value)
            for value in (repository, branch)
        )
        or "::" in repository.split("/", 1)[0]
    ):
        raise ScanError("Invalid testssl.sh repository or branch")
    try:
        with testssl_cache_lock(cache_dir):
            cached = cached_testssl_engine(cache_dir, branch, repository)
            if not testssl_update_due(cache_dir, update_policy, cached):
                if cached is None:
                    raise ScanError(
                        "No usable cached testssl.sh checkout. Enable updates or specify --testssl."
                    )
                return cached
            try:
                commit = remote_branch_commit(repository, branch)
                engine = (
                    cached
                    if cached and cached.commit == commit
                    else _install_testssl(cache_dir, repository, branch, commit)
                )
            except (ScanError, OSError) as exc:
                if cached is None or require_update:
                    raise
                cached.update_warning = (
                    f"Update failed. Using cached testssl.sh {cached.commit[:12]}. {exc}"
                )
                return cached
            # A failed download should not delay retrying for a full day.
            try:
                (cache_dir / ".last-update-check").touch()
            except OSError as exc:
                engine.update_warning = f"Could not save the testssl.sh update timestamp. {exc}"
            return engine
    except OSError as exc:
        raise ScanError(
            f"Cannot manage testssl.sh in {cache_dir}. Check permissions or use --testssl. {exc}"
        ) from exc


def normalise_severity(value: Any) -> str:
    severity = str(value or "INFO").strip().upper()
    return severity if severity in KNOWN_SEVERITIES else "INFO"


def normalise_text(value: Any) -> str:
    return "" if value is None else " ".join(str(value).split())


def collect_findings(
    node: Any,
    section: str = "",
    identifier_hint: str = "",
) -> list[Finding]:
    """Recursively extract findings from flat and pretty testssl.sh JSON."""
    findings: list[Finding] = []

    if isinstance(node, dict):
        identifier = node.get("id") or node.get("identifier") or identifier_hint
        finding_text = node.get("finding")
        severity = node.get("severity")

        if identifier is not None and finding_text is not None and severity is not None:
            findings.append(
                Finding(
                    identifier=normalise_text(identifier),
                    severity=normalise_severity(severity),
                    text=normalise_text(finding_text),
                    section=section,
                    cve=normalise_text(node.get("cve")),
                    cwe=normalise_text(node.get("cwe")),
                )
            )

        for key, value in node.items():
            if key in {"id", "identifier", "severity", "finding", "cve", "cwe"}:
                continue
            next_section = section
            if isinstance(value, (dict, list)) and key not in {
                "scanResult",
                "scan_results",
                "results",
                "findings",
            }:
                next_section = key
            findings.extend(collect_findings(value, next_section, str(key)))

    elif isinstance(node, list):
        for item in node:
            findings.extend(collect_findings(item, section, identifier_hint))

    return findings


def deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    result: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        key = (finding.identifier, finding.severity, finding.text)
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result


def extract_testssl_result(report: Any, *, mode: str, return_code: int) -> TestsslResult:
    findings = deduplicate_findings(collect_findings(report))

    grades = [
        finding.text
        for finding in findings
        if finding.identifier == "overall_grade" and finding.text in GRADE_ORDER
    ]
    worst_grade = min(grades, key=lambda grade: GRADE_ORDER.get(grade, -1)) if grades else "-"

    grade_reasons = [
        finding.text for finding in findings if finding.identifier.startswith("grade_cap_reason_")
    ]
    grade_warnings = [
        finding.text for finding in findings if finding.identifier.startswith("grade_cap_warning_")
    ]

    return TestsslResult(
        mode=mode,
        grades=grades,
        worst_grade=worst_grade,
        findings=findings,
        grade_reasons=list(dict.fromkeys(grade_reasons)),
        grade_warnings=list(dict.fromkeys(grade_warnings)),
        return_code=return_code,
        raw_report=report,
    )


def testssl_supports_rating_only(testssl_path: str) -> bool:
    """Return whether this testssl.sh version supports --rating-only."""
    try:
        result = run_command([testssl_path, "--help"], timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "--rating-only" in (result.stdout + result.stderr)


def run_testssl(
    host: str,
    port: int,
    *,
    testssl_path: str,
    mode: str,
    timeout: int,
    assume_http: bool,
    one_address: bool,
    keep_json_dir: Path | None,
    rating_only_supported: bool,
) -> TestsslResult:
    """Run the configured engine against one endpoint and parse its report."""
    with tempfile.TemporaryDirectory(prefix="check-tls-") as temp_dir:
        report_path = Path(temp_dir) / "testssl.json"
        command = [
            testssl_path,
            "--quiet",
            "--color",
            "0",
            "--warnings",
            "batch",
            "--mapping",
            "iana",
            "--jsonfile-pretty",
            str(report_path),
            "--overwrite",
        ]

        effective_mode = mode
        if mode == "rating" and rating_only_supported:
            command.append("--rating-only")
        elif mode == "rating":
            # Stable testssl.sh 3.2 releases may not provide --rating-only.
            # A full scan still produces the same rating, only more slowly.
            effective_mode = "full-fallback"
        if assume_http:
            command.append("--assume-http")
        if one_address:
            command.extend(["--ip", "one"])

        command.append(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")

        # Disable the engine's optional external lookups.
        env = dict(os.environ, PHONE_OUT="false", COLOR="0", WARNINGS="batch")

        try:
            process = run_command(command, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return TestsslResult(
                mode=effective_mode,
                scan_error=f"testssl.sh timed out after {timeout} seconds",
            )
        except OSError as exc:
            return TestsslResult(mode=effective_mode, scan_error=f"cannot run testssl.sh: {exc}")

        if not report_path.is_file():
            return TestsslResult(
                mode=effective_mode,
                return_code=process.returncode,
                scan_error=f"testssl.sh did not create a JSON report. {_command_detail(process)}",
            )

        try:
            raw_text = report_path.read_text(encoding="utf-8")
            report = json.loads(raw_text)
            result = extract_testssl_result(
                report, mode=effective_mode, return_code=process.returncode
            )
        except (OSError, ValueError, RecursionError) as exc:
            return TestsslResult(
                mode=effective_mode,
                return_code=process.returncode,
                scan_error=f"Cannot parse testssl.sh JSON report. {exc}",
            )
        if keep_json_dir is not None:
            keep_json_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            destination = keep_json_dir / f"{host.replace(':', '_')}-{port}.json"
            save_private_report(destination, raw_text)
        if process.returncode:
            result.scan_error = (
                f"testssl.sh exited with code {process.returncode}. {_command_detail(process)}"
            )
        elif result.worst_grade == "-":
            result.scan_error = "testssl.sh report contains no overall grade"
        return result
