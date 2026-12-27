"""Install the scanner tools ThreatFlow needs, on any computer.

    python -m audit_agent.tools_setup            install / update
    python -m audit_agent.tools_setup --check    only report what is installed

Downloads OSV-Scanner and Gitleaks (pinned versions) for this operating
system (Windows, macOS, Linux) and processor (x64 / ARM64, including Apple
Silicon), verifies their SHA-256 checksums against the files each project
publishes, and puts them in ~/.threatflow/bin (or THREATFLOW_HOME/bin).
ThreatFlow looks there automatically, so nothing has to be added to PATH.
Semgrep is a Python package and comes with `pip install -r requirements-web.txt`.
"""
import argparse
import hashlib
import io
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

OSV_VERSION = "2.7.0"
GITLEAKS_VERSION = "8.30.1"


def home() -> Path:
    return Path(os.environ.get("THREATFLOW_HOME") or Path.home() / ".threatflow")


def bin_dir() -> Path:
    return home() / "bin"


def exe(name: str) -> str:
    return name + (".exe" if os.name == "nt" else "")


def installed(name: str) -> str | None:
    """Path of a tool installed by this script, if present."""
    p = bin_dir() / exe(name)
    return str(p) if p.is_file() else None


def detect() -> tuple[str, str]:
    """('windows'|'darwin'|'linux', 'amd64'|'arm64')."""
    system = platform.system().lower()
    if system.startswith(("cygwin", "msys", "mingw")):
        system = "windows"
    if system not in ("windows", "darwin", "linux"):
        raise SystemExit(f"Unsupported operating system: {platform.system()}")
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        arch = "amd64"
    elif machine in ("arm64", "aarch64", "armv8l", "armv8"):
        arch = "arm64"
    else:
        raise SystemExit(f"Unsupported processor: {platform.machine()} (needs x64 or ARM64)")
    return system, arch


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ThreatFlow-tools-setup"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def _checksum(sums: str, filename: str) -> str:
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename:
            return parts[0].lower()
    raise RuntimeError(f"no published checksum for {filename}")


def _verify(data: bytes, expected: str, filename: str) -> None:
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise RuntimeError(f"checksum mismatch for {filename}: expected {expected}, got {actual}")


def _install_file(data: bytes, name: str) -> Path:
    bin_dir().mkdir(parents=True, exist_ok=True)
    target = bin_dir() / exe(name)
    with tempfile.NamedTemporaryFile(dir=bin_dir(), delete=False) as tmp:
        tmp.write(data)
    os.replace(tmp.name, target)
    if os.name != "nt":
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return target


def install_osv(system: str, arch: str) -> Path:
    base = f"https://github.com/google/osv-scanner/releases/download/v{OSV_VERSION}/"
    filename = f"osv-scanner_{system}_{arch}" + (".exe" if system == "windows" else "")
    data = _get(base + filename)
    _verify(data, _checksum(_get(base + "osv-scanner_SHA256SUMS").decode(), filename), filename)
    return _install_file(data, "osv-scanner")


def install_gitleaks(system: str, arch: str) -> Path:
    base = f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS_VERSION}/"
    gl_arch = "x64" if arch == "amd64" else "arm64"
    ext = "zip" if system == "windows" else "tar.gz"
    filename = f"gitleaks_{GITLEAKS_VERSION}_{system}_{gl_arch}.{ext}"
    data = _get(base + filename)
    _verify(data, _checksum(_get(base + f"gitleaks_{GITLEAKS_VERSION}_checksums.txt").decode(), filename), filename)
    member = "gitleaks.exe" if system == "windows" else "gitleaks"
    if ext == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            binary = z.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            f = t.extractfile(member)
            if f is None:
                raise RuntimeError("gitleaks binary not found in the archive")
            binary = f.read()
    return _install_file(binary, "gitleaks")


def _version(path: str, args: list[str]) -> str:
    try:
        out = subprocess.run([path, *args], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except Exception as e:
        return f"error: {e}"


def status() -> dict[str, str | None]:
    from audit_agent.scanners.osv_scanner import find_osv_scanner
    from audit_agent.scanners.secret_scanner import find_gitleaks
    try:
        import semgrep  # noqa: F401
        semgrep_ok = "installed (Python package)"
    except ImportError:
        semgrep_ok = None
    return {"semgrep": semgrep_ok, "osv-scanner": find_osv_scanner(), "gitleaks": find_gitleaks()}


def main() -> None:
    p = argparse.ArgumentParser(description="Install OSV-Scanner and Gitleaks for this computer.")
    p.add_argument("--check", action="store_true", help="only show what is installed")
    args = p.parse_args()

    if not args.check:
        system, arch = detect()
        print(f"Detected {system} on {arch}. Installing into {bin_dir()}")
        for name, fn in (("OSV-Scanner", install_osv), ("Gitleaks", install_gitleaks)):
            try:
                path = fn(system, arch)
                print(f"  {name}: installed {path}")
            except Exception as e:
                print(f"  {name}: FAILED ({e}). You can install it by hand from its GitHub releases page.")

    print("\nStatus:")
    for tool, where in status().items():
        if where and tool != "semgrep":
            where = f"{where}  [{_version(where, ['--version'] if tool == 'osv-scanner' else ['version'])}]"
        print(f"  {tool:12} {where or 'NOT FOUND'}")
    if shutil.which("git") is None:
        print("  git          NOT FOUND (needed only to scan GitHub URLs in the web UI)")


if __name__ == "__main__":
    sys.exit(main())
