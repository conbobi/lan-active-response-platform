"""Read-only host package inventory for vulnerability correlation on the Manager.

The Agent needs no Internet access: it only lists what is installed (dpkg), which installed files running
processes execute, and which of those processes hold a listening socket. Nothing is installed, upgraded or
downloaded. Commands are run without a shell, with a fixed argument list and a timeout.
"""
from __future__ import annotations

import glob
import os
import platform
import subprocess
from datetime import datetime, timezone

try:
    import psutil
except ImportError:  # pragma: no cover - the Agent always ships psutil
    psutil = None

# Only fields every dpkg knows (Ubuntu 14.04 ships dpkg 1.17.5, which has no ${db:Status-Status} and prints it
# empty): ${Source} is "name" or "name (version)" or empty, ${Status} is "want flag status".
DPKG_FORMAT = "${Package}\t${Version}\t${Source}\t${Architecture}\t${Status}\n"
SCHEMA_VERSION = 3
MAX_PACKAGES = 10000
APT_LISTS = "/var/lib/apt/lists"
USRMERGE = ("/bin/", "/sbin/", "/lib/", "/lib64/")


def read_os_release(path="/etc/os-release"):
    info = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep:
                    info[key] = value.strip().strip('"')
    except OSError:
        pass
    return {"id": info.get("ID", "").lower(), "version_id": info.get("VERSION_ID", ""),
            "codename": info.get("VERSION_CODENAME", "").lower(), "pretty_name": info.get("PRETTY_NAME", "")[:120]}


def parse_source(field, version):
    """dpkg ${Source}: "" (same as the binary), "openssl" or "linux-signed (3.13.0-170.220)"."""
    field = (field or "").strip()
    if not field:
        return None, version
    name, _, rest = field.partition(" ")
    rest = rest.strip()
    if rest.startswith("(") and rest.endswith(")") and len(rest) > 2:
        return name, rest[1:-1].strip()
    return name, version


def list_dpkg_packages(run=subprocess.run):
    out = run(["dpkg-query", "-W", "-f", DPKG_FORMAT], capture_output=True, text=True, timeout=60, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"dpkg-query exit {out.returncode}: {out.stderr.strip()[:200]}")
    packages = []
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    for line in lines:
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        name, version, source, arch, status = parts
        # "install ok installed", "hold ok installed": the last word is the package state.
        if not name or not version or status.split()[-1:] != ["installed"]:
            continue
        src, src_version = parse_source(source, version)
        packages.append({"name": name, "version": version, "source_name": src or name,
                         "source_version": src_version or version, "arch": arch})
        if len(packages) >= MAX_PACKAGES:
            break
    if lines and not packages:
        # An installed Debian/Ubuntu system always has packages: never report an empty inventory as success.
        raise RuntimeError(f"dpkg-query trả {len(lines)} dòng nhưng không đọc được package nào (định dạng không khớp)")
    return packages


def _variants(path):
    real = os.path.realpath(path)
    out = {path, real}
    for p in (path, real):
        if p.startswith(USRMERGE):
            out.add("/usr" + p)
        elif p.startswith("/usr") and p[4:].startswith(USRMERGE):
            out.add(p[4:])
    return out


def running_executables():
    """{executable path: set(listening ports)} for running processes (needs root for other users' sockets)."""
    if psutil is None:
        return {}
    exes = {}
    for proc in psutil.process_iter(["pid", "exe"]):
        exe = proc.info.get("exe")
        if exe:
            exes.setdefault(proc.info["pid"], exe)
    ports = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN and conn.pid in exes and conn.laddr:
                ports.setdefault(exes[conn.pid], set()).add(conn.laddr.port)
    except (psutil.AccessDenied, OSError):
        pass
    return {exe: ports.get(exe, set()) for exe in set(exes.values())}


def owners(executables, info_dir="/var/lib/dpkg/info"):
    """Map running executables to the dpkg package that installed them, from the package file lists."""
    wanted = {}
    for exe in executables:
        for variant in _variants(exe):
            wanted.setdefault(variant, exe)
    found = {}
    for list_file in glob.glob(os.path.join(info_dir, "*.list")):
        package = os.path.basename(list_file)[:-5].split(":", 1)[0]
        try:
            with open(list_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    path = line.rstrip("\n")
                    if path in wanted:
                        found.setdefault(package, set()).add(wanted[path])
        except OSError:
            continue
    return found


def apt_lists_updated_at(path=APT_LISTS):
    """When the package index was last refreshed (security patch metadata the host already has)."""
    try:
        stamp = max((os.stat(os.path.join(path, n)).st_mtime for n in os.listdir(path) if n.endswith("Packages")),
                    default=None)
    except OSError:
        return None
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp else None


def collect(run=subprocess.run, request_id=None):
    errors = []
    os_info = read_os_release()
    try:
        packages = list_dpkg_packages(run)
        manager = "dpkg"
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        packages, manager = [], None
        errors.append(f"dpkg: {exc}")
    try:
        exes = running_executables()
        owned = owners(exes)
    except Exception as exc:  # exposure is best effort: the inventory is still useful without it
        exes, owned = {}, {}
        errors.append(f"exposure: {type(exc).__name__}")
    for pkg in packages:
        procs = sorted(owned.get(pkg["name"], ()))[:5]
        pkg["running"] = bool(procs)
        pkg["processes"] = procs
        pkg["listen_ports"] = sorted({p for exe in procs for p in exes.get(exe, ())})[:20]
    listening = sorted({(port, exe) for exe, ports in exes.items() for port in ports})[:200]
    owner_of = {exe: name for name, procs in owned.items() for exe in procs}
    try:  # services → executables → owner / unmanaged software identity (read-only, bounded)
        import software_inventory
        software = software_inventory.collect(owner_of)
    except Exception as exc:  # the package inventory stays useful without it
        software = None
        errors.append(f"software: {type(exc).__name__}: {exc}"[:200])
    return {"schema_version": SCHEMA_VERSION, "request_id": request_id, "os": os_info,
            "kernel_release": platform.release(), "arch": platform.machine(), "package_manager": manager,
            "packages": packages, "errors": errors, "package_lists_updated_at": apt_lists_updated_at(),
            "listening_services": [{"port": port, "process": exe, "package": owner_of.get(exe)} for port, exe in listening],
            "software": software, "collected_at": datetime.now(timezone.utc).isoformat()}
