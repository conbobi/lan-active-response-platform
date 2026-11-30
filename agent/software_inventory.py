"""Read-only software inventory beyond the package manager: listening services, their executables, and the
identity of software installed outside dpkg (e.g. under /opt) or bundled inside an application (Java JARs).

Rules: nothing is executed (no ``--version``), nothing is written, no network request is sent to a service. Only
metadata is read: version headers, build configuration headers, configuration directives, ELF symbol tables,
printable strings of a binary, ``pom.properties`` / ``MANIFEST.MF`` inside JARs. Every read is bounded (allowlisted
roots, file size caps, file count caps, a time budget). Command lines are redacted before they leave the host.

The Agent reports facts with their location (file:line, hash); the Manager decides what they mean.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re
import stat
import struct
import time
import zipfile

try:
    import psutil
except ImportError:  # pragma: no cover - the Agent always ships psutil
    psutil = None

SCHEMA = 1
ALLOWED_ROOTS = ("/opt/", "/usr/local/", "/srv/")
TEXT_CAP = 1 << 20          # 1 MiB per text file
BINARY_CAP = 64 << 20       # 64 MiB per binary (hash, strings, ELF symbols)
JAR_CAP = 50 << 20
JAR_ENTRY_CAP = 64 << 10    # pom.properties / MANIFEST.MF only, never extracted to disk
MAX_JARS = 600
MAX_SOURCE_FILES = 600
MAX_SNIPPETS = 20
TIME_BUDGET = 45.0
LEGACY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 512: "rexec", 513: "rlogin", 514: "rsh",
                6667: "IRC (plaintext)", 110: "POP3", 143: "IMAP"}
SECRET = re.compile(r"(?i)((?:[a-z0-9_.-]*?)(?:key|pass(?:word|wd)?|secret|token|pwd|credential|auth)[a-z0-9_.-]*=)[^\s]+")
SECRET_FLAG = re.compile(r"(?i)(--?(?:password|passwd|pass|secret|token|key)\s+)\S+")
DANGEROUS_CALL = re.compile(r"\b(system|popen|execl|execlp|execle|execv|execvp|execve)\s*\(")
DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(\s*\([^)]*\))?\s*(.*)$")
EXEC_SYMBOLS = {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"}


class Budget:
    def __init__(self, seconds=TIME_BUDGET):
        self.deadline = time.monotonic() + seconds
        self.exhausted = False

    def ok(self):
        if time.monotonic() > self.deadline:
            self.exhausted = True
        return not self.exhausted


def redact(cmdline):
    text = " ".join(cmdline) if isinstance(cmdline, (list, tuple)) else str(cmdline or "")
    text = SECRET.sub(r"\1<redacted>", text)
    return SECRET_FLAG.sub(r"\1<redacted>", text)[:1500]


def allowed(path):
    real = os.path.realpath(path)
    return real.startswith(ALLOWED_ROOTS) and os.path.isfile(real)


def file_facts(path, cap=BINARY_CAP, digest=True):
    try:
        st = os.stat(path)
    except OSError:
        return None
    out = {"path": path, "size": st.st_size, "mtime": int(st.st_mtime), "mode": oct(stat.S_IMODE(st.st_mode)),
           "owner_uid": st.st_uid, "world_writable": bool(st.st_mode & stat.S_IWOTH)}
    try:
        parent = os.stat(os.path.dirname(path))
        out["dir_world_writable"] = bool(parent.st_mode & stat.S_IWOTH) and not parent.st_mode & stat.S_ISVTX
    except OSError:
        pass
    if digest and st.st_size <= cap:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            out["sha256"] = h.hexdigest()
        except OSError:
            pass
    return out


def read_lines(path, cap=TEXT_CAP):
    try:
        if os.path.getsize(path) > cap:
            return []
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def find_define(path, name):
    for no, line in enumerate(read_lines(path), 1):
        m = DEFINE.match(line)
        if m and m.group(1) == name:
            return m.group(3).strip(), {"path": path, "line": no, "text": line.strip()[:200]}
    return None, None


def binary_strings(path, pattern, cap=BINARY_CAP):
    """Matches of a bytes regex over a binary, read in chunks (overlap so a match across a boundary is kept)."""
    found = set()
    try:
        if os.path.getsize(path) > cap:
            return found
        with open(path, "rb") as fh:
            tail = b""
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                data = tail + chunk
                found.update(m.group(0).decode("ascii", "replace") for m in pattern.finditer(data))
                tail = data[-256:]
    except OSError:
        pass
    return found


def elf_symbols(path, cap=BINARY_CAP):
    """{"undefined": set, "defined": set} from .symtab / .dynsym of a 64-bit little-endian ELF (no tools needed)."""
    try:
        if os.path.getsize(path) > cap:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    try:
        shoff, = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, = struct.unpack_from("<HH", data, 0x3A)
        sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
        out = {"undefined": set(), "defined": set()}
        for sh in sections:
            if sh[1] not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
                continue
            strtab = sections[sh[6]]
            str_off, str_size = strtab[4], strtab[5]
            for i in range(sh[5] // 24):
                name_off, info, _, shndx = struct.unpack_from("<IBBH", data, sh[4] + i * 24)
                if not name_off or name_off >= str_size:
                    continue
                end = data.index(b"\0", str_off + name_off)
                name = data[str_off + name_off:end].decode("ascii", "replace").split("@")[0]
                (out["undefined"] if shndx == 0 else out["defined"]).add(name)
        return out
    except (struct.error, ValueError, IndexError):
        return None


# ── product detectors (identity from files, never from running the binary) ─────────────────────────────────
MODULE_BANNER = re.compile(rb"\bmod_[a-z0-9_]{2,40}(?:/[0-9][0-9a-z.]{0,15}|\.c)\b")


def detect_proftpd(exe):
    if os.path.basename(exe) != "proftpd":
        return None
    root = os.path.dirname(os.path.dirname(exe))
    version, ev = find_define(os.path.join(root, "include", "proftpd", "version.h"), "PROFTPD_VERSION_TEXT")
    evidence = [dict(ev, kind="version_header")] if ev else []
    config_h = os.path.join(root, "include", "proftpd", "config.h")
    opts, opts_ev = find_define(config_h, "PR_BUILD_OPTS")
    dso, dso_ev = find_define(config_h, "PR_USE_DSO")
    if opts_ev:
        evidence.append(dict(opts_ev, kind="build_options"))
    if dso_ev:
        evidence.append(dict(dso_ev, kind="dso_enabled"))
    banners = binary_strings(exe, MODULE_BANNER)
    static = sorted({b.split("/")[0].replace(".c", "") for b in banners})
    shared = sorted({os.path.basename(p).split(".")[0] for d in ("lib/proftpd", "libexec")
                     for p in glob.glob(os.path.join(root, d, "mod_*.*"))})
    directives = []
    for conf in sorted(glob.glob(os.path.join(root, "etc", "*.conf")))[:10] + ["/etc/proftpd/proftpd.conf"]:
        for no, line in enumerate(read_lines(conf), 1):
            stripped = line.strip()
            if re.match(r"(?i)^(LoadModule|<IfModule|ModuleControlsACLs)\b", stripped):
                directives.append({"path": conf, "line": no, "text": stripped[:200]})
    options = re.findall(r"'([^']+)'", opts or "")
    return {"product": "proftpd", "vendor": "proftpd", "version": (version or "").strip('"') or None,
            "install_root": root, "evidence": evidence,
            "build": {"options": options[:30], "dso": dso_ev is not None,
                      "static_modules": static[:120], "module_banners": sorted(banners)[:160],
                      "shared_modules": shared[:120], "config_directives": directives[:40],
                      "config_files": [c for c in glob.glob(os.path.join(root, "etc", "*.conf"))][:10]}}


def detect_unrealircd(exe):
    root = os.path.dirname(os.path.dirname(exe))
    version_h = os.path.join(root, "include", "version.h")
    if os.path.basename(exe) != "ircd" or not os.path.isfile(version_h):
        return None
    parts, evidence = {}, []
    for name in ("UNREAL_VERSION_GENERATION", "UNREAL_VERSION_MAJOR", "UNREAL_VERSION_MINOR",
                 "PATCH1", "PATCH2", "PATCH3", "PATCH4", "PATCH5"):
        value, ev = find_define(version_h, name)
        if ev:
            parts[name] = value.strip('"')
            evidence.append(dict(ev, kind="version_header"))
    version = "".join(parts.get(f"PATCH{i}", "") for i in range(1, 6)) or None
    if not version and "UNREAL_VERSION_GENERATION" in parts:
        version = ".".join(parts.get(k, "") for k in ("UNREAL_VERSION_GENERATION", "UNREAL_VERSION_MAJOR", "UNREAL_VERSION_MINOR"))
    return {"product": "unrealircd", "vendor": "unrealircd", "version": version, "install_root": root,
            "evidence": evidence[:10]}


def scan_source_tree(root, exe, budget):
    """Generic: in a C source tree shipped with unmanaged software, find macros that expand to a command
    execution call, where they are used, under which preprocessor guard, and whether the compiled objects and the
    executable import such a call. Facts only (file:line, symbols, timestamps)."""
    files = sorted(glob.glob(os.path.join(root, "include", "*.h")) + glob.glob(os.path.join(root, "src", "*.h")) +
                   glob.glob(os.path.join(root, "src", "include", "*.h")) + glob.glob(os.path.join(root, "src", "*.c")))
    files = files[:MAX_SOURCE_FILES]
    if not any(f.endswith(".c") for f in files):
        return None
    defines, bodies = {}, {}
    contents = {}
    for path in files:
        if not budget.ok():
            break
        lines = read_lines(path)
        contents[path] = lines
        for no, line in enumerate(lines, 1):
            m = DEFINE.match(line)
            if m:
                defines.setdefault(m.group(1), {"path": path, "line": no, "text": line.strip()[:200]})
                bodies.setdefault(m.group(1), m.group(3))
    # Macros that expand (directly or through other macros) to a command execution call.
    dangerous = {name for name, body in bodies.items() if DANGEROUS_CALL.search(body)}
    for _ in range(5):
        more = {name for name, body in bodies.items()
                if name not in dangerous and any(re.search(r"\b%s\b" % re.escape(d), body) for d in dangerous)}
        if not more:
            break
        dangerous |= more
    if not dangerous:
        return {"files_scanned": len(contents), "macros": [], "uses": []}
    uses = []
    for path, lines in contents.items():
        if not path.endswith(".c"):
            continue
        guards = []
        for no, line in enumerate(lines, 1):
            s = line.strip()
            if re.match(r"#\s*if(n?def)?\b", s):
                guards.append(s)
            elif re.match(r"#\s*endif\b", s) and guards:
                guards.pop()
            elif not s.startswith("#") and any(re.search(r"\b%s\s*\(" % re.escape(d), s) for d in dangerous):
                guard = guards[-1] if guards else None
                gname = re.sub(r"#\s*ifn?def\s+", "", guard).split()[0] if guard and "def" in guard else None
                context = [lines[i].strip()[:200] for i in range(max(0, no - 3), no) if lines[i].strip()]
                uses.append({"path": path, "line": no, "text": s[:200], "guard": guard,
                             "guard_defined": defines.get(gname) if gname else None, "context": context[-3:]})
                if len(uses) >= MAX_SNIPPETS:
                    break
    objects = []
    for use in uses:
        obj = use["path"][:-2] + ".o"
        syms = elf_symbols(obj) if os.path.isfile(obj) else None
        if syms is not None:
            facts = file_facts(obj, digest=True) or {}
            objects.append({"path": obj, "imports": sorted(syms["undefined"] & EXEC_SYMBOLS), "mtime": facts.get("mtime"),
                            "sha256": facts.get("sha256")})
    exe_syms = elf_symbols(exe)
    return {"files_scanned": len(contents),
            "macros": [dict(defines[name], name=name) for name in sorted(dangerous)][:MAX_SNIPPETS],
            "uses": uses, "objects": objects,
            "executable_imports": sorted((exe_syms or {}).get("undefined", set()) & EXEC_SYMBOLS)}


def jar_metadata(path):
    facts = file_facts(path, cap=JAR_CAP) or {"path": path}
    out = {"path": path, "size": facts.get("size"), "sha256": facts.get("sha256")}
    try:
        with zipfile.ZipFile(path) as zf:
            infos = {i.filename: i for i in zf.infolist()}
            poms = [n for n in infos if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
            coords = []
            for name in poms[:4]:
                if infos[name].file_size > JAR_ENTRY_CAP:
                    continue
                props = {}
                for line in zf.read(name).decode("utf-8", "replace").splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        key, value = line.split("=", 1)
                        props[key.strip()] = value.strip()
                if props.get("groupId") and props.get("artifactId") and props.get("version"):
                    coords.append({"groupId": props["groupId"][:128], "artifactId": props["artifactId"][:128],
                                   "version": props["version"][:64], "source": name})
            out["maven"] = coords
            man = infos.get("META-INF/MANIFEST.MF")
            if man is not None and man.file_size <= JAR_ENTRY_CAP:
                keep = ("Implementation-Title", "Implementation-Version", "Implementation-Vendor", "Bundle-SymbolicName",
                        "Bundle-Version", "Specification-Version")
                manifest = {}
                for line in zf.read(man.filename).decode("utf-8", "replace").splitlines():
                    key, sep, value = line.partition(":")
                    if sep and key.strip() in keep:
                        manifest[key.strip()] = value.strip()[:128]
                out["manifest"] = manifest
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError) as exc:
        out["error"] = type(exc).__name__
    return out


def detect_java(exe, cmdline, cwd, budget):
    if os.path.basename(exe) != "java":
        return None
    entries = []
    for i, arg in enumerate(cmdline):
        if arg in ("-cp", "-classpath") and i + 1 < len(cmdline):
            entries += cmdline[i + 1].split(":")
    jars = []
    for entry in entries:
        path = entry if os.path.isabs(entry) else os.path.join(cwd or "/", entry)
        if path.endswith(".jar"):
            jars.append((os.path.normpath(path), "classpath"))
    if cwd and os.path.realpath(cwd).startswith(ALLOWED_ROOTS):
        for pattern in ("*/WEB-INF/lib/*.jar", "*/*/WEB-INF/lib/*.jar", "*/*/*/WEB-INF/lib/*.jar"):
            jars += [(os.path.normpath(p), "webapp") for p in glob.glob(os.path.join(cwd, pattern))]
    seen, out = set(), []
    for path, origin in jars:
        if path in seen or len(out) >= MAX_JARS or not budget.ok():
            continue
        seen.add(path)
        if not os.path.isfile(path) or not os.path.realpath(path).startswith(ALLOWED_ROOTS):
            continue
        meta = jar_metadata(path)
        meta["loaded_by"] = origin
        out.append(meta)
    return {"product": "java-application", "vendor": None, "version": None, "install_root": cwd, "jars": out,
            "jars_truncated": len(seen) > len(out)}


def listening_services():
    """{pid: {exe, user, cmdline, cwd, ports: [{port, address, proto}]}} for processes holding a listen socket."""
    if psutil is None:
        return {}
    services = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return {}
    for conn in conns:
        if conn.status != psutil.CONN_LISTEN or not conn.pid or not conn.laddr:
            continue
        entry = services.setdefault(conn.pid, {"ports": []})
        item = {"port": conn.laddr.port, "address": conn.laddr.ip, "proto": "tcp"}
        if item not in entry["ports"]:
            entry["ports"].append(item)
    for pid, entry in list(services.items()):
        try:
            proc = psutil.Process(pid)
            entry.update(exe=proc.exe(), user=proc.username(), cmdline=proc.cmdline(), cwd=proc.cwd(),
                         name=proc.name())
        except (psutil.Error, OSError):
            services.pop(pid, None)
    return services


def collect(package_owner, budget=None):
    """``package_owner``: {executable path: dpkg package} from the package file lists (package_inventory.owners)."""
    budget = budget or Budget()
    started = time.monotonic()
    services, components, errors = [], [], []
    for pid, svc in sorted(listening_services().items()):
        if pid == os.getpid():
            continue  # the Agent itself
        exe = svc.get("exe") or ""
        cmdline = svc.get("cmdline") or []
        package = package_owner.get(exe) or package_owner.get(os.path.realpath(exe))
        facts = file_facts(exe) if exe else None
        service = {"pid": pid, "name": svc.get("name"), "exe": exe, "user": svc.get("user"), "cwd": svc.get("cwd"),
                   "cmdline": redact(cmdline), "ports": sorted(svc["ports"], key=lambda p: p["port"]),
                   "package": package, "managed": bool(package), "file": facts}
        services.append(service)
        if not budget.ok():
            errors.append("time budget reached: remaining services not inspected")
            continue
        try:
            component = None
            if not package and exe and allowed(exe):
                component = detect_proftpd(exe) or detect_unrealircd(exe) or {
                    "product": None, "vendor": None, "version": None, "install_root": os.path.dirname(exe), "evidence": []}
                root = component["install_root"]
                if root and os.path.realpath(root).startswith(ALLOWED_ROOTS):
                    component["source_indicators"] = scan_source_tree(root, exe, budget)
            java = detect_java(exe, cmdline, svc.get("cwd"), budget) if exe else None
            for item in (component, java):
                if item is not None:
                    item.update(exe=exe, pid=pid, managed=item is java and bool(package), package=package,
                                ports=[p["port"] for p in service["ports"]], file=facts)
                    components.append(item)
        except Exception as exc:  # one odd service must not cost the whole inventory
            errors.append(f"{exe}: {type(exc).__name__}")
    return {"schema": SCHEMA, "services": services, "components": components, "errors": errors[:20],
            "budget_exhausted": budget.exhausted, "duration_ms": int((time.monotonic() - started) * 1000),
            "legacy_ports": LEGACY_PORTS}
