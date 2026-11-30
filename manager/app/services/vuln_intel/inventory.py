"""Host inventory reported by the Agent (``PACKAGE_INVENTORY``): validated, stored, re-correlated from the cache."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import delete, select

from app.models.vuln_intel import HostInventory, InventoryPackage
from app.services.vuln_intel import software as software_mod
from app.services.vuln_intel.versions import purl_for

logger = logging.getLogger("larp.vuln_intel.inventory")

PKG_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,127}$")
VERSION = re.compile(r"^[A-Za-z0-9.+~:_\-]{1,128}$")
ARCH = re.compile(r"^[a-z0-9_\-]{0,16}$")
OS_TOKEN = re.compile(r"^[a-z0-9._\-]{1,32}$")
PATH = re.compile(r"^/[\w./+\-]{1,255}$")
KERNEL_RELEASE = re.compile(r"^[A-Za-z0-9.+_\-]{1,64}$")
REQUEST_ID = re.compile(r"^[a-f0-9]{32}$")
MACHINE = re.compile(r"^[A-Za-z0-9_\-]{1,16}$")
MAX_PACKAGES = 10000
ECOSYSTEMS = {"debian": "Debian", "ubuntu": "Ubuntu"}
UBUNTU_LTS = re.compile(r"^\d{2}\.04$")


class InventoryError(ValueError):
    pass


def ecosystem_for(os_id: Optional[str], version: Optional[str]) -> Optional[str]:
    """OSV ecosystem naming: 'Debian:13', 'Ubuntu:24.04:LTS'."""
    base = ECOSYSTEMS.get((os_id or "").lower())
    if not base or not version:
        return None
    if base == "Debian":
        major = version.split(".", 1)[0]
        return f"Debian:{major}" if major.isdigit() else None
    return f"Ubuntu:{version}:LTS" if UBUNTU_LTS.match(version) else f"Ubuntu:{version}"


def validate(payload: Any) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    if not isinstance(payload, dict):
        raise InventoryError("inventory payload must be an object")
    os_info = payload.get("os") if isinstance(payload.get("os"), dict) else {}
    os_id = str(os_info.get("id") or "").lower()
    os_version = str(os_info.get("version_id") or "")
    codename = str(os_info.get("codename") or "").lower() or None
    meta = {
        "os_id": os_id if OS_TOKEN.match(os_id) else None,
        "os_version": os_version if OS_TOKEN.match(os_version) else None,
        "codename": codename if codename and OS_TOKEN.match(codename) else None,
        "package_manager": payload.get("package_manager") if payload.get("package_manager") in ("dpkg", "rpm") else None,
        "collected_at": payload.get("collected_at"),
        "collector_errors": [str(e)[:200] for e in payload.get("errors") or []][:10],
    }
    kernel = payload.get("kernel_release")
    kernel = kernel if isinstance(kernel, str) and KERNEL_RELEASE.match(kernel) else None
    meta["ecosystem"] = ecosystem_for(meta["os_id"], meta["os_version"])
    raw = payload.get("packages")
    if not isinstance(raw, list):
        raise InventoryError("packages must be a list")
    version = payload.get("schema_version")
    request_id = payload.get("request_id")
    arch = payload.get("arch")
    meta.update(kernel_release=kernel, raw_package_count=len(raw),
                schema_version=version if isinstance(version, int) and 0 < version < 100 else 1,
                request_id=request_id if isinstance(request_id, str) and REQUEST_ID.match(request_id) else None,
                arch=arch if isinstance(arch, str) and MACHINE.match(arch) else None,
                package_lists_updated_at=_time(payload.get("package_lists_updated_at")),
                listening_services=_services(payload.get("listening_services")),
                software=payload.get("software") if isinstance(payload.get("software"), dict) else None)
    if len(raw) > MAX_PACKAGES:
        raise InventoryError(f"more than {MAX_PACKAGES} packages")
    packages, seen = [], set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        name, version = str(item.get("name") or ""), str(item.get("version") or "")
        arch = str(item.get("arch") or "")
        if not PKG_NAME.match(name) or not VERSION.match(version) or not ARCH.match(arch) or (name, arch) in seen:
            continue
        seen.add((name, arch))
        src = str(item.get("source_name") or name)
        src_version = str(item.get("source_version") or version)
        if not PKG_NAME.match(src) or not VERSION.match(src_version):
            src, src_version = name, version
        ports = sorted({int(p) for p in item.get("listen_ports") or [] if isinstance(p, int) and 0 < p < 65536})[:20]
        procs = [p for p in item.get("processes") or [] if isinstance(p, str) and PATH.match(p)][:5]
        if kernel and name == f"linux-image-{kernel}":
            procs = [f"/boot/vmlinuz-{kernel}"]  # the booted kernel is the one whose code is running
        packages.append({"name": name, "version": version, "arch": arch, "source_name": src,
                         "source_version": src_version, "running": bool(item.get("running")) or bool(procs),
                         "listening": bool(ports), "listen_ports": ports, "processes": procs})
    if not packages and meta["package_manager"] == "dpkg" and not meta["collector_errors"]:
        # A dpkg system has packages: an empty list without an error is a collector problem (e.g. an Agent built
        # for a newer dpkg output format), recorded as such instead of an "empty" inventory.
        meta["collector_errors"] = [f"dpkg: Agent gửi {len(raw)} mục, không có package hợp lệ "
                                    "(collector không tương thích với dpkg của máy)"]
    return meta, packages


def _time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _services(value: Any) -> List[Dict[str, Any]]:
    out = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        port, process, package = item.get("port"), item.get("process"), item.get("package")
        if not isinstance(port, int) or not 0 < port < 65536:
            continue
        out.append({"port": port, "process": process if isinstance(process, str) and PATH.match(process) else None,
                    "package": package if isinstance(package, str) and PKG_NAME.match(package) else None})
        if len(out) >= 200:
            break
    return out


def digest(packages: List[Dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(sorted((p["name"], p["arch"], p["version"], p["running"], p["listening"])
                                            for p in packages)).encode()).hexdigest()


async def store(db, agent_id: str, payload: Any) -> Dict[str, Any]:
    meta, packages = validate(payload)
    now = datetime.now(timezone.utc)
    collected = _time(meta["collected_at"])
    new_digest = digest(packages)
    software = meta.get("software")
    if software:  # a new service, binary or library changes what must be assessed
        sw_key = sorted((str(s.get("exe")), str((s.get("file") or {}).get("sha256")), str(s.get("ports")))
                        for s in software.get("services") or [] if isinstance(s, dict))
        sw_key += sorted((str(j.get("path")), str(j.get("sha256"))) for comp in software.get("components") or []
                         if isinstance(comp, dict) for j in comp.get("jars") or [] if isinstance(j, dict))
        new_digest = hashlib.sha256((new_digest + json.dumps(sw_key)).encode()).hexdigest()
    row = await db.get(HostInventory, agent_id)
    changed = row is None or row.digest != new_digest
    values = dict(os_id=meta["os_id"], os_version=meta["os_version"], codename=meta["codename"],
                  ecosystem=meta["ecosystem"], package_manager=meta["package_manager"], package_count=len(packages),
                  digest=new_digest, collected_at=collected, received_at=now, collector_errors=meta["collector_errors"],
                  schema_version=meta["schema_version"], kernel_release=meta["kernel_release"], arch=meta["arch"],
                  raw_package_count=meta["raw_package_count"], listening_services=meta["listening_services"],
                  package_lists_updated_at=meta["package_lists_updated_at"], request_id=meta["request_id"],
                  software=software_mod.summary(software))
    if row is None:
        db.add(HostInventory(agent_id=agent_id, **values))
    else:
        for key, value in values.items():
            setattr(row, key, value)
    if changed:
        await db.execute(delete(InventoryPackage).where(InventoryPackage.agent_id == agent_id))
        for p in packages:
            db.add(InventoryPackage(agent_id=agent_id, purl=purl_for(meta["ecosystem"] or "deb", meta["codename"],
                                                                     p["name"], p["version"], p["arch"] or None), **p))
    await db.flush()
    sw_counts = await software_mod.store(db, agent_id, software, packages) if software is not None else None
    from app.services.vuln_intel import assessment
    await assessment.complete_request(db, agent_id, meta["request_id"], ok=bool(packages),
                                      error="; ".join(meta["collector_errors"]) or (None if packages else "inventory rỗng"))
    return {"agent_id": agent_id, "packages": len(packages), "ecosystem": meta["ecosystem"], "changed": changed,
            "errors": meta["collector_errors"], "request_id": meta["request_id"], "software": sw_counts}


async def recorrelate_from_cache(session_factory: Callable, agent_id: str):
    """Offline correlation of one Agent against cached intelligence (no Internet). Kept for callers of the
    previous API; returns the assessment id."""
    from app.services.vuln_intel import monitor
    return await monitor.assess_one(session_factory, agent_id, trigger="inventory", actor=f"agent:{agent_id}")


def schedule_recorrelation(session_factory: Callable, agent_id: str, changed: bool = True) -> None:
    from app.services.vuln_intel import assessment
    assessment.schedule_after_inventory(session_factory, agent_id, changed=changed)
