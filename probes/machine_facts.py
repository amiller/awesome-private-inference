"""Facts about one model machine, read from the compose files it measured or ran.

Facts only, no ratings: which image each service runs, which services can reach the
dstack or Docker socket through a host mount, which are privileged or built in the
VM, the init and pre-launch scripts, and the env names the operator may set.
"""
from __future__ import annotations

import hashlib
import json

import yaml

SOCKETS = ("/run/docker.sock", "/run/dstack.sock", "/run/tappd.sock")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _host_sources(volumes) -> list[str]:
    out = []
    for v in volumes or []:
        src = v.get("source") if isinstance(v, dict) and v.get("type") == "bind" else \
            v.split(":", 1)[0] if isinstance(v, str) else None
        if src and src.startswith("/"):
            out.append(src)
    return out


def _reaches(source: str, socket: str) -> bool:
    source = "/run" + source[len("/var/run"):] if source.startswith("/var/run") else source
    return socket == source or socket.startswith(source.rstrip("/") + "/")


def service_facts(compose_yaml: str, only: list[str] | None = None) -> dict:
    """`only` restricts to the services a deployment started ("*" or None = all)."""
    services = yaml.safe_load(compose_yaml)["services"]
    if only and "*" not in only:
        services = {n: s for n, s in services.items() if n in only}
    images = {n: s.get("image") for n, s in services.items()}
    access = {n: [k for k in SOCKETS if any(_reaches(src, k) for src in _host_sources(s.get("volumes")))]
              for n, s in services.items()}
    return {
        "images": images,
        "images_without_digest": sorted(n for n, i in images.items() if "@sha256:" not in (i or "")),
        "images_from_env": sorted(n for n, i in images.items() if "${" in (i or "")),
        "socket_access": {n: v for n, v in access.items() if v},
        "privileged": sorted(n for n, s in services.items() if s.get("privileged")),
        "builds_in_vm": sorted(n for n, s in services.items() if "build" in s),
    }


def app_compose_facts(app_compose: str) -> dict:
    c = json.loads(app_compose)
    envs = c.get("allowed_envs") or []
    scripts = {k: _sha256(c[k] if isinstance(c[k], str) else json.dumps(c[k]))
               for k in ("init_script", "pre_launch_script") if c.get(k)}
    return {
        "compose_hash": _sha256(app_compose),
        "allowed_envs": envs,
        "dstack_envs": sorted(e for e in envs if e.startswith("DSTACK_")),
        "script_sha256": scripts,
        **{k: c.get(k) for k in ("kms_enabled", "gateway_enabled", "local_key_provider_enabled",
                                 "public_logs", "public_sysinfo", "no_instance_id")},
        **service_facts(c["docker_compose_file"]),
    }
