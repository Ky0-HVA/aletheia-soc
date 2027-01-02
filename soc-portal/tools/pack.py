#!/usr/bin/env python3
"""Repeatable offline packager for Wave 5 read-only SOC Portal artifacts (web + listener).

Produces two isolated, secret-free production artifacts under `--out`:
  - `web/`: Next.js standalone production server (`server.js` + `.next/static` + minimal `node_modules`)
  - `listener/`: Python read-only listener (`app/` packages + 4 contract/view modules + pinned `requirements.txt`)
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from typing import Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL_DIR = REPO_ROOT / "soc-portal"

LISTENER_PY_PACKAGES = ("_common", "agents", "feedback_collector", "iris_mcp", "mcp_common")
LISTENER_SCRIPTS = (
    "portal_wire.py",
    "portal_case_contract.py",
    "portal_review_contract.py",
    "portal_case_view.py",
)
LISTENER_REQ_NAMES = ("fastapi", "uvicorn", "pydantic", "httpx", "PyYAML", "cryptography")

SAFE_BUILD_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "PYTHON", "NODE_OPTIONS")
FORBIDDEN_ENV_PREFIXES = (
    "PORTAL_",
    "IRIS_",
    "CH_",
    "CLICKHOUSE_",
    "POSTGRES_",
    "REDPANDA_",
    "KAFKA_",
    "AWS_",
    "S3_",
    "LLM_",
    "OLLAMA_",
    "OPENAI_",
    "ANTHROPIC_",
    "TELEGRAM_",
)

SECRET_NAMES = frozenset({
    "secrets.yaml",
    "site.env",
    "ingestion.json",
    "probe.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
})
SECRET_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})
FORBIDDEN_LISTENER_ITEMS = frozenset({
    "portal_review_fixtures",
    "portal-contracts",
    "release_one",
    "lab_ingestion",
    "refresh_lab",
})
ALLOWED_LISTENER_TOP = frozenset({*LISTENER_PY_PACKAGES, *LISTENER_SCRIPTS})
FORBIDDEN_WEB_PACKAGES = frozenset({
    "msw",
    "vitest",
    "playwright",
    "playwright-core",
    "@playwright/test",
    "@axe-core/playwright",
    "openapi-typescript",
    "json-schema-to-typescript",
    "ajv",
    "prettier",
    "typescript",
})

PEM_HEADER_RE = re.compile(r"-" * 5 + r"BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY" + r"-" * 5)
PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
    r"|\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{20,}\b"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(==[^\s#;]+)")

WEB_RUNTIME_ENV = (
    "PORTAL_ORIGIN",
    "IRIS_SIGN_IN_URL",
    "PORTAL_BACKEND_URL",
    "PORTAL_CREDENTIAL_FILE",
    "HOSTNAME",
    "PORT",
)
LISTENER_RUNTIME_ENV = (
    "PORTAL_CREDENTIAL_FILE",
    "PORTAL_MEMBERSHIP_DIR",
    "PORTAL_AUDIT_MARKER",
    "IRIS_URL",
    "TENANT_CUSTOMERS_DIR",
    "CLICKHOUSE_HOST",
    "CLICKHOUSE_HTTP_PORT",
    "CH_PORTAL_READER_PASSWORD",
    "CH_PORTAL_AUDIT_PASSWORD",
)
LISTENER_FORBIDDEN_ENV = (
    "IRIS_ADMIN_API_KEY",
    "CH_STATE_WRITER_PASSWORD",
    "CH_DECISION_WRITER_PASSWORD",
)


class PackError(RuntimeError):
    """Packaging or verification failure (exit 1)."""


class ConfigError(ValueError):
    """Invalid CLI arguments or missing prerequisite (exit 2)."""


def is_secret_filename(name: str) -> bool:
    low = name.lower()
    if low in SECRET_NAMES or Path(low).suffix in SECRET_SUFFIXES:
        return True
    return low == ".env" or (low.startswith(".env.") and low != ".env.example")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_revision(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "rev-parse", "--short=12", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "UNKNOWN"
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "UNKNOWN"


def sanitized_build_env(base_env: Mapping[str, str], *, standalone: bool) -> dict[str, str]:
    """Return a clean build environment stripped of runtime credentials and dev flags."""
    env = {k: base_env[k] for k in SAFE_BUILD_ENV_KEYS if k in base_env}
    for key in list(env):
        if any(key.upper().startswith(prefix) for prefix in FORBIDDEN_ENV_PREFIXES):
            env.pop(key, None)
    env["NODE_ENV"] = "production"
    env["NEXT_TELEMETRY_DISABLED"] = "1"
    if standalone:
        env["PORTAL_STANDALONE"] = "1"
    return env


def extract_listener_requirements(req_path: Path) -> list[str]:
    """Extract exact pinned (==) listener requirements from python/requirements.txt."""
    if not req_path.is_file():
        raise ConfigError(f"missing requirements file: {req_path}")
    wanted = {name.lower(): name for name in LISTENER_REQ_NAMES}
    found: dict[str, str] = {}
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        match = REQ_LINE_RE.match(line) if line else None
        if not match:
            continue
        key = match.group(1).lower()
        if key in wanted:
            found[key] = f"{match.group(1)}{match.group(2)}"
    missing = [name for name in LISTENER_REQ_NAMES if name.lower() not in found]
    if missing:
        raise PackError("missing pinned listener requirement(s) in requirements.txt: " + ", ".join(missing))
    return [found[name.lower()] for name in LISTENER_REQ_NAMES]


def _validate_out_dir(repo_root: Path, out_dir: Path) -> Path:
    resolved = out_dir.resolve()
    forbidden = (
        repo_root.resolve(),
        (repo_root / "soc-portal").resolve(),
        (repo_root / "soc-portal/src").resolve(),
        (repo_root / "soc-portal/node_modules").resolve(),
        (repo_root / ".git").resolve(),
    )
    if resolved in forbidden:
        raise ConfigError(f"refusing unsafe output directory: {resolved}")
    for guard in ((repo_root / "soc-portal/src").resolve(), (repo_root / "soc-portal/node_modules").resolve(),
                  (repo_root / ".git").resolve()):
        if guard in resolved.parents:
            raise ConfigError(f"refusing output directory inside {guard}: {resolved}")
    return resolved


def _filter_web_dirs(cur_path: Path, target_dir: Path, dirs: list[str], src_real: Path) -> list[str]:
    kept: list[str] = []
    for dname in sorted(dirs):
        dsrc = cur_path / dname
        if dsrc.is_symlink():
            _copy_internal_symlink(dsrc, target_dir / dname, src_real)
        elif dname not in (".scratch", ".aletheia-portal", "__pycache__"):
            kept.append(dname)
    return kept


def _copy_tree_safe(src_root: Path, dst_root: Path) -> None:
    """Copy a Next.js standalone tree, preserving internal symlinks and blocking escapes/secrets."""
    src_real = src_root.resolve()
    for current, dirs, files in os.walk(src_root, followlinks=False):
        cur_path = Path(current)
        target_dir = dst_root / cur_path.relative_to(src_root)
        target_dir.mkdir(parents=True, exist_ok=True)
        dirs[:] = _filter_web_dirs(cur_path, target_dir, dirs, src_real)
        for fname in sorted(files):
            _copy_web_file(cur_path / fname, target_dir / fname, src_real)


def _copy_internal_symlink(src: Path, dst: Path, src_real: Path) -> None:
    target_real = src.resolve(strict=True)
    if target_real != src_real and src_real not in target_real.parents:
        raise PackError(f"symlink escapes build root: {src}")
    os.symlink(os.readlink(src), dst)


def _copy_web_file(src: Path, dst: Path, src_real: Path) -> None:
    if is_secret_filename(src.name) or src.name == ".DS_Store":
        raise PackError(f"forbidden file present in build output: {src.name}")
    if src.is_symlink():
        _copy_internal_symlink(src, dst, src_real)
        return
    if src.name.endswith(".map"):
        return
    shutil.copy2(src, dst)


def _run_checked(cmd: list[str], *, cwd: Path, env: Mapping[str, str], label: str) -> None:
    proc = subprocess.run(cmd, cwd=cwd, env=dict(env), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-12:]
        raise PackError(f"{label} failed (exit {proc.returncode}): " + " | ".join(detail))


def _resolve_node(node_bin: str | None) -> str:
    chosen = node_bin or shutil.which("node")
    if not chosen:
        raise ConfigError("node executable not found on PATH")
    return chosen


def pack_web(repo_root: Path, out_dir: Path, *, skip_build: bool = False, node_bin: str | None = None) -> dict:
    """Build (unless skip_build) and assemble a self-contained Next.js standalone artifact under out_dir/web."""
    portal_dir = repo_root / "soc-portal"
    node = _resolve_node(node_bin)
    next_cli = portal_dir / "node_modules/next/dist/bin/next"
    if not skip_build and not next_cli.is_file():
        raise ConfigError(f"prepared node_modules missing {next_cli}")
    if not skip_build:
        build_env = sanitized_build_env(os.environ, standalone=True)
        _run_checked([node, "tools/generate.mjs"], cwd=portal_dir, env=build_env, label="portal generate")
        _run_checked([node, str(next_cli), "build", "--webpack"], cwd=portal_dir, env=build_env, label="next standalone build")
    standalone_src = portal_dir / ".next/standalone"
    static_src = portal_dir / ".next/static"
    if not (standalone_src / "server.js").is_file():
        raise PackError(f"standalone server.js missing at {standalone_src / 'server.js'}")
    if not static_src.is_dir():
        raise PackError(f"Next static assets missing at {static_src}")

    web_out = out_dir / "web"
    web_out.mkdir(parents=True, exist_ok=False)
    _copy_tree_safe(standalone_src, web_out)
    _copy_tree_safe(static_src, web_out / ".next/static")
    public_src = portal_dir / "public"
    if public_src.is_dir():
        _copy_tree_safe(public_src, web_out / "public")

    check_env = sanitized_build_env(os.environ, standalone=False)
    _run_checked([node, "tools/check-build.mjs", "--standalone", str(web_out)], cwd=portal_dir, env=check_env,
                 label="check-build standalone")
    stats = verify_web_artifact(web_out)
    return {
        "path": "web",
        "entry": ["node", "server.js"],
        "runtime_env": list(WEB_RUNTIME_ENV),
        **stats,
    }


def _scan_text_for_secrets(path: Path, rel: str) -> None:
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        return
    text = raw.decode("utf-8", errors="replace")
    if PEM_HEADER_RE.search(text):
        raise PackError(f"PEM private key found in {rel}")
    if PROVIDER_TOKEN_RE.search(text):
        raise PackError(f"provider token literal found in {rel}")
    if JWT_RE.search(text):
        raise PackError(f"JWT literal found in {rel}")


def _check_web_entry(full: Path, rel: str, base_real: Path) -> int:
    if is_secret_filename(full.name):
        raise PackError(f"forbidden secret/env file in web artifact: {rel}")
    if full.is_symlink():
        target = full.resolve(strict=True)
        if target != base_real and base_real not in target.parents:
            raise PackError(f"symlink escapes web artifact: {rel}")
        return 0
    if full.is_dir():
        if full.name in (".scratch", ".aletheia-portal") or rel in ("src", "tests", "tools"):
            raise PackError(f"forbidden workspace or source directory in web artifact: {rel}")
        return 0
    if not rel.startswith("node_modules/") and full.name.endswith(".map"):
        raise PackError(f"source map in web artifact: {rel}")
    if not rel.startswith("node_modules/") and full.suffix in (".ts", ".tsx"):
        raise PackError(f"raw TypeScript source file in web artifact: {rel}")
    if not rel.startswith("node_modules/") and full.suffix in (".js", ".mjs", ".cjs", ".json", ".html", ".txt"):
        _scan_text_for_secrets(full, rel)
    return 1


def verify_web_artifact(web_dir: Path) -> dict:
    """Verify assembled Next.js standalone artifact structure, symlinks, and secret/dev hygiene."""
    for needed in ("server.js", "package.json", ".next/BUILD_ID", ".next/static", ".next/server", "node_modules"):
        if not (web_dir / needed).exists():
            raise PackError(f"web artifact missing {needed}")
    base_real = web_dir.resolve()
    files = 0
    for current, dirs, names in os.walk(web_dir, followlinks=False):
        cur = Path(current)
        for dname in list(dirs):
            rel = (cur / dname).relative_to(web_dir).as_posix()
            _check_forbidden_web_pkg(rel)
            _check_web_entry(cur / dname, rel, base_real)
            if (cur / dname).is_symlink():
                dirs.remove(dname)
        for fname in names:
            rel = (cur / fname).relative_to(web_dir).as_posix()
            files += _check_web_entry(cur / fname, rel, base_real)
    return {
        "file_count": files,
        "server_js_sha256": sha256_file(web_dir / "server.js"),
        "build_id": (web_dir / ".next/BUILD_ID").read_text(encoding="utf-8").strip(),
    }


def _check_forbidden_web_pkg(rel_posix: str) -> None:
    for pkg in FORBIDDEN_WEB_PACKAGES:
        flat = pkg.replace("/", "+")
        if rel_posix == f"node_modules/{pkg}" or rel_posix.startswith(f"node_modules/.pnpm/{flat}@"):
            raise PackError(f"forbidden dev package in web artifact: {pkg} ({rel_posix})")


def _should_copy_listener_file(rel: Path) -> bool:
    parts = rel.parts
    if any(part.startswith(".") or part == "__pycache__" or part == "tests" for part in parts):
        return False
    if parts[0] == "agents" and len(parts) >= 2 and parts[1] == "playbooks":
        return rel.suffix in (".yaml", ".yml")
    return rel.suffix == ".py" and not rel.name.startswith("test_")


def _copy_listener_package(py_root: Path, pkg: str, app_out: Path) -> None:
    src_pkg = py_root / pkg
    if not src_pkg.is_dir():
        raise PackError(f"missing Python package: {src_pkg}")
    for path in sorted(src_pkg.rglob("*")):
        if path.is_dir():
            continue
        if path.is_symlink():
            raise PackError(f"symlink refused in listener source: {path}")
        rel = path.relative_to(py_root)
        if not _should_copy_listener_file(rel):
            continue
        if is_secret_filename(path.name) or path.stem in FORBIDDEN_LISTENER_ITEMS:
            raise PackError(f"forbidden file in listener source: {rel}")
        dest = app_out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)


def pack_listener(repo_root: Path, out_dir: Path) -> dict:
    """Assemble minimal, secret-free Python listener artifact under out_dir/listener."""
    listener_out = out_dir / "listener"
    app_out = listener_out / "app"
    listener_out.mkdir(parents=True, exist_ok=False)
    app_out.mkdir()

    py_root = repo_root / "python"
    for pkg in LISTENER_PY_PACKAGES:
        _copy_listener_package(py_root, pkg, app_out)

    scripts_root = repo_root / "scripts"
    for script_name in LISTENER_SCRIPTS:
        src = scripts_root / script_name
        if not src.is_file() or src.is_symlink():
            raise PackError(f"missing or symlinked listener contract module: {src}")
        shutil.copy2(src, app_out / script_name)

    reqs = extract_listener_requirements(py_root / "requirements.txt")
    (listener_out / "requirements.txt").write_text("\n".join(reqs) + "\n", encoding="utf-8")

    stats = verify_listener_artifact(listener_out)
    return {
        "path": "listener",
        "entry": ["python3", "-B", "-m", "iris_mcp.portal_listener"],
        "pythonpath": "listener/app",
        "requirements": reqs,
        "runtime_env": list(LISTENER_RUNTIME_ENV),
        "forbidden_env": list(LISTENER_FORBIDDEN_ENV),
        **stats,
    }


def _verify_listener_imports(listener_dir: Path) -> dict:
    app_dir = listener_dir / "app"
    probe = (
        "import importlib.util, json\n"
        "import portal_wire, portal_case_contract, portal_review_contract, portal_case_view\n"
        "from iris_mcp import portal_directory, portal_audit, portal_store, portal_identity\n"
        "from agents import content\n"
        "out = {'content_hash': content.baseline().hash, 'contract_version': portal_review_contract.VERSION}\n"
        "import iris_mcp.portal_listener\n"
        "out['fastapi_listener'] = 'verified'\n"
        "print(json.dumps(out))\n"
    )
    env = {
        "PYTHONPATH": str(app_dir),
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
    }
    proc = subprocess.run([sys.executable, "-B", "-c", probe], cwd=listener_dir, env=env,
                          capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-8:]
        raise PackError("isolated listener import check failed: " + " | ".join(detail))
    return json.loads(proc.stdout.strip().splitlines()[-1])


def verify_listener_artifact(listener_dir: Path) -> dict:
    """Verify listener structure, pinned requirements, syntax, secret hygiene, and isolated imports."""
    app_dir = listener_dir / "app"
    req_file = listener_dir / "requirements.txt"
    if not app_dir.is_dir() or not req_file.is_file():
        raise PackError("listener artifact missing app/ or requirements.txt")

    reqs = [ln.strip() for ln in req_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(reqs) != len(LISTENER_REQ_NAMES) or any("==" not in ln for ln in reqs):
        raise PackError("listener requirements.txt must hold exact pinned entries")

    for needed in (
        "iris_mcp/portal_listener.py",
        "iris_mcp/portal_identity.py",
        "iris_mcp/portal_directory.py",
        "iris_mcp/portal_audit.py",
        "iris_mcp/portal_store.py",
        *LISTENER_SCRIPTS,
    ):
        if not (app_dir / needed).is_file():
            raise PackError(f"listener artifact missing {needed}")

    for entry in sorted(app_dir.iterdir()):
        if entry.name not in ALLOWED_LISTENER_TOP:
            raise PackError(f"unexpected top-level entry in listener/app: {entry.name}")

    py_count = 0
    yaml_count = 0
    for path in sorted(listener_dir.rglob("*")):
        rel = path.relative_to(listener_dir).as_posix()
        if path.is_symlink():
            raise PackError(f"symlink forbidden in listener artifact: {rel}")
        if is_secret_filename(path.name) or path.stem in FORBIDDEN_LISTENER_ITEMS:
            raise PackError(f"forbidden file in listener artifact: {rel}")
        if path.is_dir():
            if path.name in ("__pycache__", ".scratch", ".aletheia-portal") or path.stem in FORBIDDEN_LISTENER_ITEMS:
                raise PackError(f"forbidden directory in listener artifact: {rel}")
            continue
        _scan_text_for_secrets(path, rel)
        if path.suffix == ".py":
            ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            py_count += 1
        elif path.suffix in (".yaml", ".yml"):
            yaml_count += 1

    runtime = _verify_listener_imports(listener_dir)
    return {
        "py_file_count": py_count,
        "yaml_file_count": yaml_count,
        "requirements_sha256": sha256_file(req_file),
        **runtime,
    }


def write_tarball(src_dir: Path, tar_path: Path) -> str:
    """Create a deterministic gzip tarball from src_dir."""
    def _normalize(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = 0
        return info

    with tar_path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=6, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for item in sorted(src_dir.rglob("*")):
                arcname = item.relative_to(src_dir.parent).as_posix()
                archive.add(item, arcname=arcname, recursive=False, filter=_normalize)
    return sha256_file(tar_path)


def build_pack(repo_root: Path, out_dir: Path, *, target: str = "all", skip_build: bool = False,
               make_tar: bool = False, node_bin: str | None = None) -> dict:
    resolved_out = _validate_out_dir(repo_root, out_dir)
    resolved_out.mkdir(parents=True, exist_ok=True)
    if any(resolved_out.iterdir()):
        raise ConfigError("choose an empty output directory for each release")
    manifest: dict[str, object] = {
        "schema": "portal-pack/v1",
        "git_rev": git_revision(repo_root),
        "packed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "artifacts": {},
    }
    artifacts: dict[str, dict] = {}
    if target in ("all", "web"):
        artifacts["web"] = pack_web(repo_root, resolved_out, skip_build=skip_build, node_bin=node_bin)
        if make_tar:
            artifacts["web"]["tarball_sha256"] = write_tarball(resolved_out / "web", resolved_out / "portal-web.tar.gz")
    if target in ("all", "listener"):
        artifacts["listener"] = pack_listener(repo_root, resolved_out)
        if make_tar:
            artifacts["listener"]["tarball_sha256"] = write_tarball(
                resolved_out / "listener", resolved_out / "portal-listener.tar.gz"
            )
    manifest["artifacts"] = artifacts
    (resolved_out / "pack-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_existing(out_dir: Path, target: str) -> dict:
    resolved = out_dir.resolve()
    result: dict[str, dict] = {}
    if target in ("all", "web"):
        result["web"] = verify_web_artifact(resolved / "web")
    if target in ("all", "listener"):
        result["listener"] = verify_listener_artifact(resolved / "listener")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify repeatable Wave 5 SOC Portal artifacts.")
    parser.add_argument("--out", type=Path, required=True, help="Target output directory for packed artifacts.")
    parser.add_argument("--target", choices=("all", "web", "listener"), default="all")
    parser.add_argument("--skip-build", action="store_true", help="Reuse existing soc-portal/.next/standalone.")
    parser.add_argument("--tar", action="store_true", help="Also emit deterministic .tar.gz archives.")
    parser.add_argument("--verify-only", action="store_true", help="Verify already-packed artifacts under --out.")
    args = parser.parse_args(argv)
    try:
        data = verify_existing(args.out, args.target) if args.verify_only else build_pack(
            REPO_ROOT, args.out, target=args.target, skip_build=args.skip_build, make_tar=args.tar
        )
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2
    except PackError as exc:
        print(f"PACK FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(data, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
