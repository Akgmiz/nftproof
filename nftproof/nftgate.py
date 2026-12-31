"""Real-kernel validation: nft -c -f, ruleset load, and crafted packet probes.

Everything runs inside an unprivileged user namespace. CAP_NET_ADMIN comes
from the namespace, not from root, which is why `nft -c -f` works for a normal
user here even though the man page says it needs privileges.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

DEFAULT_ALPINE = os.path.join(os.path.expanduser("~"), ".nftproof", "alpine")
PROBE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_probe.py")


def find_nft(nft_path=None, alpine=None):
    """Return (argv_prefix, library_path) for running nft, or (None, None)."""
    if nft_path:
        return [nft_path], None
    alpine = alpine or os.environ.get("NFTPROOF_ALPINE") or DEFAULT_ALPINE
    loader = os.path.join(alpine, "lib", "ld-musl-x86_64.so.1")
    binary = os.path.join(alpine, "usr", "sbin", "nft")
    if os.path.exists(loader) and os.path.exists(binary):
        libpath = os.pathsep.join([os.path.join(alpine, "lib"), os.path.join(alpine, "usr", "lib")])
        return [loader, binary], libpath
    found = shutil.which("nft")
    if found:
        return [found], None
    return None, None


def _env(libpath):
    env = dict(os.environ)
    if libpath:
        env["LD_LIBRARY_PATH"] = libpath
    return env


def _run(argv, env, timeout=60):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError as exc:
        return 127, str(exc)
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def _userns_available():
    rc, _ = _run(["unshare", "-rn", "true"], dict(os.environ), timeout=20)
    return rc == 0


def check_syntax(policy, nft_path=None, alpine=None):
    cmd, libpath = find_nft(nft_path, alpine)
    if cmd is None:
        return {
            "ok": False,
            "command": "nft",
            "returncode": None,
            "output": "no nft binary found: set --nft-path or --alpine",
            "nft_version": None,
            "userns": False,
        }
    env = _env(libpath)
    rc, version = _run(cmd + ["--version"], env)
    argv = (["unshare", "-rn"] if _userns_available() else []) + cmd + ["-c", "-f", policy]
    rc, output = _run(argv, env)
    return {
        "ok": rc == 0,
        "command": " ".join(argv),
        "returncode": rc,
        "output": output,
        "nft_version": version.strip(),
        "userns": _userns_available(),
    }


def load_and_list(policy, nft_path=None, alpine=None):
    cmd, libpath = find_nft(nft_path, alpine)
    if cmd is None:
        return None
    env = _env(libpath)
    prefix = ["unshare", "-rn"] if _userns_available() else []
    rc, out = _run(prefix + cmd + ["-f", policy], env)
    if rc != 0:
        return out
    rc, listing = _run(prefix + cmd + ["list", "ruleset"], env)
    return listing


def probe(policy, packet, iface=None, nft_path=None, alpine=None):
    cmd, libpath = find_nft(nft_path, alpine)
    if cmd is None:
        return {"ok": False, "error": "no nft binary found"}
    if not _userns_available():
        return {"ok": False, "error": "user namespaces are not available here"}
    argv = ["unshare", "-rn", sys.executable, PROBE_SCRIPT,
            "--policy", policy,
            "--nft", cmd[-1],
            "--loader", cmd[0] if len(cmd) > 1 else "",
            "--packet", packet]
    if libpath:
        argv += ["--libpath", libpath]
    if iface:
        argv += ["--iface", iface]
    alpine = alpine or os.environ.get("NFTPROOF_ALPINE") or DEFAULT_ALPINE
    if os.path.exists(os.path.join(alpine, "bin", "busybox")):
        argv += ["--busybox", os.path.join(alpine, "bin", "busybox")]
    rc, out = _run(argv, dict(os.environ), timeout=120)
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        return {"ok": False, "error": out.strip(), "returncode": rc}
    result["ok"] = rc == 0
    return result
