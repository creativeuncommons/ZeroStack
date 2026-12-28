#!/usr/bin/env python3
"""
Colab G4 Blackwell Remote Gauntlet Orchestrator
===============================================
Executes the full 6-axis ZeroStack + 6 standalone Linux x86_64 + Live-LLM
+ Real PostgreSQL gauntlet on a remote Colab G4 VM, then fetches reports back
and guarantees VM shutdown via `stop.sh` + `colab usage` verification.

HARD CU SAFETY INVARIANT:
  Requires explicit `--approve-cu-spend` CLI flag; fails closed otherwise.
"""

from __future__ import annotations

import argparse
from collections import deque
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from typing import Dict, List, Optional, Tuple

BENCH_DIR = Path(__file__).resolve().parent
SUITE_ROOT = BENCH_DIR.parent
PROJECTS_ROOT = SUITE_ROOT.parent
WORKSPACE_ROOT = PROJECTS_ROOT.parent
COLAB_DIR = WORKSPACE_ROOT / "2_Resources" / "colab_g4_maya"

sys.path.insert(0, str(COLAB_DIR))
import colab_g4_manager  # noqa: E402

REPOS = ["ZeroMCP", "HyperGate", "ZeroLeak", "ZeroLoop", "AgentTrace", "ZeroGuard", "EcosystemConvergenceSuite"]
EXCLUDE_PARTS = {"target", "__pycache__", ".git", ".pytest_cache", ".mypy_cache"}


def _build_source_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for repo in REPOS:
            rpath = PROJECTS_ROOT / repo
            for root, dirs, files in os.walk(rpath):
                dirs[:] = [d for d in dirs if d not in EXCLUDE_PARTS]
                for fname in files:
                    if fname.endswith((".db", ".db-wal", ".db-shm", ".pyc")) or fname == ".DS_Store":
                        continue
                    fpath = Path(root) / fname
                    arcname = str(fpath.relative_to(PROJECTS_ROOT))
                    tf.add(fpath, arcname=arcname)
    return buf.getvalue()


def _resolve_colab_bin() -> str:
    found = shutil.which("colab")
    if found:
        return found
    cand = Path("/Library/Frameworks/Python.framework/Versions/3.12/bin/colab")
    if cand.exists():
        return str(cand)
    raise RuntimeError("`colab` CLI binary not found on PATH")


def _load_session_name(default: str = "maya-g4") -> str:
    st_file = WORKSPACE_ROOT / ".agents" / "colab_g4_state.json"
    if st_file.exists():
        try:
            data = json.loads(st_file.read_text(encoding="utf-8"))
            if data.get("session"):
                return str(data["session"])
        except Exception:
            pass
    return default


def _local_git_provenance() -> dict:
    zs_dist = WORKSPACE_ROOT / "dist_promoted" / "ZeroStack"
    target = zs_dist if (zs_dist / ".git").exists() else SUITE_ROOT
    sha = "unknown"
    dirty = None
    submodules = {}
    try:
        r = subprocess.run(["git", "-C", str(target), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            sha = r.stdout.strip()
        ds = subprocess.run(["git", "-C", str(target), "status", "--porcelain"], capture_output=True, text=True, timeout=5)
        if ds.returncode == 0:
            dirty = bool(ds.stdout.strip())
        sm = subprocess.run(["git", "-C", str(target), "submodule", "status"], capture_output=True, text=True, timeout=5)
        if sm.returncode == 0:
            for line in sm.stdout.splitlines():
                parts = line.strip().lstrip("+-U").split()
                if len(parts) >= 2:
                    submodules[parts[1]] = parts[0][:12]
    except Exception:
        pass
    return {"git_sha": sha, "git_dirty": dirty, "submodule_shas": submodules}


def _local_git_sha() -> str:
    return str(_local_git_provenance()["git_sha"])


def _default_model_for_gpu(gpu: str) -> str:
    return "glm-5.3-flash" if gpu == "G4" else "qwen2.5:7b"


def _default_session_for_gpu(gpu: str) -> str:
    return _load_session_name() if gpu == "G4" else f"zs-gauntlet-{gpu.lower()}"


def _run_streaming_command(
    cmd: List[str],
    cwd: Path,
    env: Dict[str, str],
    timeout_s: Optional[float] = None,
) -> Tuple[int, str]:
    tail: deque[str] = deque(maxlen=80)
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    timed_out = threading.Event()
    timer: Optional[threading.Timer] = None

    def _on_timeout() -> None:
        timed_out.set()
        try:
            proc.kill()
        except Exception:
            pass

    if timeout_s is not None and timeout_s > 0:
        timer = threading.Timer(float(timeout_s), _on_timeout)
        timer.daemon = True
        timer.start()

    try:
        if proc.stdout is not None:
            try:
                for line in proc.stdout:
                    sys.stdout.write(line)
                    sys.stdout.flush()
                    tail.append(line.rstrip("\n"))
            finally:
                proc.stdout.close()
        rc = proc.wait()
    finally:
        if timer is not None:
            timer.cancel()

    if timed_out.is_set():
        return 124, "\n".join(tail)
    return rc, "\n".join(tail)


def _has_active_colab_assignments(colab_bin: str, env: Dict[str, str]) -> bool:
    try:
        res = subprocess.run(
            [colab_bin, "usage"],
            capture_output=True,
            text=True,
            timeout=20,
            env=env,
        )
        return not (res.returncode == 0 and "Active assignments: 0" in (res.stdout or ""))
    except Exception:
        return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Orchestrate ZeroStack Linux x86_64 + Live-LLM + Real-Postgres gauntlet on Colab")
    parser.add_argument("--approve-cu-spend", action="store_true", help="REQUIRED explicit operator confirmation to provision billable Colab VM")
    parser.add_argument(
        "--gpu",
        choices=["G4", "L4", "A100", "T4", "H100"],
        default="G4",
        help="Explicit Colab GPU accelerator (case-by-case choice; ZERO automatic fallback between GPUs)",
    )
    parser.add_argument(
        "--high-mem",
        action="store_true",
        help="Explicit opt-in to pass --high-mem to `colab new` (used only when --gpu != G4)",
    )
    parser.add_argument("--tier", default="3.05-ablit", help="Project Maya EXL3 tier (used only when --gpu G4)")
    parser.add_argument("--model", default=None, help="Explicit LLM model ID override (default: glm-5.3-flash for G4, qwen2.5:7b otherwise)")
    parser.add_argument("--session-name", default=None, help="Explicit Colab session name override (default: maya-g4 for G4, zs-gauntlet-<gpu> otherwise)")
    parser.add_argument(
        "--assign-retries",
        type=int,
        default=1,
        help="Number of colab-cli POST /tun/m/assign retries (0 = single fast-fail attempt; avoids 3.5-min wait)",
    )
    parser.add_argument(
        "--assign-backoff-s",
        type=float,
        default=5.0,
        help="Base backoff seconds for colab-cli assign retries (0 = no sleep)",
    )
    parser.add_argument(
        "--transport",
        choices=["auto", "kernel", "ssh"],
        default="auto",
        help="Remote execution transport (default 'auto': ssh for G4, native Colab upload+exec+download for non-G4)",
    )
    parser.add_argument(
        "--max-minutes",
        type=float,
        default=25.0,
        help="Hard wall-clock ceiling in minutes for remote gauntlet execution (range: 1.0..60.0) before automatic VM teardown",
    )
    parser.add_argument("--dry-run-plan", action="store_true", help="Print resolved JSON execution plan at 0 CU without calling Colab")
    parser.add_argument("--soak-seconds", type=int, default=180)
    parser.add_argument("--soak-procs", type=int, default=32)
    parser.add_argument("--with-postgres", action="store_true", default=True)
    parser.add_argument("--no-postgres", dest="with_postgres", action="store_false")
    args = parser.parse_args()

    if not (1.0 <= float(args.max_minutes) <= 60.0):
        print(
            f"❌ INVALID ARGUMENT: --max-minutes {args.max_minutes} must stay within [1.0, 60.0].",
            file=sys.stderr,
        )
        return 2

    model_id = args.model or _default_model_for_gpu(args.gpu)
    session = args.session_name or _default_session_for_gpu(args.gpu)
    runtime_label = f"live_colab_{args.gpu.lower()}"
    transport = ("ssh" if args.gpu == "G4" else "kernel") if args.transport == "auto" else args.transport
    exec_timeout_s = max(60, int(round(float(args.max_minutes) * 60.0)))
    colab_bin = _resolve_colab_bin()
    start_sh = COLAB_DIR / "start.sh"
    stop_sh = COLAB_DIR / "stop.sh"

    if args.gpu == "G4":
        provision_cmd: List[str] = [str(start_sh), "--tier", args.tier, "--no-vision", "--stop-on-fail"]
        teardown_cmd: List[str] = [str(stop_sh)]
    else:
        provision_cmd = [colab_bin, "new", "-s", session, "--gpu", args.gpu]
        if args.high_mem:
            provision_cmd.append("--high-mem")
        teardown_cmd = [colab_bin, "stop", "-s", session]

    if args.dry_run_plan:
        print(
            json.dumps(
                {
                    "gpu": args.gpu,
                    "high_mem": bool(args.high_mem and args.gpu != "G4"),
                    "session": session,
                    "model": model_id,
                    "runtime_label": runtime_label,
                    "transport": transport,
                    "max_minutes": float(args.max_minutes),
                    "assign_retries": args.assign_retries,
                    "assign_backoff_s": args.assign_backoff_s,
                    "auto_fallback": False,
                    "provision_cmd": provision_cmd,
                    "teardown_cmd": teardown_cmd,
                },
                indent=2,
            )
        )
        return 0

    if not args.approve_cu_spend:
        print(
            f"🛑 REFUSED: Colab VM provisioning (--gpu {args.gpu}, model {model_id}) consumes paid Compute Units. "
            "Pass --approve-cu-spend explicitly to authorize (no automatic GPU fallback).",
            file=sys.stderr,
        )
        return 2

    sub_env = colab_g4_manager._colab_subprocess_env(colab_bin)
    sub_env["COLAB_CLI_ASSIGN_RETRIES"] = str(max(0, args.assign_retries))
    sub_env["COLAB_CLI_RETRY_BACKOFF"] = str(max(0.0, args.assign_backoff_s))

    tar_bytes = _build_source_tarball()
    print(f"📦 Packaged clean 7-repo tarball ({len(tar_bytes) / 1024 / 1024:.2f} MB)")

    g4_invoked = False
    non_g4_started = False
    provision_succeeded = False
    try:
        if args.gpu == "G4":
            g4_invoked = True
        else:
            print(
                f"[colab] Provisioning explicit GPU='{args.gpu}' "
                f"(high_mem={args.high_mem}, model={model_id}, transport={transport}, max_minutes={args.max_minutes}, assign_retries={args.assign_retries}, "
                f"assign_backoff_s={args.assign_backoff_s}, auto_fallback=False) session '{session}'..."
            )
            non_g4_started = True

        rc, tail = _run_streaming_command(provision_cmd, WORKSPACE_ROOT, sub_env, timeout_s=min(exec_timeout_s, 900))
        if rc == 124:
            print(
                f"⏱️ TIMEOUT: Colab provisioning exceeded wall-clock budget for --gpu {args.gpu}; tearing down immediately.",
                file=sys.stderr,
            )
            return 124
        if rc != 0:
            low_tail = tail.lower()
            if any(marker in low_tail for marker in ("service unavailable", "503", "toomanyassignmentserror", "status=503")):
                print(
                    f"⏳ GPU_UNAVAILABLE (--gpu {args.gpu}, retries={args.assign_retries}, backoff={args.assign_backoff_s}s): "
                    "Colab assignment returned 503/capacity unavailable.",
                    file=sys.stderr,
                )
                return 75
            print(f"❌ Colab provisioning failed (rc={rc}) for --gpu {args.gpu}.", file=sys.stderr)
            return rc
        provision_succeeded = True

        llm_setup = ""
        if args.gpu != "G4":
            q_model = shlex.quote(model_id)
            warm_payload = json.dumps({
                "model": model_id,
                "messages": [{"role": "user", "content": "Reply OK"}],
                "max_tokens": 16,
                "temperature": 0.0,
            })
            llm_setup = f"""
command -v zstd >/dev/null 2>&1 || (DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq zstd >/dev/null)
if ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
fi
OLLAMA_HOST=127.0.0.1:18100 OLLAMA_CONTEXT_LENGTH=32768 OLLAMA_NUM_PARALLEL=8 nohup ollama serve >/tmp/ollama_serve.log 2>&1 &
READY=0
for _i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18100/v1/models >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done
if [ "$READY" -ne 1 ]; then
  echo "Ollama server failed to become ready on 127.0.0.1:18100" >&2
  cat /tmp/ollama_serve.log >&2 || true
  exit 1
fi
OLLAMA_HOST=127.0.0.1:18100 ollama pull {q_model} || exit 1
curl -sf http://127.0.0.1:18100/v1/chat/completions -H "Content-Type: application/json" -d {shlex.quote(warm_payload)} >/dev/null || exit 1
"""

        pg_setup = ""
        pg_flag = ""
        if args.with_postgres:
            pg_setup = """
if ! command -v psql >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql >/dev/null
fi
python3 -c 'import psycopg2' 2>/dev/null || pip3 install -q --break-system-packages psycopg2-binary >/dev/null 2>&1 || pip3 install -q psycopg2-binary >/dev/null
python3 -c 'import cryptography' 2>/dev/null || pip3 install -q --break-system-packages cryptography >/dev/null 2>&1 || pip3 install -q cryptography >/dev/null
service postgresql start || /etc/init.d/postgresql start
su - postgres -c "psql -tc \\"SELECT 1 FROM pg_roles WHERE rolname='zerostack'\\" | grep -q 1 || psql -c \\"CREATE USER zerostack WITH PASSWORD 'zerostack' SUPERUSER;\\""
su - postgres -c "psql -tc \\"SELECT 1 FROM pg_database WHERE datname='zerostack_test'\\" | grep -q 1 || createdb -O zerostack zerostack_test"
PGPASSWORD=zerostack psql -h 127.0.0.1 -U zerostack -d zerostack_test -c "SELECT 1" >/dev/null
"""
            pg_flag = "--postgres-dsn postgresql://zerostack:zerostack@127.0.0.1:5432/zerostack_test"

        prov = _local_git_provenance()
        remote_script = f"""set -u
export PATH="$HOME/.cargo/bin:$PATH"
export ZEROSTACK_GIT_SHA={shlex.quote(prov["git_sha"])}
export ZEROSTACK_GIT_DIRTY={shlex.quote(str(prov["git_dirty"]).lower())}
export ZEROSTACK_SUBMODULE_SHAS={shlex.quote(json.dumps(prov["submodule_shas"]))}
OVERALL_RC=0
{llm_setup}
{pg_setup}
if ! command -v cargo >/dev/null 2>&1; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal >/tmp/rustup_install.log 2>&1 || true
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if command -v cargo >/dev/null 2>&1; then
  cargo build --release --manifest-path /tmp/zs_gauntlet/ZeroGuard/zeroguard-rs/Cargo.toml || OVERALL_RC=1
  cargo build --release --manifest-path /tmp/zs_gauntlet/ZeroMCP/zeromcp-rs/Cargo.toml || OVERALL_RC=1
fi
python3 -m unittest discover -s /tmp/zs_gauntlet/ZeroGuard/tests -p 'test_zeroguard.py' || OVERALL_RC=1
python3 -m unittest discover -s /tmp/zs_gauntlet/EcosystemConvergenceSuite/tests -p 'test_sprint_b_gateway_sse_and_setup.py' || OVERALL_RC=1
python3 -m unittest discover -s /tmp/zs_gauntlet/EcosystemConvergenceSuite/tests -p 'test_sprint_c_release_ready.py' || OVERALL_RC=1
for r in ZeroMCP HyperGate ZeroLeak ZeroLoop AgentTrace ZeroGuard; do
  python3 "/tmp/zs_gauntlet/$r/benchmarks/stress_and_security.py" \\
    --json-out "/tmp/zs_gauntlet/$r/benchmarks/linux_x86_64_receipt.json" \\
    --report-out "/tmp/zs_gauntlet/$r/benchmarks/LINUX_X86_64_STRESS_REPORT.md" || OVERALL_RC=1
done
python3 /tmp/zs_gauntlet/EcosystemConvergenceSuite/benchmarks/v2_sla_benchmarks.py \\
  --tier1-iters 400 --local-iters 1000 --tx-iters 100 --ops-per-worker 25 \\
  {pg_flag} \\
  --out-json /tmp/zs_gauntlet/EcosystemConvergenceSuite/benchmarks/v2_sla_postgres_receipt.json \\
  --out-md /tmp/zs_gauntlet/EcosystemConvergenceSuite/benchmarks/V2_SLA_POSTGRES_REPORT.md || OVERALL_RC=1
python3 /tmp/zs_gauntlet/EcosystemConvergenceSuite/benchmarks/colab_gauntlet.py \\
  --base-url http://127.0.0.1:18100/v1 \\
  --model {shlex.quote(model_id)} \\
  --runtime-label {shlex.quote(runtime_label)} \\
  --soak-seconds {args.soak_seconds} \\
  --soak-procs {args.soak_procs} \\
  {pg_flag} \\
  --out-dir /tmp/zs_gauntlet/EcosystemConvergenceSuite/benchmarks || OVERALL_RC=1
exit $OVERALL_RC
"""

        expected_rel = [
            f"{r}/benchmarks/{fname}"
            for r in REPOS[:-1]
            for fname in ("linux_x86_64_receipt.json", "LINUX_X86_64_STRESS_REPORT.md")
        ] + [
            "EcosystemConvergenceSuite/benchmarks/gauntlet_receipt.json",
            "EcosystemConvergenceSuite/benchmarks/GAUNTLET_REPORT.md",
            "EcosystemConvergenceSuite/benchmarks/live_llm_transcript_hashes.jsonl",
            "EcosystemConvergenceSuite/benchmarks/v2_sla_postgres_receipt.json",
            "EcosystemConvergenceSuite/benchmarks/V2_SLA_POSTGRES_REPORT.md",
        ]

        if transport == "kernel":
            with tempfile.TemporaryDirectory(prefix="zs_colab_tx_") as tx_dir:
                tx_path = Path(tx_dir)
                src_tar_path = tx_path / "zs_src.tar.gz"
                run_sh_path = tx_path / "zs_run.sh"
                driver_path = tx_path / "zs_driver.py"
                out_tar_path = tx_path / "zs_out.tar.gz"

                src_tar_path.write_bytes(tar_bytes)
                run_sh_path.write_text(remote_script, encoding="utf-8")
                driver_code = f"""import os, shutil, subprocess, tarfile

root = "/tmp/zs_gauntlet"
shutil.rmtree(root, ignore_errors=True)
os.makedirs(root, exist_ok=True)
src_tar = "/content/zs_src.tar.gz" if os.path.exists("/content/zs_src.tar.gz") else "zs_src.tar.gz"
run_sh = "/content/zs_run.sh" if os.path.exists("/content/zs_run.sh") else "zs_run.sh"
with tarfile.open(src_tar, "r:gz") as tf:
    tf.extractall(path=root)

proc = subprocess.Popen(
    ["bash", run_sh],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
if proc.stdout is not None:
    for line in proc.stdout:
        print(line, end="", flush=True)
rc = proc.wait()

with open(os.path.join(root, "_gauntlet_rc.txt"), "w", encoding="utf-8") as f:
    f.write(str(rc))

expected = {json.dumps(expected_rel)}
with tarfile.open("/content/zs_out.tar.gz", "w:gz") as tf:
    tf.add(os.path.join(root, "_gauntlet_rc.txt"), arcname="_gauntlet_rc.txt")
    for rel in expected:
        fp = os.path.join(root, rel)
        if os.path.isfile(fp):
            tf.add(fp, arcname=rel)
print(f"ZEROSTACK_GAUNTLET_REMOTE_RC={{rc}}", flush=True)
"""
                driver_path.write_text(driver_code, encoding="utf-8")

                subprocess.run(
                    [colab_bin, "upload", "-s", session, str(src_tar_path), "/content/zs_src.tar.gz"],
                    check=True,
                    env=sub_env,
                    timeout=180,
                )
                subprocess.run(
                    [colab_bin, "upload", "-s", session, str(run_sh_path), "/content/zs_run.sh"],
                    check=True,
                    env=sub_env,
                    timeout=180,
                )
                exec_timed_out = False
                try:
                    exec_res = subprocess.run(
                        [colab_bin, "exec", "-s", session, "--timeout", "0", "-f", str(driver_path)],
                        check=False,
                        env=sub_env,
                        timeout=exec_timeout_s,
                    )
                    exec_rc = exec_res.returncode
                except subprocess.TimeoutExpired:
                    exec_timed_out = True
                    exec_rc = 124
                    print(
                        f"⏱️ TIMEOUT: Colab gauntlet exceeded --max-minutes {args.max_minutes}; "
                        "attempting partial artifact download and immediate VM teardown...",
                        file=sys.stderr,
                    )

                try:
                    subprocess.run(
                        [colab_bin, "download", "-s", session, "/content/zs_out.tar.gz", str(out_tar_path)],
                        check=False,
                        env=sub_env,
                        timeout=180,
                    )
                except subprocess.TimeoutExpired:
                    print("⚠️ Download timed out after 180s.", file=sys.stderr)

                remote_rc = exec_rc
                if out_tar_path.exists() and out_tar_path.stat().st_size > 0:
                    with tarfile.open(out_tar_path, "r:gz") as tf:
                        for member in list(tf.getmembers()):
                            if member.name == "_gauntlet_rc.txt":
                                fobj = tf.extractfile(member)
                                if fobj is not None and not exec_timed_out:
                                    try:
                                        remote_rc = int(fobj.read().decode("utf-8").strip())
                                    except ValueError:
                                        pass
                            else:
                                tf.extract(member, path=PROJECTS_ROOT, filter="data")
                    print("✅ Extracted available Linux x86_64 + Live-LLM + Real-Postgres receipts locally.")
                else:
                    print("⚠️ No remote receipt artifacts were found to extract.", file=sys.stderr)
                return 124 if exec_timed_out else remote_rc

        upload_cmd = colab_g4_manager.build_ssh_exec_command(
            colab_bin, session, "rm -rf /tmp/zs_gauntlet && mkdir -p /tmp/zs_gauntlet && tar -xzf - -C /tmp/zs_gauntlet"
        )
        subprocess.run(upload_cmd, input=tar_bytes, check=True, env=sub_env, timeout=180)
        run_cmd = colab_g4_manager.build_ssh_exec_command(colab_bin, session, "bash -s")
        ssh_timed_out = False
        try:
            run_res = subprocess.run(
                run_cmd,
                input=remote_script.encode("utf-8"),
                check=False,
                env=sub_env,
                timeout=exec_timeout_s,
            )
            run_rc = run_res.returncode
        except subprocess.TimeoutExpired:
            ssh_timed_out = True
            run_rc = 124
            print(
                f"⏱️ TIMEOUT: Colab gauntlet exceeded --max-minutes {args.max_minutes}; "
                "attempting partial artifact download and immediate VM teardown...",
                file=sys.stderr,
            )

        collect_sh = (
            "cd /tmp/zs_gauntlet && rm -f /tmp/zs_fetch.list && "
            + " ".join(f'([ -f "{f}" ] && echo "{f}" >> /tmp/zs_fetch.list || true);' for f in expected_rel)
            + ' if [ -s /tmp/zs_fetch.list ]; then tar -czf - -T /tmp/zs_fetch.list; fi'
        )
        fetch_cmd = colab_g4_manager.build_ssh_exec_command(colab_bin, session, collect_sh)
        res_stdout = b""
        try:
            res_tar = subprocess.run(fetch_cmd, capture_output=True, check=False, env=sub_env, timeout=180)
            res_stdout = res_tar.stdout or b""
        except subprocess.TimeoutExpired:
            print("⚠️ Fetch timed out after 180s.", file=sys.stderr)
        if res_stdout:
            with tarfile.open(fileobj=io.BytesIO(res_stdout), mode="r:gz") as tf:
                tf.extractall(path=PROJECTS_ROOT, filter="data")
            print("✅ Extracted available Linux x86_64 + Live-LLM + Real-Postgres receipts locally.")
        else:
            print("⚠️ No remote receipt artifacts were found to extract.", file=sys.stderr)
        return 124 if ssh_timed_out else run_rc
    finally:
        print(f"🛑 Tearing down Colab VM ({args.gpu} session '{session}') cleanly...")
        if args.gpu == "G4" and g4_invoked:
            if provision_succeeded or _has_active_colab_assignments(colab_bin, sub_env):
                subprocess.run([str(stop_sh)], cwd=str(WORKSPACE_ROOT), check=False, env=sub_env, timeout=60)
        elif non_g4_started:
            if provision_succeeded or _has_active_colab_assignments(colab_bin, sub_env):
                subprocess.run([colab_bin, "stop", "-s", session], cwd=str(WORKSPACE_ROOT), check=False, env=sub_env, timeout=60)
        subprocess.run([colab_bin, "usage"], cwd=str(WORKSPACE_ROOT), check=False, env=sub_env, timeout=30)


if __name__ == "__main__":
    sys.exit(main())
