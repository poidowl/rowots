"""Git origin/main watcher & supervisor for rowots.rw_robot (stdlib only).

Polls `origin/main` every `--poll-sec` seconds:
1. If `origin/main` advances and working tree is clean:
   - `git pull --ff-only origin main`
   - Runs `python3 -m unittest discover -s rowots -p "test_*.py" -q`
   - On test failure: rolls back to previous HEAD so broken code never hits live air.
   - On test pass: gracefully restarts the managed `rowots.rw_robot` subprocess.
2. Also restarts `rowots.rw_robot` automatically if it exits unexpectedly.
"""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import signal
import subprocess
import sys
import time


def _log(msg: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[auto_sync {ts}] {msg}", flush=True)


def _run(cmd: list[str], cwd: Path, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def git_head(repo: Path, ref: str = "HEAD") -> str:
    p = _run(["git", "rev-parse", ref], cwd=repo, timeout=10.0)
    return p.stdout.strip() if p.returncode == 0 else ""


def is_clean(repo: Path) -> bool:
    p = _run(["git", "status", "--porcelain"], cwd=repo, timeout=10.0)
    return p.returncode == 0 and not p.stdout.strip()


def try_sync_repo(repo: Path, branch: str = "main", run_tests: bool = True) -> tuple[bool, str]:
    """Fetch origin/<branch>; if new commits exist, fast-forward and test.

    Returns (updated, message). Rolls back to previous HEAD if tests fail.
    """
    fetch = _run(["git", "fetch", "origin", branch], cwd=repo, timeout=30.0)
    if fetch.returncode != 0:
        return False, f"fetch_failed: {fetch.stderr.strip()[:160]}"

    old_head = git_head(repo, "HEAD")
    remote_head = git_head(repo, f"origin/{branch}")
    if not old_head or not remote_head or old_head == remote_head:
        return False, "up_to_date"

    if not is_clean(repo):
        return False, f"dirty_worktree (remote={remote_head[:7]})"

    pull = _run(["git", "pull", "--ff-only", "origin", branch], cwd=repo, timeout=30.0)
    if pull.returncode != 0:
        return False, f"ff_pull_failed: {pull.stderr.strip()[:160]}"

    new_head = git_head(repo, "HEAD")
    if run_tests:
        tst = _run(
            [sys.executable, "-m", "unittest", "discover", "-s", "rowots", "-p", "test_*.py", "-q"],
            cwd=repo,
            timeout=90.0,
        )
        if tst.returncode != 0:
            _run(["git", "reset", "--hard", old_head], cwd=repo, timeout=15.0)
            return False, f"tests_failed_rolled_back ({new_head[:7]} -> {old_head[:7]})"

    return True, f"updated {old_head[:7]} -> {new_head[:7]}"


def _stop_child(proc: subprocess.Popen[bytes] | None, wait_sec: float = 8.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=wait_sec)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
        except OSError:
            pass
    except OSError:
        pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Auto-sync origin/main and supervise rowots.rw_robot.")
    p.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent), help="Git repo root")
    p.add_argument("--branch", default="main", help="Git branch to track (default: main)")
    p.add_argument("--poll-sec", type=float, default=30.0, help="Seconds between git fetch checks")
    p.add_argument("--no-tests", action="store_true", help="Skip unittest gate before restart")
    p.add_argument("robot_args", nargs=argparse.REMAINDER, help="Arguments forwarded to `python3 -u -m rowots.rw_robot` after `--`")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = Path(args.repo).resolve()
    poll_sec = max(10.0, float(args.poll_sec))
    robot_args = list(args.robot_args)
    if robot_args and robot_args[0] == "--":
        robot_args = robot_args[1:]

    stop_requested = False

    def _handle_sig(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    cmd = [sys.executable, "-u", "-m", "rowots.rw_robot", *robot_args]
    proc: subprocess.Popen[bytes] | None = None
    last_check = 0.0

    _log(f"starting supervisor repo={repo} branch={args.branch} poll={poll_sec}s head={git_head(repo)[:7]}")
    try:
        while not stop_requested:
            # Start child if not running
            if proc is None or proc.poll() is not None:
                if proc is not None:
                    _log(f"rw_robot exited with code={proc.returncode}; restarting in 3s")
                    for _ in range(6):
                        if stop_requested:
                            break
                        time.sleep(0.5)
                    if stop_requested:
                        break
                _log(f"launching: {' '.join(cmd)}")
                proc = subprocess.Popen(cmd, cwd=str(repo))

            now = time.monotonic()
            if (now - last_check) >= poll_sec:
                last_check = now
                try:
                    updated, msg = try_sync_repo(repo, branch=args.branch, run_tests=not args.no_tests)
                except Exception as exc:
                    updated, msg = False, f"sync_error: {exc}"
                if updated:
                    _log(f"{msg} -> restarting rw_robot")
                    _stop_child(proc)
                    proc = None
                    continue
                elif msg != "up_to_date":
                    _log(msg)

            time.sleep(1.0)
    finally:
        _log("shutting down supervisor and rw_robot")
        _stop_child(proc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
