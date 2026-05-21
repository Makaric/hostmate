from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path


PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)==([^\s\\]+)")


def lock_pins_from_text(text: str) -> list[str]:
    pins: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = PIN_RE.match(line)
        if match is None:
            continue
        name = match.group(1).lower().replace("_", "-")
        pin = f"{match.group(1)}=={match.group(2)}"
        if name in seen:
            continue
        seen.add(name)
        pins.append(pin)
    return pins


def build_audit_command(
    *,
    requirement_path: Path,
    output_path: Path,
    cache_dir: Path,
    no_deps: bool = False,
) -> list[str]:
    command = [
        sys.executable,
        "-m",
        "pip_audit",
        "-r",
        str(requirement_path),
        "--format",
        "json",
        "--output",
        str(output_path),
        "--cache-dir",
        str(cache_dir),
        "--progress-spinner",
        "off",
    ]
    if no_deps:
        command.append("--no-deps")
    return command


def repo_relative_string(path: Path, repo_root: Path) -> str:
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        return str(path)


def summarize_command(command: list[str], repo_root: Path) -> list[str]:
    summary: list[str] = []
    for token in command:
        path = Path(token)
        if path.is_absolute():
            summary.append(repo_relative_string(path, repo_root))
        else:
            summary.append(token)
    return summary


def summarize_audit_result(result: dict[str, object], repo_root: Path) -> dict[str, object]:
    command = result.get("command", [])
    summary_command = command
    if isinstance(command, list) and all(isinstance(item, str) for item in command):
        summary_command = summarize_command(command, repo_root)
    return {
        "command": summary_command,
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }


def run_audit(command: list[str]) -> dict[str, object]:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return {
        "command": command,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_dependency_audit")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--candidate", required=True)
    args = parser.parse_args(argv)

    try:
        repo_root = Path(args.repo_root).resolve()
        dist_dir = repo_root / "dist" / "security"
        runtime_dir = repo_root / ".runtime" / "security"
        cache_dir = runtime_dir / "pip-audit-cache"
        dist_dir.mkdir(parents=True, exist_ok=True)
        runtime_dir.mkdir(parents=True, exist_ok=True)
        cache_dir.mkdir(parents=True, exist_ok=True)

        direct_requirements = repo_root / "debian" / "hostmate-venv.requirements.txt"
        lock_requirements = repo_root / "debian" / "hostmate-venv.lock.txt"
        lock_pins_path = runtime_dir / f"hostmate-venv-lock-pins-{args.candidate}.txt"
        direct_output = dist_dir / f"pip-audit-runtime-{args.candidate}.json"
        lock_output = dist_dir / f"pip-audit-lock-pins-{args.candidate}.json"
        summary_output = dist_dir / f"dependency-audit-{args.candidate}.summary.json"

        pins = lock_pins_from_text(lock_requirements.read_text(encoding="utf-8"))
        lock_pins_path.write_text("\n".join(pins) + "\n", encoding="utf-8")

        direct_result = run_audit(
            build_audit_command(
                requirement_path=direct_requirements,
                output_path=direct_output,
                cache_dir=cache_dir,
            )
        )
        lock_result = run_audit(
            build_audit_command(
                requirement_path=lock_pins_path,
                output_path=lock_output,
                cache_dir=cache_dir,
                no_deps=True,
            )
        )
        summary = {
            "candidate": args.candidate,
            "direct_requirements": repo_relative_string(direct_requirements, repo_root),
            "lock_requirements": repo_relative_string(lock_requirements, repo_root),
            "normalized_lock_pins": repo_relative_string(lock_pins_path, repo_root),
            "direct_output": repo_relative_string(direct_output, repo_root),
            "lock_output": repo_relative_string(lock_output, repo_root),
            "direct_result": summarize_audit_result(direct_result, repo_root),
            "lock_result": summarize_audit_result(lock_result, repo_root),
        }
        summary_output.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"FAIL {exc}", flush=True)
        return 1

    print(summary_output)
    return 0 if direct_result["returncode"] == 0 and lock_result["returncode"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
