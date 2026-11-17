#!/usr/bin/env python3
"""Small HTTP runner embedded in the pinned Suricata/Zeek containers.

The backend never receives a Docker socket and never builds shell strings.  It
sends a task id + allowed sample filename, and this process executes a fixed
argument-vector command inside a shared /data volume.

Endpoints
---------
GET  /health : engine, version, rules availability
POST /run    : {"task_id": "...", "input_file": "sample.pcap"}
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE = os.environ.get("ENGINE", "suricata")
INPUT_ROOT = Path(os.environ.get("INPUT_ROOT", "/data/test_samples")).resolve()
OUTPUT_ROOT = Path(os.environ.get("OUTPUT_ROOT", f"/data/raw/{ENGINE}")).resolve()
RULES_PATH = Path(os.environ.get("RULES_PATH", "/opt/engine/rules/local.rules"))
ZEEK_SCRIPT = Path(os.environ.get("ZEEK_SCRIPT", "/opt/engine/zeek/json.zeek"))
RUN_TIMEOUT = int(os.environ.get("RUN_TIMEOUT", "300"))
TASK_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def engine_version() -> str:
    try:
        if ENGINE == "suricata":
            result = subprocess.run(["suricata", "-V"], capture_output=True, text=True, timeout=10)
            match = re.search(r"(\d+\.\d+\.\d+)", result.stdout)
            return match.group(1) if match else "unknown"
        result = subprocess.run(["zeek", "--version"], capture_output=True, text=True, timeout=10)
        match = re.search(r"(\d+\.\d+\.\d+)", result.stdout)
        return match.group(1) if match else "unknown"
    except Exception:
        return "unknown"


def rules_available() -> bool:
    if ENGINE == "zeek":
        return ZEEK_SCRIPT.is_file()
    return RULES_PATH.is_file()


def resolve_input(name: str) -> Path:
    if not name or Path(name).name != name:
        raise ValueError("input_file must be a plain filename")
    if not name.lower().endswith((".pcap", ".pcapng")):
        raise ValueError("input_file must end with .pcap or .pcapng")
    candidate = (INPUT_ROOT / name).resolve()
    if candidate.parent != INPUT_ROOT:
        raise ValueError("input path escapes the sample directory")
    if not candidate.is_file():
        raise FileNotFoundError(f"sample not found: {name}")
    return candidate


def run_task(payload: dict) -> dict:
    task_id = str(payload.get("task_id", ""))
    if not TASK_RE.match(task_id):
        raise ValueError("invalid task_id")
    input_file = str(payload.get("input_file", ""))
    input_path = resolve_input(input_file)

    output_dir = (OUTPUT_ROOT / task_id).resolve()
    if output_dir.parent != OUTPUT_ROOT:
        raise ValueError("output path escapes the engine output directory")
    if output_dir.exists():
        raise FileExistsError("task output directory already exists")
    output_dir.mkdir(parents=True)

    started = time.time()
    if ENGINE == "suricata":
        if not RULES_PATH.is_file():
            raise FileNotFoundError(f"rules file not found: {RULES_PATH}")
        command = [
            "suricata",
            "-r",
            str(input_path),
            "-c",
            "/etc/suricata/suricata.yaml",
            "-S",
            str(RULES_PATH),
            "-l",
            str(output_dir),
            "--runmode",
            "single",
            "-k",
            "none",
        ]
        cwd = None
    elif ENGINE == "zeek":
        if not ZEEK_SCRIPT.is_file():
            raise FileNotFoundError(f"zeek script not found: {ZEEK_SCRIPT}")
        command = ["zeek", "-r", str(input_path), str(ZEEK_SCRIPT)]
        cwd = str(output_dir)
    else:
        raise ValueError(f"unsupported ENGINE: {ENGINE}")

    result = subprocess.run(
        command,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=RUN_TIMEOUT,
        check=False,
    )
    duration = round(time.time() - started, 3)
    (output_dir / "runner.stdout.log").write_text(result.stdout or "", encoding="utf-8")
    (output_dir / "runner.stderr.log").write_text(result.stderr or "", encoding="utf-8")
    (output_dir / "runner.command.json").write_text(
        json.dumps(
            {
                "engine": ENGINE,
                "command": command,
                "cwd": cwd,
                "input": input_file,
                "task_id": task_id,
                "returncode": result.returncode,
                "duration_seconds": duration,
                "version": engine_version(),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    files = []
    for path in sorted(output_dir.iterdir()):
        if path.is_file():
            files.append({"name": path.name, "size": path.stat().st_size})

    return {
        "status": "succeeded" if result.returncode == 0 else "failed",
        "engine": ENGINE,
        "task_id": task_id,
        "returncode": result.returncode,
        "duration_seconds": duration,
        "version": engine_version(),
        "input_file": input_file,
        "output_dir": str(output_dir),
        "files": files,
        "stdout_tail": (result.stdout or "")[-4000:],
        "stderr_tail": (result.stderr or "")[-4000:],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "phase2-engine-runner/1.0"

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(
                200,
                {
                    "status": "up" if rules_available() else "degraded",
                    "engine": ENGINE,
                    "version": engine_version(),
                    "rules_loaded": rules_available(),
                    "rules_path": str(RULES_PATH if ENGINE == "suricata" else ZEEK_SCRIPT),
                },
            )
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/run":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_000_000:
                raise ValueError("invalid request body size")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
            result = run_task(payload)
            self._send(200 if result["status"] == "succeeded" else 500, result)
        except FileExistsError as exc:
            self._send(409, {"error": str(exc)})
        except FileNotFoundError as exc:
            self._send(404, {"error": str(exc)})
        except subprocess.TimeoutExpired:
            self._send(504, {"error": "engine execution timed out"})
        except Exception as exc:  # noqa: BLE001 - report controlled error
            self._send(400, {"error": str(exc)})

    def log_message(self, fmt: str, *args) -> None:
        print(f"[runner] {fmt % args}", flush=True)


if __name__ == "__main__":
    print(f"[runner] engine={ENGINE} input={INPUT_ROOT} output={OUTPUT_ROOT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
