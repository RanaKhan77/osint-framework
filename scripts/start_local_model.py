"""Start the already-installed local-only assistant. Never download a model or read a case."""

import json
import os
import subprocess
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def start(root=ROOT):
    runtime = Path(root) / ".local-runtime"
    config = json.loads((runtime / "assistant.json").read_text(encoding="utf-8"))
    if (config.get("runtime_version") != "0.34.4" or config.get("cloud_allowed") is not False
            or config.get("endpoint") != "http://127.0.0.1:11434" or config.get("model") != "qwen3:4b"):
        raise ValueError("Local assistant configuration differs from the reviewed workstation setup")
    executable = runtime / "ollama-0.34.4" / "ollama.exe"
    if not executable.is_file():
        raise ValueError("Install the local assistant with scripts/setup_local_model.py first")
    started = False
    with httpx.Client(base_url=config["endpoint"], trust_env=False, follow_redirects=False, timeout=5) as client:
        try:
            client.get("/api/version").raise_for_status()
        except httpx.ConnectError:
            env = {k: v for k, v in os.environ.items() if k.upper() in {
                "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}}
            env.update(OLLAMA_HOST="127.0.0.1:11434", OLLAMA_NO_CLOUD="1",
                       OLLAMA_MODELS=str(runtime / "models"), OLLAMA_CONTEXT_LENGTH="8192", OLLAMA_NUM_PARALLEL="1")
            with (runtime / "ollama.log").open("ab") as log:
                process = subprocess.Popen([str(executable), "serve"], env=env, stdin=subprocess.DEVNULL,
                    stdout=log, stderr=log, **({"creationflags": 0x08000000} if os.name == "nt" else {}))
            (runtime / "server.pid").write_text(str(process.pid), encoding="ascii")
            started = True
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise ValueError("Assistant server stopped; inspect .local-runtime/ollama.log")
                try:
                    client.get("/api/version").raise_for_status()
                    break
                except (httpx.ConnectError, httpx.TimeoutException):
                    time.sleep(1)
            else:
                raise ValueError("Assistant startup timed out; inspect .local-runtime/ollama.log")
        response = client.post("/api/show", json={"model": config["model"]})
        response.raise_for_status()
        info = response.json()
        if (info.get("remote_model") or info.get("remote_host") or info.get("details", {}).get("format") != "gguf"
                or not info.get("model_info")):
            raise ValueError("The configured model is not a locally stored GGUF model")
    return {"ready": True, "started": started, "model": config["model"], "evidence_sent": False,
            "note": "Server started with cloud disabled." if started else
                    "Existing loopback server reused; its startup environment was not reconfigured. Each analysis also rejects remote model aliases."}


if __name__ == "__main__":
    try:
        print(json.dumps(start(), indent=2))
    except (OSError, ValueError, httpx.HTTPError):
        raise SystemExit("Assistant could not start. Check .local-runtime/assistant.json, the installed runtime/model, and .local-runtime/ollama.log.") from None
