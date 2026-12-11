"""Install the checksum-verified portable Windows runtime inside this project; no case access."""

import hashlib
import json
import os
import shutil
import subprocess
import time
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".local-runtime"
VERSION = "0.34.4"
SHA256 = "535193f38f3344e5b08f5d1c171c31ce11aa17f0124ff69ae26d8ec7fe06fa62"
MODEL = "qwen3:4b"


def main():
    if os.name != "nt":
        raise SystemExit("This installer targets Windows; use the documented local Ollama setup on other systems.")
    if shutil.disk_usage(ROOT).free < 9_000_000_000:
        raise SystemExit("At least 9 GB free space is required for runtime, archive and model.")
    RUNTIME.mkdir(exist_ok=True)
    archive = RUNTIME / "ollama-windows-amd64.zip"
    destination = RUNTIME / ("ollama-" + VERSION)
    executable = destination / "ollama.exe"
    if not executable.exists():
        if not archive.exists():
            url = f"https://github.com/ollama/ollama/releases/download/v{VERSION}/ollama-windows-amd64.zip"
            print("Downloading official portable Ollama " + VERSION, flush=True)
            digest, size = hashlib.sha256(), 0
            with httpx.stream("GET", url, follow_redirects=True, timeout=60, trust_env=False) as response, archive.open("xb") as stream:
                response.raise_for_status()
                for data in response.iter_bytes(1024 * 1024):
                    size += len(data)
                    if size > 1_500_000_000:
                        raise ValueError("Runtime exceeds expected size")
                    stream.write(data)
                    digest.update(data)
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != SHA256:
                raise ValueError("Runtime checksum mismatch; no downloaded code executed")
        destination.mkdir(exist_ok=True)
        with zipfile.ZipFile(archive) as zipped:
            for info in zipped.infolist():
                target = (destination / info.filename).resolve()
                if not target.is_relative_to(destination.resolve()) or "\\" in info.filename or ":" in info.filename:
                    raise ValueError("Unsafe runtime archive path")
            zipped.extractall(destination)
    env = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}}
    env.update(OLLAMA_HOST="127.0.0.1:11434", OLLAMA_NO_CLOUD="1", OLLAMA_MODELS=str(RUNTIME / "models"),
               OLLAMA_CONTEXT_LENGTH="8192", OLLAMA_NUM_PARALLEL="1")
    with httpx.Client(trust_env=False, timeout=2) as client:
        try:
            client.get("http://127.0.0.1:11434/api/version").raise_for_status()
        except httpx.HTTPError:
            log = (RUNTIME / "ollama.log").open("ab")
            process = subprocess.Popen([str(executable), "serve"], env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, creationflags=0x08000000)
            log.close()
            (RUNTIME / "server.pid").write_text(str(process.pid), encoding="ascii")
            for _ in range(30):
                time.sleep(1)
                try:
                    client.get("http://127.0.0.1:11434/api/version").raise_for_status()
                    break
                except httpx.HTTPError:
                    continue
            else:
                raise ValueError("Local model server did not start; inspect .local-runtime/ollama.log")
        else:
            raise ValueError("An existing Ollama server is running. Use it only after verifying local-only configuration; this installer will not replace it.")
    print("Pulling local model " + MODEL + "; no case evidence is involved", flush=True)
    with httpx.stream("POST", "http://127.0.0.1:11434/api/pull", json={"model": MODEL, "stream": True}, timeout=180, trust_env=False) as response:
        response.raise_for_status()
        last = ""
        for line in response.iter_lines():
            if not line:
                continue
            item = json.loads(line)
            if item.get("error"):
                raise ValueError("Model download failed: " + str(item["error"])[:200])
            status = item.get("status", "")
            if status != last:
                print(status, flush=True)
                last = status
    config = {"backend": "ollama", "endpoint": "http://127.0.0.1:11434", "model": MODEL, "cloud_allowed": False,
              "runtime_version": VERSION, "runtime_sha256": SHA256, "local_only_environment": True}
    (RUNTIME / "assistant.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    print("Local-only assistant installed; synthetic accuracy validation remains required.", flush=True)


if __name__ == "__main__":
    main()
