from pathlib import Path

from osint_framework.catalog import modules
from osint_framework.integrations.subfinder import GauModule, SubfinderModule


def env_example_entries(path: Path) -> set[str]:
    """Names listed as KEY= entries in the given .env.example file."""
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        name = entry.split("=", 1)[0].strip()
        if name:
            names.add(name)
    return names


def test_env_example_covers_every_module_environment_key():
    required = set()
    for module in modules().values():
        required.update(module.spec.key_env)
    required.update({SubfinderModule.hash_env, GauModule.hash_env})

    repo_root = Path(__file__).resolve().parents[1]
    listed = env_example_entries(repo_root / ".env.example")

    missing = sorted(required - listed)
    assert not missing, f".env.example is missing module environment keys: {', '.join(missing)}"
