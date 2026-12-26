# Shell completion

Completion is optional. It only fills in command and option names while you type; it does not change authorization, network, or state behavior.

The CLI is built with Typer, which exposes two flags for the supported shells: bash, zsh, fish, and PowerShell.

## Inspect the completion script

`osint --show-completion` prints the completion script for the shell you are running. Use it to copy the script into your own shell configuration, or to customize the installation:

```powershell
osint --show-completion
```

The script is printed to stdout; nothing is written or executed.

## Install completion

`osint --install-completion` installs completion for the current shell:

```powershell
osint --install-completion
```

Restart the shell afterwards (or open a new terminal) so the new shell picks it up. Typer reports the same: "Completion will take effect once you restart the terminal".

## Notes

- Completion fills in command and option names only. It never answers prompts, fills values, or marks a run as authorized: `--purpose` and `--authorized` behave exactly the same with or without completion.
- The flags work for the shells Typer supports: bash, zsh, fish, and PowerShell (`powershell` or `pwsh`).
- To remove completion, undo the lines the installer added to your shell configuration file.

Related: [Quickstart](quickstart.md), [Configuration](configuration.md)
