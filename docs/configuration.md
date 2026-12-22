# Configuration

Settings are read directly from the process environment. [`.env.example`](../.env.example) is a template listing the variable names; it is not automatically loaded, so export the values in your shell or deployment platform. Never commit real values: variables marked **secret** must stay out of files and version control.

There is no configuration-file search path or precedence chain. Each component reads the environment variables named below when it runs. In particular, the container ASGI entry point (`osint_framework.server:application`) reads `OSINT_STATE`, `OSINT_TRUSTED_HOSTS`, and `OSINT_ALLOWED_SOURCES`; `osint team serve` uses its own CLI options and defaults instead. CLI commands select local state with `--state` (default `.osint-state/`) and report output with `--out` (default `reports/` for `osint run`).

## Provider keys (all optional, all secret)

| Variable | Provider |
| --- | --- |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` | Twilio |
| `HIBP_API_KEY` | Have I Been Pwned |
| `HUNTER_API_KEY` | Hunter |
| `VIRUSTOTAL_API_KEY` | VirusTotal |
| `SHODAN_API_KEY` | Shodan |
| `BRAVE_SEARCH_API_KEY` | Brave Search |
| `URLSCAN_API_KEY` | urlscan.io |
| `CERTSPOTTER_API_KEY` | Cert Spotter |
| `OTX_API_KEY` | AlienVault OTX |
| `ABUSECH_AUTH_KEY` | abuse.ch |

Run `osint sources` to list implemented sources, whether each is default or opt-in, and the environment variables it requires. It does not check whether credentials are set or contact any provider. Run `osint doctor` to inspect local setup and installed capabilities without provider requests.

## Workspace, state, and storage

| Variable | Purpose |
| --- | --- |
| `OSINT_VAULT_PASSPHRASE` | Optional passphrase to unlock an encrypted workspace (**secret**; do not save it in a file) |
| `OSINT_STATE` | State directory for the container ASGI entry point (`osint_framework.server:application`); defaults to `/data/state` there. CLI commands use `--state` (default `.osint-state/`). |
| `OSINT_DATABASE_URL` | Optional shared PostgreSQL team database URL; empty keeps local SQLite, with no automatic SQLite-to-PostgreSQL migration (**secret** if it embeds credentials) |
| `OSINT_DATABASE_SCHEMA` | PostgreSQL schema name (default `osint`; lowercase identifier) |

## Team, OIDC, and access control

| Variable | Purpose |
| --- | --- |
| `OSINT_TEAM_TOKEN` | Client-side convention used by the example client in the [team API guide](free-and-team-v04.md#optional-team-api) to hold a bearer token (**secret**); it is not read by the server. Server tokens are issued per user with `osint team user-add` or `osint team user-rotate` and stored hashed. |
| `OSINT_TRUSTED_HOSTS` | Comma-separated exact trusted hostnames for the container ASGI entry point; defaults to `localhost,127.0.0.1`. Empty entries and wildcards are rejected. |
| `OSINT_ALLOWED_SOURCES` | Comma-separated source allowlist for the container ASGI entry point; defaults to `phone_local,dns,email_dns,rdap,crtsh,ripe,internetdb,commoncrawl`. Unknown source names fail startup. |
| `OSINT_OIDC_ISSUER`, `OSINT_OIDC_AUDIENCE`, `OSINT_OIDC_JWKS_URL` | Externally issued RS256/ES256 API access tokens; all three are required together when any is set, and roles must be bound to a locally provisioned active user |
| `OSINT_OIDC_REQUIRED_ACR` | Comma-separated provider-documented MFA authentication context values; when set, tokens must carry a matching `acr` claim |

## Signing, executables, and deployment checks

| Variable | Purpose |
| --- | --- |
| `OSINT_SIGNING_PASSPHRASE` | Signing key passphrase (**secret**); if unset, signing commands prompt with masked input. Leave blank in files. |
| `OSINT_SUBFINDER_SHA256` | 64-character SHA-256 digest of the reviewed `subfinder` executable |
| `OSINT_GAU_SHA256` | 64-character SHA-256 digest of the reviewed `gau` executable; optional manual runner |
| `OSINT_ACCEPTANCE_TOKEN` | Existing service token used only by `deployment-check` and `deployment-load-check` (**secret**; supply transiently, never save real tokens in files) |
| `OSINT_PLUGIN_LOCK` | Path to the reviewed plugin-inventory JSON created with `osint approve-plugin`; required before any plugin loads. Approval covers that distribution, not its dependencies. |

## OpenCTI transfer (explicit only)

Use a dedicated connector environment/account for these:

| Variable | Purpose |
| --- | --- |
| `OPENCTI_URL` | Trusted HTTPS OpenCTI endpoint |
| `OPENCTI_TOKEN` | OpenCTI connector token (**secret**) |
| `OPENCTI_CONNECTOR_ID` | Stable UUID for the OpenCTI connector; required with the URL and token for `osint opencti-send` |

## Testing only

These variables affect opt-in tests and are not read by normal CLI or server operation. Leave them unset to skip the corresponding tests.

| Variable | Purpose |
| --- | --- |
| `OSINT_TEST_BROWSER` | Set to `1` to run the real Chromium rendering test (requires Playwright and Chromium) |
| `OSINT_TEST_POSTGRES_URL` | PostgreSQL URL for the opt-in shared-database integration test; the test creates and removes a unique schema (**secret** if it embeds credentials) |
