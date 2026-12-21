# Configuration

Settings are read from the process environment. [`.env.example`](../.env.example) is a template listing the variable names; it is not automatically loaded, so export the values in your shell or deployment platform. Never commit real values: variables marked **secret** must stay out of files and version control.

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

Run `osint sources` to see which sources are enabled with the keys present.

## Workspace, state, and storage

| Variable | Purpose |
| --- | --- |
| `OSINT_VAULT_PASSPHRASE` | Optional encrypted-workspace unlock (**secret**; do not save it in a file) |
| `OSINT_STATE` | Local state directory (`.osint-state/` by default; also settable with `--state`) |
| `OSINT_DATABASE_URL` | Optional shared team database; empty keeps local SQLite, with no automatic migration (**secret** if it embeds credentials) |
| `OSINT_DATABASE_SCHEMA` | Database schema name (template default `osint`) |

## Team, OIDC, and access control

| Variable | Purpose |
| --- | --- |
| `OSINT_TEAM_TOKEN` | Shared team access token (**secret**) |
| `OSINT_TRUSTED_HOSTS` | Comma-separated trusted hostnames |
| `OSINT_ALLOWED_SOURCES` | Comma-separated allowlist of source names |
| `OSINT_OIDC_ISSUER`, `OSINT_OIDC_AUDIENCE`, `OSINT_OIDC_JWKS_URL` | Externally issued API access tokens; roles must be provisioned locally |
| `OSINT_OIDC_REQUIRED_ACR` | Comma-separated provider-documented MFA authentication context values, if required |

## Signing, executables, and deployment

| Variable | Purpose |
| --- | --- |
| `OSINT_SIGNING_PASSPHRASE` | Signing passphrase (**secret**; leave blank in files, supply transiently or use the masked CLI prompt) |
| `OSINT_SUBFINDER_SHA256` | SHA-256 of the reviewed subfinder executable |
| `OSINT_GAU_SHA256` | SHA-256 of the reviewed gau executable; optional manual runner |
| `OSINT_ACCEPTANCE_TOKEN` | Deployment-check token (**secret**; supply transiently, never save real tokens in files) |
| `OSINT_PLUGIN_LOCK` | Plugin lock file setting |

## OpenCTI transfer (explicit only)

Use a dedicated connector environment/account for these:

| Variable | Purpose |
| --- | --- |
| `OPENCTI_URL` | OpenCTI endpoint |
| `OPENCTI_TOKEN` | OpenCTI token (**secret**) |
| `OPENCTI_CONNECTOR_ID` | Connector identifier |
