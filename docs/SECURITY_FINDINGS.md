# Security Findings

This document records security findings identified during a systematic review of the
`agent-plugins` repository. Findings are grouped by severity and include file paths,
line numbers, descriptions, and remediation guidance.

---

## Summary

| ID  | Severity | File                                                                                 | Status   | Description                                        |
| --- | -------- | ------------------------------------------------------------------------------------ | -------- | -------------------------------------------------- |
| S-1 | Medium   | `plugins/databases-on-aws/scripts/psql-connect.sh`                                   | Fixed    | Dollar-quoted string bypass in SQL injection guard |
| S-2 | Low      | `plugins/databases-on-aws/scripts/create-cluster.sh`                                 | Fixed    | Missing `chmod 600` on temp file                   |
| S-3 | Medium   | `.github/workflows/build-codebuild.yml`                                              | Fixed    | Unpinned `curl \| sh` installer for mise           |
| S-4 | Low      | `.github/workflows/security-scanners.yml`                                            | Known    | Hardcoded local SonarQube credentials in CI        |
| S-5 | Info     | `plugins/sagemaker-ai/skills/hyperpod-issue-report/scripts/hyperpod_issue_report.py` | Accepted | Broad `# nosec` suppressions covering `/tmp` paths |

---

## Fixed Findings

### S-1 — Dollar-Quoted String Bypass in SQL Injection Guard (Medium)

**File:** `plugins/databases-on-aws/scripts/psql-connect.sh`
**Lines:** 136–153 (before fix)

**Description:**
The `--command` flag accepted SQL commands and applied a defense-in-depth input
sanitization check. The check stripped single-quoted string literals with
`sed "s/'[^']*'//g"` and then looked for semicolons and comment sequences in the
remainder. However, the check did not handle PostgreSQL dollar-quoted strings such as
`$$; DROP TABLE users; --$$`. Because dollar-quoted text was not stripped, an attacker
could hide a second SQL statement inside a dollar-quoted block and bypass both the
semicolon check and the comment check:

```
--command "SELECT 1; $$DROP TABLE users;$$"
# After sed: "SELECT 1; $$DROP TABLE users;$$"  ← semicolon still visible, blocked
# But a single-statement form:
--command "SELECT $$; DROP TABLE users --$$"    ← no bare semicolon, passes checks
```

The script already documented this limitation ("dollar-quoted strings ($$...$$

)") but
did not reject such input.

**Fix applied:** Added an early check that rejects any command containing `$$`:

```bash
if echo "$COMMAND" | grep -q '\$\$'; then
  echo "Error: Dollar-quoted strings (\$\$) are not allowed in commands." >&2
  exit 1
fi
```

The limitation comment was updated to remove the unmitigated dollar-quoting item.

**Residual risk:** Low. Escaped quotes (`\'` or `''`) remain unhandled. The comment
still notes this. Callers using the MCP tools (recommended path) are not affected.

---

### S-2 — Missing `chmod 600` on Temp File (Low)

**File:** `plugins/databases-on-aws/scripts/create-cluster.sh`
**Lines:** 99–101 (before fix)

**Description:**
`mktemp` creates a file with permissions controlled by the process umask. On systems
with a permissive umask (e.g., `umask 022`), the resulting file is world-readable
(mode 644). The script writes the raw AWS CLI JSON response (containing the cluster
identifier, ARN, and endpoint) to this file, then extracts fields with `jq`. If
world-readable, the response is briefly visible to any local user between creation and
the `trap`-based cleanup on exit.

**Fix applied:** Added `chmod 600 "$TEMP_FILE"` immediately after `mktemp`, before any
data is written:

```bash
TEMP_FILE=$(mktemp)
chmod 600 "$TEMP_FILE"
trap 'rm -f "$TEMP_FILE"' EXIT
```

This matches the pattern already used in
`plugins/sagemaker-ai/skills/hyperpod-ssm/scripts/ssm-exec.sh`.

**Residual risk:** Negligible. The window between `mktemp` and `chmod` is one
instruction; exploitation would require a race condition on a shared host.

---

### S-3 — Unpinned `curl | sh` Installer (Medium)

**File:** `.github/workflows/build-codebuild.yml`
**Line:** 70 (before fix)

**Description:**
The CodeBuild buildspec embedded in the workflow installed mise with:

```
curl https://mise.run | sh
```

This pattern pipes a remotely fetched shell script directly to `sh` with no version
pin, TLS enforcement flags, or checksum verification. A supply-chain compromise of the
`mise.run` CDN, a DNS hijack, or a MITM attack could serve a malicious installer that
executes arbitrary code inside the CodeBuild environment with full AWS IAM permissions.

**Fix applied:** The installer now pins the mise version to match `mise.toml`'s
`min_version`, enforces TLS 1.2, and uses `--proto '=https'` to prevent protocol
downgrade:

```
curl --proto '=https' --tlsv1.2 -fsSL https://mise.run | MISE_VERSION=v2026.2.4 sh
```

**Residual risk:** Medium. The script body at `mise.run` is still executed without
checksum verification. A fully hardened solution would download the binary directly
from GitHub Releases, verify the SHA256 checksum, and install the binary manually.
However, that approach significantly increases buildspec complexity. The version pin
and TLS enforcement substantially reduce the practical risk for this use case.

---

## Known / Accepted Findings

### S-4 — Hardcoded Local SonarQube Credentials in CI (Low / Known)

**File:** `.github/workflows/security-scanners.yml`
**Line:** ~238

**Description:**
A curl command in the security-scanners workflow uses `admin:PLACEHOLDER` credentials
to connect to a local SonarQube instance started in the same CI job for SAST
reporting. These are the SonarQube default credentials for an ephemeral, local-only
container and carry no real-world access.

**Status:** These credentials are in the gitleaks baseline (`.gitleaks-baseline.json`)
as a known false positive. No fix needed — the pattern is intentional and safe.

---

### S-5 — Broad `# nosec` Suppressions in HyperPod Issue Report Script (Info / Accepted)

**File:** `plugins/sagemaker-ai/skills/hyperpod-issue-report/scripts/hyperpod_issue_report.py`
**Lines:** 384–434, 670, 1239–1338

**Description:**
The script suppresses Bandit findings B108 (probable insecure usage of temp file /
directory), B110 (try/except/pass detected), B603 (subprocess call with non-constant
args), and B607 (starting a process with a partial path). There are 42 suppressed
checks total. A blanket `# nosec` on individual lines without an issue ID may mask
future regressions if the code around those lines changes.

**Bandit warnings during scan:**

```text
nosec encountered (B108), but no failed test on file ...hyperpod_issue_report.py:384
...
nosec encountered (B603), but no failed test on file ...hyperpod_issue_report.py:1239
```

These warnings appear because the code no longer triggers the rule (benign), but the
suppression annotation remains. Bandit's `--no-warn-nosec-fail` flag can be used to
silence these if they are noise in CI.

**Status:** Accepted. The suppressions are reviewable and the subprocess calls
reference trusted literal command names (e.g., `kubectl`, `nvidia-smi`). The `/tmp`
paths are intentional for diagnostic report assembly. No code change required.

---

## Security Tooling Coverage

| Tool     | What It Catches                                         | Gap                                     |
| -------- | ------------------------------------------------------- | --------------------------------------- |
| Bandit   | Python SAST (injection, crypto, temp files, subprocess) | Skips files with syntax errors          |
| Semgrep  | Multi-language SAST, secrets, misconfigurations         | Pro rules excluded (Apex, Elixir)       |
| Gitleaks | Secrets in git history                                  | Requires baseline for intentional creds |
| Checkov  | IaC misconfigurations (GH Actions, YAML)                | Does not scan embedded buildspec YAML   |
| Grype    | Known CVEs in dependencies                              | No Python/Node lockfiles to scan        |
| CodeQL   | Semantic code analysis (GH Actions)                     | Scheduled, not on every PR              |

**Note:** Five Python files were skipped by Bandit due to syntax errors (f-string or
walrus-operator syntax not supported by Python 3.13 AST parser). These files are in
`plugins/sagemaker-ai/skills/model-deployment/scripts/` and
`plugins/sagemaker-ai/skills/model-evaluation/scripts/`. They should be validated
separately or the Bandit environment upgraded.
