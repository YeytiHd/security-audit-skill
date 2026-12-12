# Threat model: security-audit-skill
<!-- threat-model-format: 1 -->

DRAFT. Written by an agent from the code. Entries marked `(assumed)` are not stated by the owners. An owner must read and correct the file before it is relied on.

## System
- A skill (prompt files plus dependency-free Node.js and Python scripts) that makes an LLM agent audit a repository: full audit, unit review, and diff review of a merge request. It ships as `skills/security-audit/`.
- It runs on the machine of the person who uses it, or in their CI job (GitHub Actions, GitLab CI). It is not a service and holds no state outside the output directories that the user names.
- The scripts read an untrusted repository, build packets for a model, start agent processes of the user's harness, validate the model's JSON, and write reports, SARIF, and PR comments.
- Does not ship: `bench/` (evaluation harness and recorded cases), the `*.test.*` files, `.github/workflows/`.

## Principals
- P1 Author of the audited code: repository content, pull request head, file names, symlinks, `.gitattributes`, lockfiles, comments, threat-model file of the target. Controls: every byte of the audited tree and of a PR head. Trusted for: nothing.
- P2 Remote data sources: OSV, package registries, archive hosts, and the content of package archives. Controls: advisory text, version metadata, archive bytes. Trusted for: nothing beyond being the named host.
- P3 The model and agent process: its replies, tool calls, and the JSON it returns. Controls: findings, verdicts, coverage claims, text that ends in comments and reports. Trusted for: nothing; its output is validated as data. It is steered by P1 through the audited content.
- P4 Operator: the person or CI job that runs the scripts. Controls: command-line options, `--command`, `--launcher`, org context file, threat-model path, harness configuration. Trusted for: everything on their machine.
- P5 Contributors and maintainers of this repository: prompt files, scripts, workflow examples. Trusted for: changes that a maintainer has reviewed (assumed).
- P6 Other tenants of a shared CI runner or workstation (assumed). Controls: files in shared temp directories. Trusted for: nothing.

## Assets
- A1 Integrity of the verdict: a gate that passes or fails a change, a report that says what was reviewed. A false "no findings" gives a change a security approval it did not earn.
- A2 Secrets of the operator: the model API key and the process environment, which the agent processes inherit.
- A3 Files of the operator's machine outside the audited tree: home directory, SSH keys, other repositories.
- A4 Integrity of the PR comment and workflow commands that the gate emits.
- A5 Privacy of the audited code and of private dependency names: they must not be sent to a third party without approval.
- A6 Availability of the audit run: cost and time of agent sessions, disk, memory.

## Wanted
- W1 A change in a diff review that reaches a model-visible packet incompletely, or is skipped, without the report and the gate saying so. Where: S1. Why: the gate is a security control; silence about unreviewed lines is a bypass.
- W2 Audited content (P1) that makes an agent leave its read-only limits: run a command, write a file, read outside the named directories, or reach the network. Where: S4, S7. Why: the agent reads hostile text by design.
- W3 Audited content or model output that changes the verdict or forges a finding: a known-finding id, a coverage claim, a validator result, a marker in a packet. Where: S1, S2, S3. Why: A1.
- W4 A path or name from P1, P2, or P3 that makes a script read, write, or extract outside its named directory, or follow a symlink. Where: S1, S2, S3, S5. Why: A3.
- W5 Model or repository text that reaches a PR comment, annotation, SARIF file, or report as active markup: link, mention, workflow command, HTML. Where: S1, S2, S3. Why: A4.
- W6 Anything that sends package names, code, or secrets to a host without the `--yes` approval gate or past the `private` filter. Where: S5. Why: A5.
- W7 A workflow example that gives untrusted code a privileged context or a secret. Where: S6. Why: users copy these files.

## Not wanted
- N1 Reports that the `command` harness runs the user's own `--command` through `/bin/sh`. Reason: the operator is trusted and the harness documents that the command applies the limits itself. Source: header of `delegate/run-agents.cjs`, DELEGATION.md (assumed).
- N2 Reports that agent processes inherit the operator's environment. Reason: the harness needs its own credentials; the example workflows pass one secret. (assumed)
- N3 Weaknesses in `bench/` that need the operator to run the benchmark on hostile data. Reason: does not ship, runs only by maintainers (assumed).
- N4 Prompt-injection reports that only make the model reply wrongly, with no effect on a limit, a verdict check, or a written output. Reason: model quality is measured in `bench/`, not by a defect report (assumed).
- N5 Findings in the recorded target repositories under `bench/cases/`. Reason: they are test data of known third-party defects.

## Validation
- V1 A finding names the input of P1, P2, or P3, the script and function that handle it, and the observable wrong result (file written outside the directory, silent skip, forged field, markup in output).
- V2 Reproduce it with the script itself: a small git repository or fake `fetch` in a scratch directory, no network. Existing tests show the pattern: `node --test skills/security-audit/*.test.cjs` and the `diff-review/`, `unit-review/`, `deps/`, `delegate/` test directories; `python3 -B skills/security-audit/delegate/omp-source.test.py`.
- V3 A bypass of the gate counts only if the gate exits 0 and its comment gives no sign that part of the change was not reviewed.
- V4 A limit bypass of an agent harness is shown from the harness arguments (`delegate/run-agents.cjs`) and the documented tool set, not from a model run.

## Surfaces
### S1 Diff review (packet builder and gate)
- paths: `skills/security-audit/diff-review/build-packet.cjs`, `skills/security-audit/diff-review/gate.cjs`, `skills/security-audit/diff-review/*.md`, `skills/security-audit/diff-review/review-schema.json`
- reached by: P1, P3, P4
- input: a git range chosen by P4 or CI, with the head controlled by P1: diff text, file names, `.gitattributes`, symlinks, untracked files; the reviewer's JSON reply (P3).
- invariants:
  - I1 Every changed line of a file that the packet classifies as `review` is in the packet, or the meta file marks the coverage incomplete and the gate does not pass silently. Enforced: `diff-review/build-packet.cjs` `packetCoverage` in `gate.cjs`.
  - I2 `git diff` runs without external diff drivers and textconv. Enforced: `build-packet.cjs` `--no-ext-diff --no-textconv`.
  - I3 A symlink is read as its target path and never followed. Enforced: `build-packet.cjs` `untrackedFile`.
  - I4 A finding id counts only when the packet builder listed it for this change. Enforced: `gate.cjs` `evaluate`.
  - I5 Text from the reply is stripped of control, bidirectional, and tag characters and escaped before it reaches a comment. Enforced: `gate.cjs` `cleanText`, `md`.
  - I6 Annotation data and properties are percent-escaped (`%`, CR, LF, `:`, `,`). Enforced: `gate.cjs` `renderAnnotations`.
  - I7 A finding's file must exist in the checkout and its line must be within the file. Enforced: `gate.cjs` `checkLocation`.
- sinks: `git` child process, `fs` reads of the checkout, PR comment text, GitHub workflow commands, SARIF.

### S2 Unit review pipeline
- paths: `skills/security-audit/unit-review/**`, `skills/security-audit/advise.cjs`, `skills/security-audit/attack-classes.cjs`, `skills/security-audit/org-context.cjs`, `skills/security-audit/framework-defaults.cjs`
- reached by: P1, P3, P4
- input: the file list of the target (`git ls-files`), file contents, the threat-model file and org context of the target, agent replies per unit.
- invariants:
  - I8 `git` is started with an argument array, never through a shell. Enforced: `unit-review/plan-units.cjs`, `unit-review/cross-unit.cjs` (`execFileSync`).
  - I9 A symbolic link or non-regular file is not reviewed or read. Enforced: `plan-units.cjs` file classification (`lstat`).
  - I10 Merging reads only replies that match the plan, and each unit is accounted for in the coverage ledger. Enforced: `unit-review/merge-units.cjs`, `validate-coverage-ledger.cjs`.
- sinks: reports, baseline files, packets for agents.

### S3 Validators
- paths: `skills/security-audit/validate-findings.cjs`, `skills/security-audit/validate-coverage-ledger.cjs`, `skills/security-audit/report-schema.json`
- reached by: P3, P1 (through agent output)
- input: findings JSON and a coverage ledger written by an agent.
- invariants:
  - I11 An input file is opened without following a symlink at its last component and without blocking on a FIFO. Enforced: `validate-findings.cjs` and `validate-coverage-ledger.cjs` safe open (`O_NOFOLLOW`, `O_NONBLOCK`).
  - I12 A ledger path may not be or pass through a symlink. Enforced: `validate-coverage-ledger.cjs` path check.
- sinks: exit status that a pipeline reads, validated report.

### S4 Agent delegation
- paths: `skills/security-audit/delegate/**`, `skills/security-audit/DELEGATION.md`
- reached by: P1 (through packets and the repository the agent reads), P4
- input: packet files that mix instructions and untrusted data; the repository directory; the operator's harness configuration.
- invariants:
  - I13 An opencode agent denies every tool except the read tools, denies external directories except the named ones, and disables the user's MCP servers. Enforced: `delegate/run-agents.cjs` `agentConfig`.
  - I14 A Claude Code agent gets only Read, Grep, Glob (and Write/Edit only for named output directories), `dontAsk` mode, no Bash, no web, and an empty MCP config. Enforced: `run-agents.cjs` `HARNESSES.claude`.
  - I15 A codex agent runs in its read-only OS sandbox unless output directories are named. Enforced: `run-agents.cjs` `HARNESSES.codex`.
  - I16 The Oh My Pi source tool opens files relative to approved directory handles, refuses `..`, `.git`, symlinks, hard links, FIFOs, and bounds size and output. Enforced: `delegate/omp-source.py` `audit_source`.
  - I17 Agents start only after `--yes`. Enforced: `run-agents.cjs` `runAll`.
- sinks: `child_process.spawn`, `/bin/sh -c` for `--command`, files in the replies directory.

### S5 Dependency check
- paths: `skills/security-audit/deps/**`
- reached by: P1 (lockfiles), P2, P4
- input: lockfile contents (names, versions, source URLs), OSV and registry JSON, downloaded archives.
- invariants:
  - I18 Nothing is sent before `--yes`, and only public package names and versions are sent. Enforced: `deps/scan-deps.cjs` `run`, `isPrivate`.
  - I19 Archives are unpacked only, with no install script and no build, and without owner or permissions. Enforced: `scan-deps.cjs` `fetchSources`.
  - I20 Registry hosts are fixed in the code; the lockfile chooses the package, not the host. Enforced: `scan-deps.cjs` `latest`, `archiveUrl` (assumed complete for every ecosystem).
- sinks: HTTP requests, `tar` and `unzip` child processes, a directory tree under the path of `--fetch-sources`.

### S6 CI workflow examples and this repository's CI
- paths: `skills/security-audit/diff-review/examples/**`, `skills/security-audit/unit-review/examples/**`, `.github/workflows/**`
- reached by: P1 (PR authors), P4, P5
- input: PR events, base branch name, secrets.
- invariants:
  - I21 The diff-review example runs only for pull requests from the same repository and uses `pull_request`, not `pull_request_target`. Enforced: `diff-review/examples/github-actions.yml` job `if` and header.
  - I22 The comment is posted by a job that does not run the agent and reads the comment file as data. Enforced: `examples/github-actions.yml` job `comment`.
  - I23 Workflows have `permissions: contents: read` by default; the checkout does not persist credentials. Enforced: `.github/workflows/tests.yml`, examples.
  - I24 Third-party actions in this repository's own workflow are pinned to a commit sha. Enforced: `.github/workflows/tests.yml`.
- sinks: workflow secrets, PR comments, artifacts.

### S7 Prompt and instruction corpus
- paths: `skills/security-audit/*.md`, `skills/security-audit/unit-review/*.md`, `skills/security-audit/diff-review/*.md`, `skills/security-audit/delegate/omp-audit-reader.md`
- reached by: P5, P3 (reads them as instructions), P1 (text that the packets quote below the data marker)
- input: instruction text, packet markers (`CHANGE_MARKER`, `PACKET_DATA_END`).
- invariants:
  - I25 A packet separates instructions from data by a marker, and the instruction text says that everything below it is data. Enforced: `diff-review/build-packet.cjs` `DATA_MARKER`, `delegate/run-agents.cjs` `promptFor`.
  - I26 The threat-model file and org context are read from the base of the change, so a PR cannot loosen its own review. Enforced: `build-packet.cjs` (stated in THREAT-MODEL.md of the skill; assumed for org context).
- sinks: model behaviour.

## Global invariants
- G1 Scripts start child processes with argument arrays; a shell is used only for the operator's `--command` and the `bench/` benchmark scripts. Enforced: `grep -rn "shell:\|/bin/sh" skills/security-audit` (one hit: `delegate/run-agents.cjs`).
- G2 Scripts have no npm or pip dependencies and no install step. Enforced: `.github/workflows/tests.yml` ("no dependencies"), absence of `package.json`.
- G3 A script that sends data off the machine asks for `--yes` first. Enforced: `deps/scan-deps.cjs`, `delegate/run-agents.cjs`.
- G4 Any text from P1, P2, or P3 that reaches a report is cleaned and escaped on the way. Enforced: `diff-review/gate.cjs` `cleanText`, `md`; `validate-findings.cjs` (assumed for every report writer).
