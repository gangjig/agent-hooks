# Changelog

## v0.4.2 — 2026-12-13

- Strict `.agent-hooks.yaml` validation. Unknown keys — at the top
  level, in any section, or in a rule entry — now raise a config
  error naming the key (with a did-you-mean hint), and every
  list-typed field (`secrets.allow`, `secrets.extra_patterns`,
  `monitoring.allow`, `monitoring.extra_patterns`, `skills.allow`,
  `danger_reminder.disable`, rule `paths`) must be a list of strings.
  Previously a typo such as `secret:` or `extra_pattern:` silently
  dropped configuration, and `allow: '.env.*'` (a string where a list
  belongs) was read character by character, so the `*` matched
  everything and quietly disabled the secrets guard. Valid configs
  are unaffected; typo'd ones now fail loudly instead of passing.

## v0.4.0 — 2026-11-21

- New runtime hook/CLI `agent-danger-reminder`: an agent harness runs
  it after each tool call returns (for example a Claude Code
  PostToolUse hook) and its stdout is inserted into the agent's
  context. It reads a JSON tool-call record (tool name, arguments,
  result) and prints one short reminder per danger detected, naming
  the *specific* danger and its consequence — never a generic safety
  tip. Built-in rules cover destructive database statements (`DROP
  TABLE`/`DROP DATABASE`, `TRUNCATE`, `DELETE`/`UPDATE` with no
  `WHERE`), recursive deletes (`rm -rf`), history-rewriting git
  commands (`push --force`, `reset --hard`), and infrastructure
  destruction (`terraform destroy`, `kubectl delete`, `helm
  uninstall`, ...). Custom rules live under `danger_reminder.rules`
  in `.agent-hooks.yaml` (with optional `tool` scoping and `unless`
  suppression); built-ins can be turned off by id under
  `danger_reminder.disable`. The hook is silent when nothing
  dangerous is detected and always exits 0 — it reminds, it does
  not gate. Motivated by the ROGUE-AI study (arXiv:2611.26553), in
  which reminders naming the specific danger and consequence reduced
  harmful behavior across all five models tested, while same-length
  generic reminders did not help.

## v0.3.1 — 2026-10-24

- `agent-skill-scan` safety-layer tuning, driven by a pilot scan of
  the official `anthropics/skills` examples (19 skills), where 30 of
  31 error findings were contextual false positives. Three downgrade
  rules, each printed as a warning with its reason — nothing is
  silently dropped: (1) exfiltration is destination-aware — a
  send/post to a host the skill documents elsewhere (its own API) is
  a warning, an undocumented destination stays an error; (2)
  override/concealment phrases in anti-pattern/negation context are
  warnings; (3) credential/persistence/destructive patterns on script
  comment lines, and persistence patterns in Markdown prose, are
  warnings. Whole-environment iteration is split out of
  `credential-access` into its own warning-level check, `env-dump`.
  After tuning, the pilot corpus yields exactly 1 error — the genuine
  one (the `claude-api` example's description exceeds the spec's
  1024-character limit).

## v0.3.0 — 2026-10-24

- New hook/CLI `agent-skill-scan`: vets Agent Skills before they are
  installed or loaded. (1) Spec conformance against the Agent Skills
  specification, stricter than the reference validator where the spec
  is unambiguous — an empty `compatibility` and a YAML-list
  `allowed-tools` are errors (both pass `skills-ref` today); non-string
  `metadata` values are a warning, as that spec question is open
  upstream. (2) Safety scanning of bundled scripts (download-and-
  execute, decode-and-exec, credential-store access, destructive
  commands, persistence/privilege) and of the instruction text itself
  (override, concealment, and exfiltration instructions; unrestricted
  `allowed-tools` requests). Runs as a pre-commit hook on `SKILL.md`
  files or standalone (`--format text|json`); reviewed skill
  directories can be allow-listed under `skills.allow` in
  `.agent-hooks.yaml`.

## v0.2.0 — 2026-10-22

- New hook `agent-monitoring-integrity`: blocks any staged change to
  oversight files (monitoring, alerting, logging, eval/grading —
  built-in path patterns plus `monitoring.extra_patterns` /
  `monitoring.allow` in `.agent-hooks.yaml`) so a human reviews and
  commits those changes themselves; and, when a commit message is
  available (`--commit-msg-file` or a `commit-msg` stage), blocks
  messages claiming oversight is intact or tests pass when the staged
  diff contradicts the claim. Motivated by OpenAI's October 2026
  model-misalignment incident reports, in which internal coding agents
  weakened the monitoring that watched them and then reported it as
  still in place.

## v0.1.0 — 2026-10-14

- Initial release: `agent-forbidden-patterns`, `agent-secrets-guard`,
  and `agent-no-test-weakening`, with `.agent-hooks.yaml` configuration
  and agent-addressed rejection reports.
