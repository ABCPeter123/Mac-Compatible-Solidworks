# Repository instructions for coding agents

## Start every continuation here

Read [docs/PROJECT_HANDOFF.md](docs/PROJECT_HANDOFF.md) before changing anything. It is the canonical current project checkpoint, linear roadmap, branch map, and next-action queue. Historical documents are evidence, not the current work queue.

For requests such as "continue", inspect the handoff, then query live GitHub PR heads and Actions results for its named branches/runs. Read failed job logs, not just workflow conclusions. Continue the earliest unresolved acceptance gate or a clearly documented independent task. Do not restart completed investigations.

## Finish every development session

Update docs/PROJECT_HANDOFF.md on main before reporting completion: UTC date, exact commit/PR/run IDs, verified outcomes, regressions, pending CI, next action with file/symbol and acceptance criteria, and any user-side blocker. Preserve evidence links and distinguish component tests from actual licensed SOLIDWORKS execution. Keep the document concise and current. Use a docs-only commit where implementation is isolated on an experimental branch; never force-push or overwrite a newer checkpoint.

Keep original vendor binaries, signatures and activation intact; use authorized private media and disposable prefixes. Never store keys, signed URLs, private logs or binaries. No fabricated success, security bypass, or weakened acceptance tests. Prefer root-cause fixes and bounded, independent tests; avoid redundant CI. Do not merge failing experimental stacks or delete evidence needed for reproduction. Only claim verified milestones at the scope actually tested.

If the user asks for a status/roadmap rather than implementation, do not modify executable code. The user requested a persistent handoff on 2026-11-29.
