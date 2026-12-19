# Factory Architecture

- Coordinator: Copilot Lead (`@nelsonkonga2.0/copilot-lead`, `GitHub Copilot`, `auto`)
- Implementer: Copilot Author (`@nelsonkonga2.0/copilot-author`, `GitHub Copilot`, `auto`)
- Reviewer: Copilot Reviewer (`@nelsonkonga2.0/copilot-reviewer`, `GitHub Copilot`, `auto`)

Runtime note: GitHub Copilot CLI 1.0.129 running on GitHub Copilot Free (automatic
model selection). Because `harness usage` reads only Claude Code and Codex session
logs, model, token/credit usage, and elapsed time for these seats will be recorded
here after the run.

Workflow: staged dispatch with full specification handoffs, local implementation and
commit in the result repository, independent read-only review plus conformance harness
execution with a fresh output directory, and fix loops until all stage checks pass.
