# Factory Architecture

- Coordinator: Express Lead (`@nelsonkonga2.0/express-lead`, `antigravityacpserver`, `gemini-helium-high`, effort `high`)
- Implementer: Express Author (`@nelsonkonga2.0/express-author`, `antigravityacpserver`, `gemini-helium-high`, effort `high`)
- Reviewer: Express Reviewer (`@nelsonkonga2.0/express-reviewer`, `antigravityacpserver`, `gemini-helium-high`, effort `high`)

Workflow: staged dispatch with full specification handoffs, local implementation and
commit in the result repository, independent read-only review plus conformance harness
execution with a fresh output directory, and fix loops until all stage checks pass.
