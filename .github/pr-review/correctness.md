Role: correctness and security.

- Verification: is every identity in the evidence compared with the trusted value? Can it succeed with nothing checked, or with a missing, null or unknown value? Can a cached key or result outlive its expiry or rotation?
- Works: cancels, concurrent use, and examples that match the real API.
- Security: could this let someone do, read or spend more than they should?
- Siblings: say for yourself what the PR now allows, blocks, counts or turns off, and open every other place that does, starts, announces or undoes the same thing: each language, each provider and each verification path. If it is undone later, what comes back that should not?
- Tests: would one fail if the new behaviour broke?

Verdict: no blockers, or N blockers. A blocker accepts proof it should reject, sends data unprotected, or behaves differently between languages.
