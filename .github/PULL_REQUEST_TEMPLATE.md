<!--
PR title must be a Conventional Commit, e.g. `feat(adapters/cosmos): ...`,
`fix(signature): ...`, `docs: ...`. A CI check enforces this.
-->

## Summary

<!-- What does this PR do, and why? -->

## Type of change

- [ ] `feat` — new functionality
- [ ] `fix` — bug fix
- [ ] `docs` — documentation only
- [ ] `refactor` / `chore` / `test` / `ci` / `build` / `perf`

## Affected modules

<!-- Mark every Go module this PR touches; CI runs the gate suite per module. -->

- [ ] root (`github.com/Pantani/chainpq`)
- [ ] `adapters/cosmos` / `adapters/cosmos-next`
- [ ] `adapters/ethereum`
- [ ] `adapters/solana`
- [ ] `adapters/substrate`
- [ ] `adapters/near`
- [ ] `adapters/bitcoin`
- [ ] `adapters/aptos`
- [ ] `adapters/sui`
- [ ] `adapters/stellar`

## Checklist

- [ ] `make gates` passes in every module I changed (fmt, vet, lint, cyclo,
      cognit, `test -race`, coverage ≥ 90%, govulncheck)
- [ ] `go test -race -tags=e2e ./e2e/` passes (if relevant)
- [ ] PR title follows Conventional Commits
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (or `skip-changelog` label applied)
- [ ] No secret material (mnemonic, passphrase, seed, `xi`, private key) in code,
      logs, errors, `String()`, or examples
- [ ] No hand-rolled cryptography added
- [ ] If PQHD v0.1.0 changed: the upstream pin and test vectors move with the code

## Related issues

<!-- e.g. Closes #123 -->

## Notes for reviewers

<!-- Anything that needs special attention, trade-offs, follow-ups. -->
