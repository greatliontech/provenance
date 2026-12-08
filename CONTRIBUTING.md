# Contributing to `provenance`

Thank you for your interest in contributing to `provenance`.

## Contract First

Observable verification requirements, cryptographic checks, error contracts, and
fail-closed rules are specified in
[`docs/specs/verification.md`](docs/specs/verification.md) and bound in
`.stipulator/`. Design internals live in
[`docs/architecture.md`](docs/architecture.md). Behavior changes must keep the
specification, bindings, and tests synchronized.

## Development Workflow

Run formatting, cross-OS vetting, race-enabled tests, differential tests, fuzz
smoke tests, and advisory checks before opening a pull request:

```sh
gofmt -l .
for os in linux darwin freebsd windows; do
  GOOS=$os CGO_ENABLED=0 go vet ./...
done
go -C internal/difftest vet ./...
go test -race -count=1 ./...
go -C internal/difftest test -race -count=1 ./...
go test -run='^$' -fuzz='^FuzzCanonicalize$' -fuzztime=5s ./internal/jcs
scripts/vulncheck.sh
```

If you have `stipulator` installed, also verify specification bindings:

```sh
stipulator check
```

## Guidelines

- Keep the root `go.mod` free of upstream Sigstore/Cosign/Gitsign/Rekor,
  protobuf, git-client, and cloud SDK dependencies (enforced in CI).
- Preserve strictly offline behavior with zero network I/O.
- Keep package-level error sentinels as `const` values of `Error` and avoid
  mutable package-level state.
- Add regression tests (and differential/fuzz coverage for wire parsers) for
  every behavior or parser change.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`fix:`,
  `feat:`, `docs:`, `test:`, `refactor:`, `chore:`).
