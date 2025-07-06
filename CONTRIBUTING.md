# Contributing

Thank you for helping improve this project! The following guidelines explain how to set up your environment and submit changes.

## Development setup

1. Install **Go 1.22**.
2. Clone the repository and install dependencies:
   ```bash
   git clone https://github.com/mobinova/pwt-go
   cd pwt-go
   go mod download
   ```
3. Verify code formatting and run tests via Makefile:
   ```bash
   gofmt -s -w .
   make test
   ```

## Code style

- Format all Go files with `go fmt` or `gofmt -s -w .` before committing.
- Check for common issues with `staticcheck ./...` and `go vet ./...`.
- A pre-commit configuration is provided; run `pre-commit run --all-files` if installed.

## Branches and pull requests

- Create a feature branch for each change.
- Submit a pull request against the `main` branch.
- Keep commits small and follow **Conventional Commits** for messages.
- Squash-merge is used; update your PR as needed.

## Testing

Run the full test suite and linters before opening a PR:
```bash
staticcheck ./...
go vet ./...
go test ./...
```

## DCO Sign-Off

This project uses a Developer Certificate of Origin. Add `--signoff` to each commit:
```bash
git commit --signoff -m "feat: add new feature"
```

Thank you for contributing!
