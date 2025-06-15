# AGENTS Guidelines for Coding Agents

These instructions apply to the entire repository.

## Go code
- Format Go files with `gofmt -w` before committing.
- If `go.mod` or `go.sum` changes, run `go mod tidy`.
- Always run `go test ./...` and ensure it passes after modifying any `.go` files.
- Document exported functions and types with comments beginning with their name.

## Documentation
- Keep Markdown lines under 100 characters when possible.
- Use `#` headings for top-level sections.

- See [LIBRARY_GUIDE.md](LIBRARY_GUIDE.md) for building libraries in other languages.
## Pull Requests
- Summarize the changes referencing the files touched.
- Include the result of `go test` in the testing section, or note if tests could not run.
