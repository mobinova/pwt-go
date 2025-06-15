# Building PWT Libraries in Other Languages

This guide explains how to build a PWT-compatible library in languages other than Go.

## Obtain the Proto File

- Download `pwt.proto` from the root of this repository.
- Keep the package name and field numbers unchanged to remain compatible.

## Compile the Proto

1. Install `protoc` and the plugin for your target language.
2. Run `protoc --proto_path=. --<lang>_out=<output>` against `pwt.proto`.
3. Include the generated code in your library project.

## Follow the Same API Rules

- Mirror the `TokenHeader` and `TokenBody` messages exactly.
- Implement token creation and verification similar to JWT libraries.
- Expose claims as typed fields and support custom payload data.

## Security Guidelines

- Validate `exp` and `nbf` times before trusting a token.
- Verify signatures using the recommended algorithms from `golang-jwt`.
- Store secret keys securely and avoid committing them to source control.
- Reject tokens with unexpected algorithms or mismatched `aud` and `iss` values.

## Publishing

- Document your library's API and link back to this repository.
- Maintain tests that match the behavior of the Go implementation.

