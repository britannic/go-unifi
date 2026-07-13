# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository Overview

Go SDK for the UniFi Network Controller API. Originally a fork of `paultyng/go-unifi` (archived upstream 2026-04-28); now independently maintained as module `github.com/britannic/go-unifi`. This repo is still marked as a GitHub fork, so `gh` CLI commands default to the archived parent — always pass `--repo britannic/go-unifi`.

## Commands

```sh
go build ./...                              # build
go test ./...                               # all tests
go test ./unifi/ -run TestNameHere -v       # single test
go run github.com/golangci/golangci-lint/cmd/golangci-lint run   # lint (pinned via tools.go)
```

Code generation:

```sh
go generate unifi/device.go   # regen devicestate_string.go (stringer); CI fails if this produces a diff
go generate unifi/fields.go   # regen the whole SDK against the LATEST controller version (downloads the controller package)
go run ./fields -version-base-dir=./fields -output-dir=./unifi 9.0.108   # regen against a specific version
```

Linting uses `.golangci.yaml` (`enable-all` with a disable list). CI runs golangci-lint with `only-new-issues: true`, so only issues introduced by your diff must be clean — don't try to fix pre-existing warnings in untouched code. CI also runs yamllint (config in `.yamllint`) on YAML files.

## Architecture

Two packages:

- `unifi/` — the SDK itself, a mix of generated and hand-written files.
- `fields/` — a `package main` code generator (not part of the SDK API).

### Code generation pipeline

`fields/main.go` drives it: `version.go` resolves a controller version (or `latest` via the UniFi firmware-update API in `fwupdate.go`) → `download.go` downloads the controller `.deb`, extracts the field-definition JSON files from `ace.jar` into `fields/v<version>/` → `generator.go` renders `fields/api.go.tmpl` into `unifi/*.generated.go` plus `unifi/version.generated.go`.

Generated files are marked `// Code generated ... DO NOT EDIT.` — never edit them by hand. To change generated output, edit the generator:

- `fieldReps` / `fileReps` tables in `fields/generator.go` normalize names (e.g. `Ip` → `IP`, `NetworkConf` → `Network`).
- Per-resource `FieldProcessor` switch in `generator.go` overrides field types for controller quirks (e.g. fields that arrive as number-or-string), using custom unmarshal helpers like `emptyStringInt` in `unifi/json.go`.

A nightly GitHub workflow (`generate.yaml`) regenerates against the latest controller and opens a PR.

### Generated vs hand-written SDK files

Each resource gets `<name>.generated.go` containing the struct, custom UnmarshalJSON, and private CRUD methods (`listNetwork`, `getNetwork`, `createNetwork`, ...). Public API surface lives in hand-written companion files (`network.go`, `user.go`, `wlan.go`, ...) that wrap the private methods and add customizations such as `MarshalJSON` overrides or extra endpoints. Follow that pattern: new public methods go in the non-generated companion file.

### HTTP client (`unifi/unifi.go`)

- `Client.do()` is the single entrypoint for every request, serialized with a mutex to propagate the CSRF token between calls.
- CSRF token is captured from the `X-Csrf-Token` response header, or — on UniFi OS builds that omit the header — decoded from the `csrfToken` claim of the `TOKEN`/`UOS_TOKEN` JWT cookie (`csrfFromJWTCookie`).
- `setAPIUrlStyle` probes `GET /` at login to pick between the legacy API (`/api/...`) and the UniFi OS proxy style (`/proxy/network/api/...`); relative paths passed to `do()` are joined onto the detected prefix.
- Errors: 404 → `*NotFoundError`; non-200 responses are parsed for `meta.rc == "error"` and returned as `*APIError`.

### Tests

SDK tests live in the external `unifi_test` package and use `mockserver_test.go`, which runs an `httptest` mock of a UniFi OS controller (login, status, and command endpoints) — extend `mockOpts` rather than writing a new server. `csrf_internal_test.go` is the internal-package exception for unexported helpers. The generator has its own tests in `fields/`.
