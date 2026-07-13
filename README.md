# UniFi Go SDK [![GoDoc](https://godoc.org/github.com/britannic/go-unifi?status.svg)](https://godoc.org/github.com/britannic/go-unifi)

Go SDK for the UniFi Network Controller API — data models and REST methods generated from the controller's own field definitions, plus a hand-written client with UniFi OS support (CSRF handling, guest authorization, site health).

This is a maintained continuation of [paultyng/go-unifi](https://github.com/paultyng/go-unifi), archived upstream on 2026-04-28. Notably, this repository carries a working code-generation pipeline for UniFi Network **10.x** (the 10.x packaging moved the field definitions out of `ace.jar`; the generator here handles both the 9.x and 10.x layouts and fails loudly if the layout changes again). Other community continuations include [ubiquiti-community/go-unifi](https://github.com/ubiquiti-community/go-unifi), [filipowm/go-unifi](https://github.com/filipowm/go-unifi), and [akerl/go-unifi](https://github.com/akerl/go-unifi).

## Installation

```sh
go get github.com/britannic/go-unifi
```

Versions up to and including v1.9.0 were tagged by the original upstream under the `github.com/paultyng/go-unifi` module path. Releases from this repository use the `github.com/britannic/go-unifi` path.

## Versioning

Regenerating against a new controller version can add, remove, or reshape model fields (major controller releases in particular — see the 10.4.57 regeneration). In keeping with upstream's practice, these model changes are treated as **minor** version bumps, not majors. Pin a version if you need schema stability.

## Note on Code Generation

The data models and basic REST methods are generated from the JSON field definitions shipped inside the controller package: `lib/internal/internal-dependencies.jar` on 10.x, or the fat `ace.jar` on 9.x and earlier.

To regenerate against the latest controller version, run `go generate unifi/fields.go` (a nightly workflow does this automatically and opens a PR when anything changes). For a specific version:

```sh
go run ./fields -version-base-dir=./fields -output-dir=./unifi <version>
```

The generation pipeline fails hard when no field definitions are extracted, when `Setting.json` is missing, or when no Go files are generated — a green run always means real models were produced.
