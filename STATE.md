# Varlatch handoff

The current release is [0.64.0](https://github.com/varlatch/varlatch/releases/tag/v0.64.0).
Use the release tag for shipped behavior. The Go binaries use a development
version string unless the release build sets one.

- [Repository map and quick checks](AGENTS.md)
- [Setup and development](README.md#develop-varlatch)
- [Running an installation](docs/run-an-installation.md)
- [HTTP contract](packages/protocol/openapi.yaml)
- [Go CI and race suites](.github/workflows/go.yml)
- [Release workflow](.github/workflows/release.yml)

The Go daemon and CLI ship with the dashboard. The 0.23 TypeScript server
and Convex deployment were retired. The dashboard still imports the Convex
client for its compatibility path.
