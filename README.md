<div align="center">
<picture>
  <img src="assets/NebulaCertServer-logo.png" alt="NebulaCertServer" width="500">
</picture>
</div>

## NebulaCertServer

NebulaCertServer is a lightweight certificate authority (CA) and management toolkit designed specifically for Nebula-based mesh VPN environments, enabling centralized issuance, signing, and revocation of node certificates. It streamlines certificate lifecycle management through automation features such as renewal, expiration handling, and rotation, improving security and reducing operational overhead.

Also, it provides a CLI to run a CA server, issue and renew Nebula-compatible host certificates, manage enrollment tokens and hosts,
generate sample configuration files, and expose Prometheus metrics.

## Key Capabilities

- Run a CA server with HTTP endpoints for enrollment and renewal: `POST /enroll` and `POST /renew`.
- Issue CA and host certificates (create and renew) using the `github.com/slackhq/nebula` cert utilities.
- Persist CA certs, CA private keys, hosts and admin tokens in a local SQLite database (GORM).
- Token-based enrollment workflow and token lifecycle management (generate, add, accept/deny, enable/disable).
- CLI commands: `server`, `client`, and `manage` with flags to create sample configs and show the version.
- Unix-domain socket RPC interface for admin operations (used by `manage`).
- Automatic CA rotation and cleanup to maintain active CA certificates.
- Optional Prometheus metrics server exposing CA and host metrics.
- Config generator helpers to write example server and client configs.

## Quickstart

Prerequisites

- Go 1.25 or newer

Build

```bash
go build -o nebula-cert .
```

Generate sample configs (written to the current directory):

```bash
./nebula-cert --generate-server-config
./nebula-cert --generate-client-config
```

Run the server (example):

```bash
# Use generated server_config.yaml or pass a config with --config
./nebula-cert server --config server_config.yaml
```

The server will:

- Initialize the configured SQLite DB and required tables
- Ensure CA certificates exist and perform rotation/cleanup
- Start a Unix socket RPC listener (for admin/manage operations)
- Start an HTTP API that serves `/enroll` and `/renew` endpoints
- Optionally run a Prometheus metrics server (if enabled in config)

## Configuration

Example config files available in the repository:

- [sample-server-config.yaml](sample-server-config.yaml)
- [sample-client-config.yaml](sample-client-config.yaml)

Important configuration keys (server):

- `server.nebula.database.full_path` — SQLite DB path
- `server.nebula.listen.ip` and `server.nebula.listen.port` — HTTP API bind address
- `server.nebula.cert.ip_range` — Nebula subnet for host IP allocation
- `server.nebula.cert.ca.*` and `server.nebula.cert.host.duration` — CA/host durations
- `server.nebula.socket.full_path` — Unix socket path for management RPC
- `server.nebula.monitoring.prometheus.*` — Prometheus settings

Client configuration (for `client` command):

- `client.serveraddr` — e.g. `http://127.0.0.1:8080`
- `client.token` — enrollment token
- `client.cert_location` — directory to write `host.crt`, `host.key`, `ca.crt`
- `client.enroll.groups` — groups included in the certificate

## CLI Usage

Top-level flags:

- `--config <path>` — configuration file to use
- `--generate-server-config` — write a sample server config file
- `--generate-client-config` — write a sample client config file

Commands and examples:

- `server` — start the CA server

  ```bash
  ./nebula-cert server --config server_config.yaml
  ```

- `client` — enroll or renew a host certificate (requires client config keys)

  ```bash
  ./nebula-cert --config client_config.yaml client --enroll
  ./nebula-cert --config client_config.yaml client --renew
  ```

- `manage` — admin operations via the Unix socket (server must be running)

  Examples:

  - List tokens: `./nebula-cert manage --list-tokens`
  - Generate token: `./nebula-cert manage --generate-token`
  - Add token: `./nebula-cert manage --add-token <token>`
  - Set token status: `./nebula-cert manage --set-token-status <id:true|false>`
  - List hosts: `./nebula-cert manage --list-hosts`
  - Delete host: `./nebula-cert manage --delete-host <idhash>`

The `manage` command relies on the socket at the path set by `server.nebula.socket.full_path`.

## Docker

NebulaCertServer can also be built and run as a container image.

### Run Container

```bash
docker run --rm \
  -v $(pwd)/server_config.yaml:/app/server_config.yaml \
  -p 8080:8080 \
  nebula-cert-server:latest server --config /app/server_config.yaml
```

| OS      | Architecture | Container tag                    |
| ------- | ------------ | -------------------------------------- |
| linux   | amd64        | `VERSION-linux-amd64`       |
| linux   | arm64        | `VERSION-linux-arm64`       |
| darwin  | amd64        | `VERSION-darwin-amd64`      |
| darwin  | arm64        | `VERSION-darwin-arm64`      |
| windows | amd64        | `VERSION-windows-amd64` |
| windows | arm64        | `VERSION-windows-arm64` |


## Monitoring

If enabled in config, the Prometheus metrics server is started at the configured address and port and exposes `/metrics`.
Metrics cover CA creation/expiry, remaining hosts in the configured subnet, and host expiry timestamps (extended metrics).

## Storage & Security notes

- CA private keys and certificates are persisted in the SQLite DB. Protect the DB file appropriately (permissions, encrypted volume, etc.).
- Protect the Unix socket file with filesystem permissions and run the server with least privilege.
- Tokens grant enrollment privileges — treat them as sensitive secrets.

## Development

- Module: `github.com/Shayan-Fincher/NebulaCertServer` (see `go.mod`).
- Notable dependencies: `github.com/slackhq/nebula`, `gorm.io/gorm`, `prometheus/client_golang`, `spf13/cobra`, `spf13/viper`.
- Typical workflow:

  ```bash
  go mod tidy
  go build
  ```

## Repository layout (high-level)

- `cmd/` — CLI command implementations (`server`, `client`, `manage`)
- `internal/` — core logic: certificate generation, DB, HTTP handlers, socket RPC, monitoring
- `sample-server-config.yaml`, `sample-client-config.yaml` — example configs

## License

See `LICENSE` and `THIRD_PARTY_NOTICES.md` in the repository for licensing and third-party notices.
