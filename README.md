# wisp-agent

The host-side agent for **Wisper**. It runs on a machine that hosts a wisp broker, **dials out** to the Wisper manager over a persistent WebSocket, and bridges tunnel frames to the local wisp HTTP/WS API. Outbound-only, so a host behind any NAT / dynamic IP can rent out compute.

- **Manager / control-plane:** the Wisper API (the design docs — `DESIGN.md`, `TUNNEL.md`, etc. — live there).
- **Broker it bridges to:** wisp.

The agent is deliberately **marketplace-blind**: it speaks only wisp's public API locally and the tunnel protocol upward. All identity, metering, and money live in Wisper.

**Isolation.** The agent is a pass-through for the lease isolation level: it forwards the `isolation` field on the `lease.create` tunnel frame into wisp's `POST /contracts` body (wisp re-validates it as the real security boundary). It also advertises the host's isolation capabilities upward — it reads the effective `isolation_levels` and `default_isolation` from the `isolation` block of wisp's `GET /images` discovery document and reports them in its `hello`/`heartbeat` capability so the marketplace catalog can show what each host can run.

## Run

```sh
wisp-agent \
  --manager    wss://<wisper-host>/agent \
  --host-token <host agent token> \
  --wisp       http://127.0.0.1:8080 \
  --wisp-token <local wisp app token>
```

Every flag also reads a `WISP_AGENT_*` environment variable (`WISP_AGENT_MANAGER`, `WISP_AGENT_HOST_TOKEN`, `WISP_AGENT_WISP_URL`, `WISP_AGENT_WISP_TOKEN`, `WISP_AGENT_SUPERSEDE_BACKOFF`, `WISP_AGENT_CREATE_TIMEOUT`, `WISP_AGENT_EXEC_TIMEOUT`, `WISP_AGENT_DELETE_TIMEOUT`, `WISP_AGENT_GET_TIMEOUT`, `WISP_AGENT_CONTROL_PORT`); a flag on the command line overrides the environment. `--ping-interval` defaults to 30s (tunnel keepalive) and `--control-port` to 4600 (the loopback control server, see below).

`--supersede-backoff` (default 5m) controls how the agent reacts when the manager closes the tunnel because another connection superseded it — i.e. two agents share a host token. Ordinary network drops reconnect fast, but a supersede close waits this long before reconnecting so the two agents don't fight in a reconnect storm. A non-positive value (`--supersede-backoff 0`) makes the agent stop reconnecting after a supersede and log that another agent holds the tunnel.

The per-call wisp broker timeouts on the lease path are configurable so operators can raise the ceilings for heavy images (clone/build/host can take minutes) without recompiling. Each is a `time.ParseDuration` string; a flag overrides its env var.

| Flag | Env var | Default | Bounds |
| ---- | ------- | ------- | ------ |
| `--wisp-create-timeout` | `WISP_AGENT_CREATE_TIMEOUT` | `60s` | wisp create-contract call (`lease.create`) |
| `--wisp-exec-timeout` | `WISP_AGENT_EXEC_TIMEOUT` | `120s` | synchronous wisp exec call (`exec.run`); streaming exec is unaffected |
| `--wisp-delete-timeout` | `WISP_AGENT_DELETE_TIMEOUT` | `30s` | wisp delete-contract call (`lease.release`) |
| `--wisp-get-timeout` | `WISP_AGENT_GET_TIMEOUT` | `10s` | wisp get-contract call (TTL poller) |

Streaming exec (`exec.open`) is intentionally not wall-clock bounded and is unaffected by `--wisp-exec-timeout`.

## Control server

Alongside the tunnel the agent runs a **loopback control API** (stdlib `net/http` only, no web framework) that a local browser UI (added later) and scripts drive to configure the agent and connect/disconnect at runtime. It binds `127.0.0.1` on `--control-port` (default `4600`) — **never** `0.0.0.0` — and generates a random URL-path token at startup that prefixes every `/api` route, so other local processes/users can't reach it by guessing the port. The full base URL (including the token) is logged once at startup:

```
control server listening  url=http://127.0.0.1:4600/<token>
```

All routes live under the token prefix:

| Method + path | Purpose |
| ------------- | ------- |
| `GET  /api/status` | connection state + manager URL + host name/id + local wisp reachability |
| `GET  /api/config` | current config; **never** the raw host/wisp token — only `hasHostToken`/`hasWispToken` booleans |
| `POST /api/config` | patch manager URL / wisp URL / wisp token / host name (validated, persisted) |
| `POST /api/register` | `{apiKey, name?, label?}` → self-register via manager `POST /v1/hosts`, store the returned agent token, return the created host id |
| `POST /api/token` | `{hostToken}` → store a pasted agent token |
| `POST /api/connect` / `POST /api/disconnect` | drive the connection supervisor |
| `POST /api/deregister` | disconnect and clear the stored host token |
| `GET  /api/leases` | active leases the agent holds (from the bridge; empty when disconnected or none) — `leaseId`, `wispContractId`, `image?`, `isolation?`, `startedAt`, `expiresAt` |
| `POST /api/leases/{leaseId}/stop` | release one lease through the normal release path (wisp `DeleteContract` + upward `lease.ended`), never a raw kill; `404` for an unknown lease |
| `POST /api/leases/stop-all` | release every active lease via the same path → `{stopped}` |
| `GET  /api/host` | host identity + container OS mode, supported isolation levels, and images from local wisp `GET /images` |

Secrets (the host/agent token, the wisp token, the registration API key) are never echoed in a response body and never written to a log line. Config edits and registration persist through the same JSON config file used at startup, so a manager URL, token, or wisp setting changed via the control API takes effect on the next connect.

## Control panel

The control server also serves a **browser control panel** — a Vite + React + TypeScript SPA (MUI) under `web/`. The built bundle (`web/dist`) is embedded into the agent binary via `//go:embed` (see `web/embed.go`) and served from the control server under the **same token-prefixed path** as the `/api` routes: non-`/api` `GET`s return `index.html` (so client-side routing works), everything else serves the hashed static assets. Open the base URL logged at startup in a browser to load it.

The panel derives its API base from the current page URL (`window.location`), so the random token prefix flows through automatically with no build-time configuration. This first version is a minimal panel that fetches `GET /api/status` and shows the connection state and manager URL — the onboarding wizard and full dashboard are added in later tasks. Vite is configured with `base: "./"` so the bundle resolves under any path prefix.

A placeholder `web/dist/index.html` is committed so `go build ./...` succeeds even before a frontend build has run; running the panel build overwrites `web/dist` with the real bundle, which is then embedded on the next `go build`.

### Build

Build the panel then the binary in one step:

```sh
make build          # or: sh scripts/build.sh
```

which runs:

```sh
npm --prefix web ci && npm --prefix web run build && go build ./...
```

Node 20 is required for the panel build (no `node-gyp` / native toolchain needed). `make panel` builds only the frontend; `make binary` builds only the Go binary (embedding whatever is currently in `web/dist`).

## Layout

```
cmd/wisp-agent/        entrypoint (flags → config → agent + control server)
internal/config/       flag/env/file config + validation
internal/tunnel/       tunnel wire types: control-frame constants + binary-frame codec (docs/TUNNEL.md)
internal/agent/        the dial + bridge lifecycle + connection supervisor
internal/control/      loopback control HTTP server (config/status/connect/register API) + embedded panel
internal/manager/      tiny manager REST client (self-register via POST /v1/hosts)
web/                   browser control panel (Vite + React + TS + MUI); builds to web/dist, //go:embed-ed
scripts/build.sh       build the panel then the embedding binary
```

## Develop

```sh
go build ./...
go vet ./...
go test ./...
```

## Limitations / TODO

Lease `env` injection is plaintext (v1); hardening to a secret channel is tracked in the wisper-api docs/TUNNEL.md TODO.

## Container

```sh
docker build -t wisp-agent .
docker run --rm wisp-agent --manager wss://... --host-token ...
```
