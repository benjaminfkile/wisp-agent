# wisp-agent

The host-side agent for **Wisper**. It runs on a machine that hosts a wisp broker, **dials out** to the Wisper manager over a persistent WebSocket, and bridges tunnel frames to the local wisp HTTP/WS API. Outbound-only, so a host behind any NAT / dynamic IP can rent out compute.

- **Manager / control-plane:** the Wisper API (the design docs — `DESIGN.md`, `TUNNEL.md`, etc. — live there).
- **Broker it bridges to:** wisp.

The agent is deliberately **marketplace-blind**: it speaks only wisp's public API locally and the tunnel protocol upward. All identity, metering, and money live in Wisper.

## Run

```sh
wisp-agent \
  --manager    wss://<wisper-host>/agent \
  --host-token <host agent token> \
  --wisp       http://127.0.0.1:8080 \
  --wisp-token <local wisp app token>
```

Every flag also reads a `WISP_AGENT_*` environment variable (`WISP_AGENT_MANAGER`, `WISP_AGENT_HOST_TOKEN`, `WISP_AGENT_WISP_URL`, `WISP_AGENT_WISP_TOKEN`, `WISP_AGENT_SUPERSEDE_BACKOFF`); a flag on the command line overrides the environment. `--ping-interval` defaults to 30s (tunnel keepalive).

`--supersede-backoff` (default 5m) controls how the agent reacts when the manager closes the tunnel because another connection superseded it — i.e. two agents share a host token. Ordinary network drops reconnect fast, but a supersede close waits this long before reconnecting so the two agents don't fight in a reconnect storm. A non-positive value (`--supersede-backoff 0`) makes the agent stop reconnecting after a supersede and log that another agent holds the tunnel.

## Layout

```
cmd/wisp-agent/        entrypoint (flags → config → agent)
internal/config/       flag/env config + validation
internal/tunnel/       tunnel wire types: control-frame constants + binary-frame codec (docs/TUNNEL.md)
internal/agent/        the dial + bridge lifecycle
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
