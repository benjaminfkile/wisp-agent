# wisp-agent

The host-side agent for **Wisper**. It runs on a machine that hosts a wisp broker, **dials out** to the Wisper manager over a persistent WebSocket, and bridges tunnel frames to the local wisp HTTP/WS API. Outbound-only, so a host behind any NAT / dynamic IP can rent out compute.

- **Manager / control-plane:** the Wisper API (the design docs — `DESIGN.md`, `TUNNEL.md`, etc. — live there).
- **Broker it bridges to:** wisp.

The agent is deliberately **marketplace-blind**: it speaks only wisp's public API locally and the tunnel protocol upward. All identity, metering, and money live in Wisper.

**Isolation.** The agent is a pass-through for the lease isolation level: it forwards the `isolation` field on the `lease.create` tunnel frame into wisp's `POST /contracts` body (wisp re-validates it as the real security boundary). It also advertises the host's isolation capabilities upward — it reads the effective `isolation_levels` and `default_isolation` from the `isolation` block of wisp's `GET /images` discovery document and reports them in its `hello` and in every `host.heartbeat` capability block so the marketplace catalog can show what each host can run.

**Capacity.** The agent forwards wisp's `capacity` block upward without interpreting it (wisp is the enforcer). It reads the `capacity` object from wisp's `GET /images` — `{max_contracts, active_contracts, total_cpus, used_cpus, total_memory_mb, used_memory_mb}` (snake_case, verbatim) — and carries it inside the `hello` capability exactly like the `gpu` block; older wisp omits the block and the agent degrades gracefully (the field is dropped from the wire). The same capability block (images/limits/isolation/gpu/capacity) is refreshed from wisp on every `host.heartbeat` tick (~15s) so the manager's view of host capacity/isolation/images stays current mid-session without a reconnect; when wisp is unreachable at heartbeat time the capability field is omitted from the wire (not fabricated) so the manager keeps its last-known state. The `hello` `capacity` envelope (`{maxLeases, maxStreams}`) derives `maxLeases` from `max_contracts` when it is positive, otherwise keeps the hardcoded fallback; `maxStreams` is always the hardcoded default. On the lease path, when wisp's `POST /contracts` rejects a `lease.create` with **HTTP 409** (host budgets exhausted), the agent emits its `lease.failed` frame with the machine-readable code `at_capacity` so the manager can map it to its own at-capacity error instead of a generic upstream failure; any other non-2xx keeps the codeless failure frame.

## Run

```sh
wisp-agent \
  --manager    wss://<wisper-host>/agent \
  --host-token <host agent token> \
  --wisp       http://127.0.0.1:8080 \
  --wisp-token <local wisp app token>
```

Every flag also reads a `WISP_AGENT_*` environment variable (`WISP_AGENT_MANAGER`, `WISP_AGENT_HOST_TOKEN`, `WISP_AGENT_WISP_URL`, `WISP_AGENT_WISP_TOKEN`, `WISP_AGENT_SUPERSEDE_BACKOFF`, `WISP_AGENT_CREATE_TIMEOUT`, `WISP_AGENT_EXEC_TIMEOUT`, `WISP_AGENT_DELETE_TIMEOUT`, `WISP_AGENT_GET_TIMEOUT`); a flag on the command line overrides the environment. `--ping-interval` defaults to 30s (tunnel keepalive).

`--supersede-backoff` (default 5m) controls how the agent reacts when the manager closes the tunnel because another connection superseded it — i.e. two agents share a host token. Ordinary network drops reconnect fast, but a supersede close waits this long before reconnecting so the two agents don't fight in a reconnect storm. A non-positive value (`--supersede-backoff 0`) makes the agent stop reconnecting after a supersede and log that another agent holds the tunnel.

The per-call wisp broker timeouts on the lease path are configurable so operators can raise the ceilings for heavy images (clone/build/host can take minutes) without recompiling. Each is a `time.ParseDuration` string; a flag overrides its env var.

| Flag | Env var | Default | Bounds |
| ---- | ------- | ------- | ------ |
| `--wisp-create-timeout` | `WISP_AGENT_CREATE_TIMEOUT` | `60s` | wisp create-contract call (`lease.create`) |
| `--wisp-exec-timeout` | `WISP_AGENT_EXEC_TIMEOUT` | `120s` | synchronous wisp exec call (`exec.run`); streaming exec is unaffected |
| `--wisp-delete-timeout` | `WISP_AGENT_DELETE_TIMEOUT` | `30s` | wisp delete-contract call (`lease.release`) |
| `--wisp-get-timeout` | `WISP_AGENT_GET_TIMEOUT` | `10s` | wisp get-contract call (TTL poller) |

Streaming exec (`exec.open`) is intentionally not wall-clock bounded and is unaffected by `--wisp-exec-timeout`.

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
