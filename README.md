# wisp-agent

The host-side agent for **Wisper**. It runs on a machine that hosts a wisp broker, **dials out** to the Wisper manager over a persistent WebSocket, and bridges tunnel frames to the local wisp HTTP/WS API. Outbound-only, so a host behind any NAT / dynamic IP can rent out compute.

- **Manager / control-plane:** the Wisper API (the design docs, `DESIGN.md`, `TUNNEL.md`, etc., live there).
- **Broker it bridges to:** wisp.

The agent is deliberately **marketplace-blind**: it speaks only wisp's public API locally and the tunnel protocol upward. All identity, metering, and money live in Wisper.

**Isolation.** The agent is a pass-through for the lease isolation level: it forwards the `isolation` field on the `lease.create` tunnel frame into wisp's `POST /contracts` body (wisp re-validates it as the real security boundary). It also advertises the host's isolation capabilities upward: it reads the effective `isolation.supported` and `isolation.default` from wisp's `GET /images` discovery document and reports them as `isolation_levels` / `default_isolation` in its `hello` and in every `host.heartbeat` capability block so the marketplace catalog can show what each host can run. If wisp responds but reports no levels, the agent substitutes `["shared"]` / `"shared"` (the always-available level) and logs a warning. If the `GET /images` probe itself fails (transport/non-200/decode), the agent never fabricates a shared block. The two paths handle the failure differently because wisper-api treats them differently: at `hello`, an empty `isolation_levels` is normalized to `["shared"]` and persisted, so the agent must never send a hello it cannot back with a real probe. The hello path retries the probe with a bounded backoff (5 attempts, 100ms doubling to 2s), and on exhaustion drops the WebSocket and redials, exactly like a failed resync, so a broken hello never reaches the manager and an operator-gated host (kata/gvisor) is never silently downgraded on a transient blip. In the `host.heartbeat` path the capability field is omitted entirely and the heartbeat carries `"status": "degraded"` so the manager stops routing new leases to the host while keeping its last-known posture.

**Capacity.** The agent forwards wisp's `capacity` block upward without interpreting it (wisp is the enforcer). It reads the `capacity` object from wisp's `GET /images`, `{max_contracts, active_contracts, total_cpus, used_cpus, total_memory_mb, used_memory_mb}` (snake_case, verbatim), and carries it inside the `hello` capability exactly like the `gpu` block; older wisp omits the block and the agent degrades gracefully (the field is dropped from the wire). The same capability block (images/default/os/limits/isolation/gpu/capacity) is refreshed from wisp with a single `GET /images` on every `host.heartbeat` tick (15s), and the `hello` capability block is sourced from the same single `GET /images` call at handshake time (one request, not two) so the manager's view of host capacity/isolation/images stays current mid-session without a reconnect and a transient failure on a second call can never downgrade the advertised isolation tier. When wisp is unreachable at heartbeat time the capability field is omitted from the wire (not fabricated) so the manager keeps its last-known state, and the heartbeat carries `"status": "degraded"` so the manager can stop routing new leases to the host; when wisp answers again the next heartbeat is healthy (no `status` field), no reconnect required. The `hello` `capacity` envelope (`{maxLeases, maxStreams}`) derives `maxLeases` from `max_contracts` when it is positive, otherwise keeps the hardcoded fallback of 10; `maxStreams` is always the hardcoded default of 64. On the lease path, when wisp's `POST /contracts` rejects a `lease.create` with **HTTP 409** (host budgets exhausted), the agent emits its `lease.failed` frame with the machine-readable code `at_capacity` so the manager can map it to its own at-capacity error instead of a generic upstream failure; any other non-2xx keeps the codeless failure frame.

**Lease map resync (restart safety).** The agent keeps no state file. Its lease map lives in memory and is rebuilt from wisp on every tunnel connect: after the WebSocket dials and **before** `hello` is sent, the bridge calls wisp `GET /contracts` and adopts every non-terminal contract whose `external_id` is set (the agent stamps each `POST /contracts` with `external_id` = the Wisper lease id for exactly this purpose). A contract without an `external_id` cannot be bound to a Wisper lease; it is logged and excluded. Resync is retried up to 5 times (100ms doubling to 2s); if it still fails the agent drops the connection without sending `hello` and the reconnect loop redials, so the manager never sees a freshly restarted agent advertise an empty lease list and end every live lease as lost. `--wisp-token` is the app token used for that `GET /contracts`, so it must be set for resync (and lease creation) to work.

**Truthful lease lifecycle.** A TTL poller asks wisp `GET /contracts/{id}` for every tracked lease every 30s. A lease wisp reports gone or ended is marked ended and reported upstream as an unsolicited `lease.ended{leaseId, reason}`; if the tunnel is down at that moment the entry is retained (excluded from the heartbeat's live list) and the frame is delivered on the next connect, surviving resync. Every delivered `lease.ended` is logged at Info level with its reason so operators can trace it in the agent log.

The `reason` vocabulary the agent emits is exactly `"expired"` and `"lost"` (upstream maps `"expired"` to its `expired` bucket and every other reason to `container_lost`, so `"lost"` lands there; the agent never emits `container_lost` itself). It is decided from data the agent owns rather than from wisp's momentary status alone: wisp deletes a terminal contract on the reaper tick (~1s after TTL) and the agent polls every 30s, so a genuine TTL expiry is almost never observed as status `"expired"` on the wire; it lands as a 404 seconds after the deadline. The bridge stores each lease's `expires_at` at create time (from wisp's create response, or `now + ttl_seconds` when wisp omits it) and re-populates it during resync-on-connect from wisp's `GET /contracts` list. When a poll then sees the contract gone (404) or in a non-explicit terminal status (`"failed"` / `"released"` / `"dead"` / ...), the reason is `"expired"` when the current time is at/past `expires_at` minus a small slack (one poll interval + a few seconds, to cover the reaper deleting right at TTL), and `"lost"` otherwise (or when no `expires_at` is known). An explicit wisp status `"expired"` or an explicit `ttl_seconds_remaining` of 0 or less still short-circuits to `"expired"` directly. Presence-checking `ttl_seconds_remaining` matters: when the field is absent from wisp's response the lease is treated as still live (the agent will not end every live lease if wisp ever stops emitting the field).

A live lease's `status` in the heartbeat is refreshed from wisp on each poll rather than frozen at create time. `lease.release` only answers `lease.released` after wisp's `DELETE /contracts/{id}` succeeds (a 404 counts as already gone); any other failure keeps the lease in the map and returns an `error{code:"wisp_error"}` frame so the manager can retry instead of believing the container is torn down.

## Run

```sh
wisp-agent \
  --manager    wss://<wisper-host>/agent \
  --host-token <host agent token> \
  --wisp       http://127.0.0.1:8080 \
  --wisp-token <local wisp app token>
```

`--manager` and `--host-token` are required; `--wisp` defaults to `http://127.0.0.1:8080`. `--wisp-token` is not validated at startup but is needed for `POST /contracts` and `GET /contracts` (lease creation and resync); per-contract calls (exec, delete, shell) use the per-contract token wisp returns. The host token is sent as `Authorization: Bearer <token>` on the tunnel upgrade.

Every flag except `--ping-interval` also reads a `WISP_AGENT_*` environment variable (`WISP_AGENT_MANAGER`, `WISP_AGENT_HOST_TOKEN`, `WISP_AGENT_WISP_URL`, `WISP_AGENT_WISP_TOKEN`, `WISP_AGENT_SUPERSEDE_BACKOFF`, `WISP_AGENT_CREATE_TIMEOUT`, `WISP_AGENT_EXEC_TIMEOUT`, `WISP_AGENT_DELETE_TIMEOUT`, `WISP_AGENT_GET_TIMEOUT`); a flag on the command line overrides the environment, and an unparseable duration in the environment silently falls back to the default. `--ping-interval` (flag only) defaults to 30s and must be positive; it is the WebSocket ping cadence used only until the `hello.ack` arrives, whose `pingIntervalMs` (when positive) replaces it. A peer that produces no pong or frame within 2x the ping interval is treated as dead and the agent reconnects.

`--supersede-backoff` (default 5m) controls how the agent reacts when the manager closes the tunnel because another connection superseded it, i.e. two agents share a host token. Ordinary network drops reconnect fast (exponential backoff from 250ms to a 15s cap, with jitter), but a supersede close waits this long before reconnecting so the two agents don't fight in a reconnect storm. A non-positive value (`--supersede-backoff 0`) makes the agent stop reconnecting after a supersede, log that another agent holds the tunnel, and exit with status 1.

The per-call wisp broker timeouts on the lease path are configurable so operators can raise the ceilings for heavy images (clone/build/host can take minutes) without recompiling. Each is a `time.ParseDuration` string; a flag overrides its env var.

| Flag | Env var | Default | Bounds |
| ---- | ------- | ------- | ------ |
| `--wisp-create-timeout` | `WISP_AGENT_CREATE_TIMEOUT` | `60s` | wisp create-contract call (`lease.create`) and the shell WebSocket dial (`shell.open`) |
| `--wisp-exec-timeout` | `WISP_AGENT_EXEC_TIMEOUT` | `120s` | synchronous wisp exec call (`exec.run`); streaming exec is unaffected |
| `--wisp-delete-timeout` | `WISP_AGENT_DELETE_TIMEOUT` | `30s` | wisp delete-contract call (`lease.release`) |
| `--wisp-get-timeout` | `WISP_AGENT_GET_TIMEOUT` | `10s` | wisp get-contract call (TTL poller) and the `GET /contracts` resync at connect |

Streaming exec (`exec.open`) is intentionally not wall-clock bounded and is unaffected by `--wisp-exec-timeout`. The `GET /images` capability probes use a fixed 5s timeout.

**Exit codes.** `2` = configuration error (missing/invalid flags); `1` = the agent loop ended with an error (only the supersede-and-stop case, since ordinary drops reconnect forever); `0` on SIGINT/SIGTERM, which sends a normal WebSocket close and shuts down cleanly.

**Logging.** Structured JSON lines on stdout (Go `slog`, default Info level; Debug entries such as unhandled-frame notices are not emitted). Lease `env` values are never logged.

## Tunnel protocol (as implemented)

Protocol version `1`. Control frames are JSON text frames with an envelope `{"t": <type>, "rid"?: <uint32>, "sid"?: <uint32>}`; stream data are binary frames laid out as `ver(1)=1, channel(1), sid(4, big-endian), payload` with at most 32 KiB of payload per frame (channel 0 = stdin, 1 = stdout/PTY output, 2 = stderr). Field casing is mixed on purpose: camelCase ids, snake_case for fields that mirror wisp's API. `TUNNEL.md` in the wisper-api repo is the authoritative spec; this is what the agent sends and accepts.

Agent to manager:

- `hello` `{proto:1, agentVersion, wispVersion:"unknown", capability:{images, default, os?, limits:{max_ttl_seconds, max_cpus, max_memory_mb, pids_limit, networks}, isolation_levels, default_isolation, gpu?, capacity?}, capacity:{maxLeases, maxStreams}}`. Sent once per connection, only after resync AND the `GET /images` capability probe both succeeded. `agentVersion` is currently the placeholder `0.1.0-dev`.
- `host.heartbeat` `{status?:"degraded", leases:[{leaseId, wispContractId, status}], load:{cpu:0, mem:0, running}, capability?}` every 15s. `leases` excludes ended-pending entries; `running` is its length; `cpu`/`mem` are always 0 today.
- `lease.accepted` `{rid, leaseId, wispContractId, status}` followed immediately by an unsolicited `lease.ready` `{leaseId}` (wisp provisions synchronously).
- `lease.failed` `{rid, leaseId, code?:"at_capacity", error}`.
- `lease.released` `{rid, leaseId}`.
- `lease.ended` `{leaseId, reason:"expired"|"lost"}` (unsolicited, durable across reconnects). `"expired"` = wisp explicitly reported the contract expired (status `"expired"` / `ttl_seconds_remaining <= 0`) OR the contract vanished (404 / non-explicit terminal status) at/past the stored `expires_at`. `"lost"` = the contract vanished well before its stored `expires_at`, or no `expires_at` is known. Upstream maps `"expired"` to its `expired` bucket and every other reason (including `"lost"`) to `container_lost`.
- `exec.result` `{rid, stdout, stderr, exit_code}`; a non-zero exit code is a normal result.
- `exec.opened` `{rid, sid}` then binary output frames, ending in `exec.exit` `{sid, exit_code}` on a clean exit or `stream.closed` `{sid, reason:"exec_error"|"flow_violation"}` on failure.
- `shell.opened` `{rid, sid}` then binary stdout frames; `stream.credit` `{sid, bytes}` as stdin is drained into the PTY (batched); `stream.closed` `{sid, reason}` with reason `eof` (shell exited or write failed), `closed` (peer asked), `open_failed` (unknown lease or dial failed), or `flow_violation` (peer over-granted credit).
- `file.opened` `{rid, sid, size?}` in reply to a `file.read`, then the file bytes as binary frames on channel 1 (stdout) tagged with the sid, ending in `file.eof` `{sid}` on a clean end-of-body. `size` mirrors the wisp response's `Content-Length` when set and is omitted when the length is unknown (chunked). A mid-stream failure (wisp body read error, flow violation) tears the stream down with `stream.closed` `{sid, reason:"wisp_error"|"flow_violation"}`.
- `error` `{rid?, code, message}` with `code` `unknown_lease` (exec/release/exec.open on an unmapped lease), `not_found` (file.read for an unknown lease, or wisp answered 404 with no such file / directory / symlink), `file_too_large` (wisp answered 413; the file exceeds the download cap), or `wisp_error` (wisp call failed).

Manager to agent:

- `hello.ack` `{proto:1, sessionId, pingIntervalMs, maxFrameBytes, initialWindowBytes, graceSeconds}`; must be the first frame after `hello` (15s handshake read timeout) and its `proto` must match. `initialWindowBytes` sets the per-stream send window (default 262144 when absent).
- `lease.create` `{rid, leaseId, image, network, resources:{cpus, memory_mb, pids, gpus}, ttl_seconds, userdata, isolation?, env?, files?}`. Forwarded to `POST /contracts` verbatim plus `external_id` = `leaseId`. `files` is an OPTIONAL array of `{path, content_base64}` entries wisp writes into the container after start and before userdata runs so the userdata script can read them; the agent forwards the array verbatim and enforces no caps of its own (wisp is the enforcer: at most 16 files, 1 MiB total decoded across all files, absolute unix-style paths, no `..`, no backslash, path at most 256 chars, unique per request, valid base64; violations come back as `lease.failed` with the wisp validation message).
- `lease.release` `{rid, leaseId}`.
- `exec.run` `{rid, leaseId, command}` (`command` is a single shell command string).
- `exec.open` `{rid, sid, leaseId, command}` (streams via wisp `POST /contracts/{id}/exec?stream=1` SSE).
- `shell.open` `{rid, sid, leaseId, cols, rows}` (wisp shell WebSocket at `/contracts/{id}/shell?token=<contract token>`); `shell.resize` `{sid, cols, rows}` is accepted but is a no-op because wisp has no resize control.
- `file.read` `{rid, sid, leaseId, path}` streams a single lease file back over the tunnel. The agent resolves the lease to its wisp contract and calls wisp `GET /contracts/{id}/files?path=<path>` with the per-contract token (falling back to the app token when a per-contract token is absent, matching wisp's per-contract-GET auth rule); it answers `file.opened{rid, sid, size?}` (size from wisp's `Content-Length` when present, else omitted), pipes the response body through the same per-stream credit-flow / 32 KiB binary framing streaming exec uses, and terminates with `file.eof{sid}`. Errors map to the rid error frame: wisp `404` → `not_found`, wisp `413` → `file_too_large`, anything else → `wisp_error`; an unknown lease answers with `not_found`. The whole file never lives in agent memory: the body is streamed straight through in MaxPayload-bounded chunks.
- `stream.credit` `{sid, bytes}`, `stream.close` `{sid}`.
- `error` frames are logged. `capability.update` is defined as a type but neither sent nor handled. Inbound `hello`/`hello.ack`/`host.heartbeat` after the handshake are ignored.

Reconnect order on every connection: dial with the host token, resync the lease map from wisp `GET /contracts` and probe the host capability with wisp `GET /images` (both gate `hello`; both retry up to 5 times with a 100ms doubling to 2s exponential backoff before the agent drops the WebSocket and redials, so a broken hello, whether an empty lease list or a fabricated isolation block, never reaches the manager), send `hello`, wait for `hello.ack`, flush any pending `lease.ended` frames, then serve until the peer drops. The TTL poller runs for the whole process lifetime, independent of the tunnel.

## Layout

```
cmd/wisp-agent/        entrypoint (flags -> config -> agent)
internal/config/       flag/env config + validation
internal/tunnel/       tunnel wire types: control-frame constants, typed JSON messages, binary-frame codec (TUNNEL.md in wisper-api)
internal/agent/        the dial + handshake + reconnect lifecycle, the wisp bridge, shell/exec streams, flow control
internal/wisp/         HTTP/WS/SSE client for the local wisp broker (contracts, exec, streaming exec, shell, /images)
internal/version/      build identity advertised in hello (placeholder 0.1.0-dev)
```

## Develop

```sh
go build ./...
go vet ./...
go test ./...
```

## Limitations / TODO

- Lease `env` injection is plaintext (v1); hardening to a secret channel is tracked in the wisper-api docs/TUNNEL.md TODO.
- `shell.resize` is a no-op until wisp exposes a PTY resize control; the PTY keeps its default size.
- `host.heartbeat` `load.cpu` / `load.mem` are always 0; only `running` is real.
- `wispVersion` in `hello` is always `"unknown"` and `agentVersion` is not build-stamped yet.
- wisp contracts without an `external_id` (created outside the agent, or by an older agent) are excluded from the lease map at resync.

## Container

```sh
docker build -t wisp-agent .
docker run --rm --network host wisp-agent \
  --manager wss://<wisper-host>/agent --host-token <host agent token> --wisp-token <wisp app token>
```

The image is `distroless/static` running as non-root with `/wisp-agent` as the entrypoint; pass flags or `WISP_AGENT_*` env vars as usual. Because `--wisp` defaults to `http://127.0.0.1:8080`, the container needs host networking (or an explicit `--wisp` pointing at a reachable wisp) to find the broker.
