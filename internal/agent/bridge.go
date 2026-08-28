package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// Bridge lifecycle tuning.
const (
	// leasePollInterval is how often the bridge polls wisp for TTL expiry.
	leasePollInterval = 30 * time.Second
)

// leaseState is the bridge's record of one live lease → wisp contract mapping.
// endedReason is non-empty when the lease has ended locally but the upstream
// lease.ended frame has not yet been delivered (tunnel down at the poll tick):
// the entry is retained so a later flush can deliver it, and is excluded from
// the heartbeat's live-lease list.
type leaseState struct {
	contractID    string
	contractToken string
	status        string
	endedReason   string
}

// leaseReporter is the optional interface a FrameHandler implements to supply the
// current lease list for host.heartbeat frames.
type leaseReporter interface {
	Leases() []tunnel.LeaseStatus
}

// Bridge is the real FrameHandler: it maps inbound lease/exec tunnel frames onto
// the local wisp broker's HTTP API and replies on the current connection. All
// wisp work runs off the read pump (in goroutines) so a slow broker call never
// blocks frame dispatch.
type Bridge struct {
	wisp   *wisp.Client
	logger *slog.Logger

	mu     sync.Mutex
	leases map[string]*leaseState
	// shells maps a stream sid to its live interactive-shell stream.
	shells map[uint32]*shellStream
	// execs maps a stream sid to its live streaming-exec stream.
	execs map[uint32]*execStream
	// initialWindowBytes is the per-stream send window from the hello.ack (§9);
	// 0 means "use the default".
	initialWindowBytes int

	senderMu sync.Mutex
	sender   FrameSender

	// flushMu serializes deliveries of ended-pending leases so a session-start
	// flush and a poll-tick flush cannot race and double-send the same
	// lease.ended (or double-delete the same entry).
	flushMu sync.Mutex

	pollInterval time.Duration
	// Per-call timeouts for the wisp broker calls, injected from config.
	createTimeout time.Duration
	execTimeout   time.Duration
	deleteTimeout time.Duration
	getTimeout    time.Duration
}

// NewBridge constructs a Bridge over the given wisp client.
func NewBridge(cfg config.Config, wispClient *wisp.Client, logger *slog.Logger) *Bridge {
	return &Bridge{
		wisp:          wispClient,
		logger:        logger,
		leases:        make(map[string]*leaseState),
		shells:        make(map[uint32]*shellStream),
		execs:         make(map[uint32]*execStream),
		pollInterval:  leasePollInterval,
		createTimeout: durationOr(cfg.WispCreateTimeout, config.DefaultWispCreateTimeout),
		execTimeout:   durationOr(cfg.WispExecTimeout, config.DefaultWispExecTimeout),
		deleteTimeout: durationOr(cfg.WispDeleteTimeout, config.DefaultWispDeleteTimeout),
		getTimeout:    durationOr(cfg.WispGetTimeout, config.DefaultWispGetTimeout),
	}
}

// durationOr returns d when it is positive, otherwise the fallback. It guards
// against a zero-valued Config (e.g. in tests) leaving a call with an
// already-expired timeout.
func durationOr(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}

// SetSender records the FrameSender for the active session so the bridge can push
// unsolicited frames (e.g. lease.ended). The agent calls this on each handshake
// and clears it (nil) when the session ends. When a new session comes up, any
// lease.ended frames the previous session could not deliver are flushed on a
// background goroutine — so an expired lease detected while the tunnel was down
// is honestly reported to the manager on the next reconnect.
func (b *Bridge) SetSender(s FrameSender) {
	b.senderMu.Lock()
	b.sender = s
	b.senderMu.Unlock()
	if s != nil {
		go b.flushPendingEnded(s)
	}
}

func (b *Bridge) activeSender() FrameSender {
	b.senderMu.Lock()
	defer b.senderMu.Unlock()
	return b.sender
}

// HandleControl routes a lease/exec control frame. Parsing happens inline; the
// wisp call runs in a goroutine and replies via the captured sender.
func (b *Bridge) HandleControl(sender FrameSender, env tunnel.Envelope, raw []byte) {
	switch env.Type {
	case tunnel.TypeLeaseCreate:
		var msg tunnel.LeaseCreate
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed lease.create", "error", err)
			return
		}
		go b.handleLeaseCreate(sender, msg)
	case tunnel.TypeExecRun:
		var msg tunnel.ExecRun
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed exec.run", "error", err)
			return
		}
		go b.handleExecRun(sender, msg)
	case tunnel.TypeExecOpen:
		var msg tunnel.ExecOpen
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed exec.open", "error", err)
			return
		}
		go b.handleExecOpen(sender, msg)
	case tunnel.TypeLeaseRelease:
		var msg tunnel.LeaseRelease
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed lease.release", "error", err)
			return
		}
		go b.handleLeaseRelease(sender, msg)
	case tunnel.TypeShellOpen:
		var msg tunnel.ShellOpen
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed shell.open", "error", err)
			return
		}
		go b.handleShellOpen(sender, msg)
	case tunnel.TypeShellResize:
		var msg tunnel.ShellResize
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed shell.resize", "error", err)
			return
		}
		b.handleShellResize(msg)
	case tunnel.TypeStreamCredit:
		var msg tunnel.StreamCredit
		if err := json.Unmarshal(raw, &msg); err != nil {
			b.logger.Warn("drop malformed stream.credit", "error", err)
			return
		}
		b.handleStreamCredit(msg)
	case tunnel.TypeStreamClose:
		// stream.close carries only the sid (on the envelope).
		b.handleStreamClose(env.Sid)
	default:
		b.logger.Debug("unhandled control frame", "t", env.Type, "rid", env.Rid, "sid", env.Sid)
	}
}

// HandleBinary routes an inbound binary stream frame. Channel 0 (stdin) carries
// PTY input for an interactive shell; it is routed to the owning stream by sid.
// No other inbound channel is defined (streaming exec has no stdin), so any
// other channel is logged and dropped.
func (b *Bridge) HandleBinary(_ FrameSender, frame tunnel.BinaryFrame) {
	if frame.Channel == tunnel.ChannelStdin {
		b.routeStdin(frame)
		return
	}
	b.logger.Debug("unhandled binary frame", "channel", frame.Channel, "sid", frame.Sid, "bytes", len(frame.Data))
}

func (b *Bridge) handleLeaseCreate(sender FrameSender, msg tunnel.LeaseCreate) {
	ctx, cancel := context.WithTimeout(context.Background(), b.createTimeout)
	defer cancel()

	resp, err := b.wisp.CreateContract(ctx, wisp.CreateContractRequest{
		TTLSeconds: msg.TTLSeconds,
		Image:      msg.Image,
		Network:    msg.Network,
		Resources: wisp.Resources{
			CPUs:     msg.Resources.CPUs,
			MemoryMB: msg.Resources.MemoryMB,
			Pids:     msg.Resources.Pids,
			Gpus:     msg.Resources.Gpus,
		},
		Userdata:  msg.Userdata,
		Isolation: msg.Isolation,
		Env:       msg.Env,
		// Persist the Wisper lease id on the wisp side so a fresh agent process
		// can rebuild its lease map from GET /contracts after a restart, instead
		// of falsely reporting an empty live-lease set on the first heartbeat.
		ExternalID: msg.LeaseID,
	})
	if err != nil {
		b.logger.Warn("lease.create failed", "leaseId", msg.LeaseID, "error", err)
		// A host-at-capacity rejection (wisp POST /contracts → HTTP 409) carries a
		// machine-readable code so the manager maps it to its own at_capacity
		// error instead of a generic upstream failure. Any other non-2xx keeps the
		// codeless failure frame. The agent stays marketplace-blind; wisp enforces.
		code := ""
		var apiErr *wisp.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
			code = "at_capacity"
		}
		b.send(sender, tunnel.NewLeaseFailed(msg.Rid, msg.LeaseID, code, err.Error()))
		return
	}

	b.mu.Lock()
	b.leases[msg.LeaseID] = &leaseState{
		contractID:    resp.ContractID,
		contractToken: resp.Token,
		status:        resp.Status,
	}
	b.mu.Unlock()

	// wisp provisions synchronously, so the lease is immediately runnable.
	b.send(sender, tunnel.NewLeaseAccepted(msg.Rid, msg.LeaseID, resp.ContractID, resp.Status))
	b.send(sender, tunnel.NewLeaseReady(msg.LeaseID))
}

func (b *Bridge) handleExecRun(sender FrameSender, msg tunnel.ExecRun) {
	b.mu.Lock()
	ls, ok := b.leases[msg.LeaseID]
	b.mu.Unlock()
	if !ok {
		b.sendError(sender, msg.Rid, "unknown_lease", "no such lease: "+msg.LeaseID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), b.execTimeout)
	defer cancel()

	resp, err := b.wisp.Exec(ctx, ls.contractID, ls.contractToken, msg.Command)
	if err != nil {
		// A transport/HTTP failure is an error frame; a non-zero command exit is
		// a normal exec.result handled below.
		b.logger.Warn("exec.run wisp error", "leaseId", msg.LeaseID, "error", err)
		b.sendError(sender, msg.Rid, "wisp_error", err.Error())
		return
	}
	b.send(sender, tunnel.NewExecResult(msg.Rid, resp.Stdout, resp.Stderr, resp.ExitCode))
}

func (b *Bridge) handleLeaseRelease(sender FrameSender, msg tunnel.LeaseRelease) {
	b.mu.Lock()
	ls, ok := b.leases[msg.LeaseID]
	b.mu.Unlock()
	if !ok {
		b.sendError(sender, msg.Rid, "unknown_lease", "no such lease: "+msg.LeaseID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), b.deleteTimeout)
	defer cancel()
	err := b.wisp.DeleteContract(ctx, ls.contractID, ls.contractToken)
	if err != nil {
		// wisp already gone (404) is release-success on the agent side — the
		// container is not running any more. Any other failure keeps the lease
		// in the map so the manager can retry, and surfaces an error frame
		// instead of a fabricated lease.released that would leave the manager
		// convinced the container is torn down.
		var apiErr *wisp.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			b.logger.Warn("lease.release wisp delete failed; keeping lease for retry",
				"leaseId", msg.LeaseID, "error", err)
			b.sendError(sender, msg.Rid, "wisp_error", err.Error())
			return
		}
	}

	b.mu.Lock()
	delete(b.leases, msg.LeaseID)
	b.mu.Unlock()
	b.send(sender, tunnel.NewLeaseReleased(msg.Rid, msg.LeaseID))
}

// Leases returns the current lease list for host.heartbeat frames.
// Ended-pending entries (retained only so a queued lease.ended can be delivered
// on the next reconnect) are excluded — the manager must not see them as live.
func (b *Bridge) Leases() []tunnel.LeaseStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]tunnel.LeaseStatus, 0, len(b.leases))
	for id, ls := range b.leases {
		if ls.endedReason != "" {
			continue
		}
		out = append(out, tunnel.LeaseStatus{
			LeaseID:        id,
			WispContractID: ls.contractID,
			Status:         ls.status,
		})
	}
	return out
}

// Resync rebuilds the lease map from the local wisp broker's live contract set.
// It is called at every session start, after the WebSocket connects but before
// the hello is sent, so the first host.heartbeat reflects the true live-lease
// set even after an agent restart (the alternative is upstream ending every
// active lease as container_lost the moment we report an empty list). A
// contract without an external_id cannot be mapped to a Wisper lease and is
// logged and skipped; the caller is responsible for retrying on error.
func (b *Bridge) Resync(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, b.getTimeout)
	defer cancel()

	contracts, err := b.wisp.ListContracts(callCtx)
	if err != nil {
		return err
	}

	next := make(map[string]*leaseState, len(contracts))
	for _, c := range contracts {
		if c.ExternalID == "" {
			// Not agent-created (or created by an older agent that did not tag);
			// there is no Wisper lease id to bind it to. Log so operators can spot
			// stale/foreign contracts, and drop it from the reported lease set.
			b.logger.Warn("wisp contract has no external_id; excluding from lease map",
				"contractId", c.ID, "status", c.Status)
			continue
		}
		next[c.ExternalID] = &leaseState{
			contractID:    c.ID,
			contractToken: c.Token,
			status:        c.Status,
		}
	}

	b.mu.Lock()
	// Preserve ended-pending entries across a resync: wisp's ListContracts
	// only returns non-terminal contracts, so an ended-pending lease is not in
	// `next`. Dropping it here would silently swallow the lease.ended the
	// bridge still owes upstream once the tunnel comes back.
	for id, ls := range b.leases {
		if ls.endedReason != "" {
			next[id] = ls
		}
	}
	b.leases = next
	b.mu.Unlock()
	b.logger.Info("wisp lease map resynced", "leases", len(next), "contracts", len(contracts))
	return nil
}

// Poll runs the TTL-expiry poller until ctx is canceled.
func (b *Bridge) Poll(ctx context.Context) {
	interval := b.pollInterval
	if interval <= 0 {
		interval = leasePollInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.checkExpiredLeases(ctx)
		}
	}
}

// checkExpiredLeases asks wisp about each tracked lease and:
//   - marks a lease as ended-pending when wisp reports it gone (404) or in a
//     terminal status / no TTL remaining — the entry is retained so the
//     lease.ended frame can be delivered later (on this tick if the tunnel is
//     up, or on the next SetSender if not). The reason surfaced upstream is
//     "expired" only when the contract actually expired / hit TTL 0; a 404 or
//     any other terminal status becomes "lost" (which upstream maps to
//     container_lost) since the agent cannot tell an out-of-band delete or a
//     failed container apart from a graceful expiry;
//   - refreshes a live lease's cached status with what wisp reports, so
//     Leases() (and thus host.heartbeat) does not lie with the create-time
//     value forever;
//   - leaves entries alone on transient failures for a future tick to retry.
//
// After the sweep the ended-pending set is flushed on the active sender, so a
// lease that transitions to ended while the tunnel is up is reported in the
// same tick it was detected.
func (b *Bridge) checkExpiredLeases(ctx context.Context) {
	b.mu.Lock()
	contractByLease := make(map[string]string, len(b.leases))
	for id, ls := range b.leases {
		if ls.endedReason != "" {
			// Already ended-pending: skip the GET (a 404 is expected and would
			// only re-set the same reason); the flush at the end retries delivery.
			continue
		}
		contractByLease[id] = ls.contractID
	}
	b.mu.Unlock()

	for leaseID, contractID := range contractByLease {
		callCtx, cancel := context.WithTimeout(ctx, b.getTimeout)
		resp, err := b.wisp.GetContract(callCtx, contractID)
		cancel()

		var apiErr *wisp.APIError
		switch {
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
			// 404 could be a TTL-triggered cleanup OR an out-of-band delete;
			// the agent cannot tell them apart, so report "lost" (mapped
			// upstream to container_lost) rather than falsely claim TTL expiry.
			b.markEnded(leaseID, "lost")
		case err != nil:
			// Transient failure: leave the lease in place and retry next tick.
			continue
		default:
			if reason, ended := contractEndedReason(resp); ended {
				b.markEnded(leaseID, reason)
			} else {
				b.refreshStatus(leaseID, resp.Status)
			}
		}
	}

	b.flushPendingEnded(b.activeSender())
}

// markEnded flips a live lease to ended-pending with the given reason, leaving
// the entry in place so a lease.ended frame can be delivered later.
func (b *Bridge) markEnded(leaseID, reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ls, ok := b.leases[leaseID]; ok && ls.endedReason == "" {
		ls.endedReason = reason
	}
}

// refreshStatus writes wisp's freshly-fetched contract status back into the
// lease map so Leases() (and the heartbeat) reports wisp's current view rather
// than the value captured at lease.create time.
func (b *Bridge) refreshStatus(leaseID, status string) {
	if status == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ls, ok := b.leases[leaseID]; ok && ls.endedReason == "" {
		ls.status = status
	}
}

// flushPendingEnded delivers lease.ended for every ended-pending entry using
// sender; only leases whose send succeeds are dropped from the map. A nil
// sender is a no-op — the entries stay pending until the next flush attempt.
// Serialized by flushMu so a session-start flush and a poll-tick flush cannot
// race and double-send the same lease.ended.
func (b *Bridge) flushPendingEnded(sender FrameSender) {
	if sender == nil {
		return
	}
	b.flushMu.Lock()
	defer b.flushMu.Unlock()

	b.mu.Lock()
	pending := make(map[string]string, len(b.leases))
	for id, ls := range b.leases {
		if ls.endedReason != "" {
			pending[id] = ls.endedReason
		}
	}
	b.mu.Unlock()

	for id, reason := range pending {
		if err := sender.SendControl(tunnel.NewLeaseEnded(id, reason)); err != nil {
			b.logger.Warn("deliver ended lease failed; will retry", "leaseId", id, "error", err)
			continue
		}
		b.mu.Lock()
		if ls, ok := b.leases[id]; ok && ls.endedReason == reason {
			delete(b.leases, id)
		}
		b.mu.Unlock()
	}
}

// contractEndedReason inspects a GET /contracts/{id} response and reports
// whether the contract is no longer usable, and if so which reason to surface
// upstream in lease.ended. Only an explicit wisp "expired" status or an
// explicit non-positive ttl_seconds_remaining counts as "expired"; any other
// terminal status ("failed", "released", ...) becomes "lost", matching the
// upstream mapping (expired -> expired, anything else -> container_lost).
//
// When ttl_seconds_remaining is absent from the response the lease is treated
// as still live (the pointer is nil): a wisp that ever stops emitting the
// field must not end every live lease on the next poll.
func contractEndedReason(resp wisp.GetContractResponse) (string, bool) {
	switch resp.Status {
	case "expired":
		return "expired", true
	case "ended", "gone", "stopped", "dead", "released", "failed":
		return "lost", true
	}
	if resp.TTLSecondsRemaining != nil && *resp.TTLSecondsRemaining <= 0 {
		return "expired", true
	}
	return "", false
}

func (b *Bridge) sendError(sender FrameSender, rid uint32, code, message string) {
	e := tunnel.NewError(code, message)
	e.Rid = rid
	b.send(sender, e)
}

func (b *Bridge) send(sender FrameSender, v any) {
	if sender == nil {
		b.logger.Warn("no active sender; dropping outbound frame")
		return
	}
	if err := sender.SendControl(v); err != nil {
		b.logger.Warn("send control frame failed", "error", err)
	}
}
