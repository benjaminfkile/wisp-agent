// Package control serves the wisp-agent's loopback control API: a small
// stdlib-only (net/http) HTTP server, bound to 127.0.0.1, that a local browser
// UI and scripts drive to configure the agent, register the host, and connect or
// disconnect the tunnel.
//
// Security posture:
//   - The listener binds 127.0.0.1 only — never 0.0.0.0 — so it is unreachable
//     off-box.
//   - A random URL-path token, generated at startup, prefixes every /api route.
//     Other local processes/users cannot guess it, so loopback alone does not
//     grant access. The full base URL (including the token) is logged once.
//   - Secrets (the host/agent token, the wisp token, the registration API key)
//     are never echoed in a response body and never written to a log line. The
//     config endpoint reports only booleans for whether a secret is set.
package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/agent"
	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/manager"
)

// wispProbeTimeout bounds the local wisp reachability probe made for /api/status.
const wispProbeTimeout = 3 * time.Second

// managerCallTimeout bounds a self-registration call to the manager.
const managerCallTimeout = 20 * time.Second

// maxBodyBytes caps a control request body; the control API only ever receives
// small JSON documents.
const maxBodyBytes = 1 << 20

// Supervisor is the tunnel connection lifecycle the control server drives.
// *agent.Supervisor satisfies it; tests inject a stub.
type Supervisor interface {
	Start()
	Stop()
	State() agent.State
}

// Server is the loopback control HTTP server.
type Server struct {
	store   *Store
	sup     Supervisor
	manager *manager.Client
	logger  *slog.Logger

	// token is the random URL-path prefix required on every /api route.
	token string
	// hostID identifies this machine (its OS hostname), reported in /api/status.
	hostID string
	// httpClient probes local wisp reachability for /api/status.
	httpClient *http.Client

	handler http.Handler
}

// New builds a control Server. mgr may be nil, in which case a default manager
// client is used. logger may be nil.
func New(store *Store, sup Supervisor, mgr *manager.Client, logger *slog.Logger) *Server {
	if mgr == nil {
		mgr = manager.NewClient(nil)
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	s := &Server{
		store:      store,
		sup:        sup,
		manager:    mgr,
		logger:     logger,
		token:      randomToken(),
		hostID:     host,
		httpClient: &http.Client{Timeout: wispProbeTimeout},
	}
	s.handler = s.routes()
	return s
}

// PathPrefix returns the leading URL path segment ("/<token>") that guards every
// /api route. It is exported for tests.
func (s *Server) PathPrefix() string { return "/" + s.token }

// Handler returns the server's HTTP handler, for embedding in httptest.
func (s *Server) Handler() http.Handler { return s.handler }

// BaseURL is the full loopback base URL (including the guard token) for the given
// bound port.
func (s *Server) BaseURL(port int) string {
	return fmt.Sprintf("http://127.0.0.1:%d/%s", port, s.token)
}

// ListenAndServe binds 127.0.0.1:port (loopback only, never 0.0.0.0) and serves
// the control API until the listener is closed or an error occurs. It logs the
// full base URL — including the guard token — exactly once at startup.
func (s *Server) ListenAndServe(port int) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("control: listen on loopback port %d: %w", port, err)
	}
	s.logger.Info("control server listening", "url", s.BaseURL(port))
	srv := &http.Server{Handler: s.handler}
	return srv.Serve(ln)
}

// routes wires the token-prefixed /api routes. Go 1.22 method+pattern matching
// yields a 405 for the wrong method and a 404 for the wrong (or missing) token.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	p := s.PathPrefix()
	mux.HandleFunc("GET "+p+"/api/status", s.handleStatus)
	mux.HandleFunc("GET "+p+"/api/config", s.handleGetConfig)
	mux.HandleFunc("POST "+p+"/api/config", s.handlePostConfig)
	mux.HandleFunc("POST "+p+"/api/register", s.handleRegister)
	mux.HandleFunc("POST "+p+"/api/token", s.handleToken)
	mux.HandleFunc("POST "+p+"/api/connect", s.handleConnect)
	mux.HandleFunc("POST "+p+"/api/disconnect", s.handleDisconnect)
	mux.HandleFunc("POST "+p+"/api/deregister", s.handleDeregister)
	return mux
}

// --- response/request shapes ---------------------------------------------------

// statusResponse is the GET /api/status body.
type statusResponse struct {
	Connection agent.State `json:"connection"`
	ManagerURL string      `json:"managerUrl"`
	HostName   string      `json:"hostName"`
	HostID     string      `json:"hostId"`
	Wisp       wispStatus  `json:"wisp"`
}

// wispStatus reports local wisp reachability.
type wispStatus struct {
	URL       string `json:"url"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error,omitempty"`
}

// configView is the safe, secret-free projection of the persisted config. It
// never carries the raw host or wisp token — only booleans reporting whether
// each is set.
type configView struct {
	ManagerURL   string `json:"managerUrl"`
	WispURL      string `json:"wispUrl"`
	HostName     string `json:"hostName"`
	ControlPort  int    `json:"controlPort"`
	HasHostToken bool   `json:"hasHostToken"`
	HasWispToken bool   `json:"hasWispToken"`
}

// configUpdateRequest is the POST /api/config body. Every field is optional
// (pointer): a nil field is left unchanged, so callers patch only what they set.
type configUpdateRequest struct {
	ManagerURL *string `json:"managerUrl"`
	WispURL    *string `json:"wispUrl"`
	WispToken  *string `json:"wispToken"`
	HostName   *string `json:"hostName"`
}

// registerRequest is the POST /api/register body.
type registerRequest struct {
	APIKey string `json:"apiKey"`
	Name   string `json:"name"`
	Label  string `json:"label"`
}

// tokenRequest is the POST /api/token body.
type tokenRequest struct {
	HostToken string `json:"hostToken"`
}

// --- handlers ------------------------------------------------------------------

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	fc := s.store.Snapshot()
	reachable, probeErr := s.probeWisp(r, fc.WispURL)
	name := fc.HostName
	if name == "" {
		name = s.hostID
	}
	writeJSON(w, http.StatusOK, statusResponse{
		Connection: s.sup.State(),
		ManagerURL: fc.ManagerURL,
		HostName:   name,
		HostID:     s.hostID,
		Wisp: wispStatus{
			URL:       fc.WispURL,
			Reachable: reachable,
			Error:     probeErr,
		},
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.configView())
}

func (s *Server) handlePostConfig(w http.ResponseWriter, r *http.Request) {
	var req configUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.ManagerURL != nil && strings.TrimSpace(*req.ManagerURL) != "" {
		if err := validateManagerURL(*req.ManagerURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.store.Update(func(fc *config.FileConfig) {
		if req.ManagerURL != nil {
			fc.ManagerURL = strings.TrimSpace(*req.ManagerURL)
		}
		if req.WispURL != nil {
			fc.WispURL = strings.TrimSpace(*req.WispURL)
		}
		if req.WispToken != nil {
			fc.WispToken = *req.WispToken
		}
		if req.HostName != nil {
			fc.HostName = strings.TrimSpace(*req.HostName)
		}
	}); err != nil {
		s.logger.Error("persist config failed", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to persist config")
		return
	}
	writeJSON(w, http.StatusOK, s.configView())
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.APIKey) == "" {
		writeError(w, http.StatusBadRequest, "apiKey is required")
		return
	}

	fc := s.store.Snapshot()
	restBase, err := manager.RESTBase(fc.ManagerURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "manager URL is not configured or is invalid")
		return
	}

	name := req.Name
	if name == "" {
		name = fc.HostName
	}
	if name == "" {
		name = s.hostID
	}

	ctx, cancel := contextWithTimeout(r, managerCallTimeout)
	defer cancel()
	result, err := s.manager.RegisterHost(ctx, restBase, req.APIKey, manager.RegisterRequest{
		Name:  name,
		Label: req.Label,
	})
	if err != nil {
		// err carries only the HTTP status and manager message, never the API key.
		s.logger.Warn("host self-registration failed", "error", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	if err := s.store.Update(func(fc *config.FileConfig) {
		fc.HostToken = result.AgentToken
		if req.Name != "" {
			fc.HostName = req.Name
		}
	}); err != nil {
		s.logger.Error("persist agent token failed", "error", err)
		writeError(w, http.StatusInternalServerError, "registered but failed to persist agent token")
		return
	}

	// Never echo the agent token; return only the created host id.
	writeJSON(w, http.StatusOK, map[string]string{"hostId": result.HostID})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.HostToken) == "" {
		writeError(w, http.StatusBadRequest, "hostToken is required")
		return
	}
	if err := s.store.Update(func(fc *config.FileConfig) {
		fc.HostToken = strings.TrimSpace(req.HostToken)
	}); err != nil {
		s.logger.Error("persist host token failed", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to persist host token")
		return
	}
	writeJSON(w, http.StatusOK, s.configView())
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	s.sup.Start()
	writeJSON(w, http.StatusOK, s.sup.State())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	s.sup.Stop()
	writeJSON(w, http.StatusOK, s.sup.State())
}

func (s *Server) handleDeregister(w http.ResponseWriter, r *http.Request) {
	s.sup.Stop()
	if err := s.store.Update(func(fc *config.FileConfig) {
		fc.HostToken = ""
	}); err != nil {
		s.logger.Error("clear host token failed", "error", err)
		writeError(w, http.StatusInternalServerError, "disconnected but failed to clear host token")
		return
	}
	writeJSON(w, http.StatusOK, s.configView())
}

// --- helpers -------------------------------------------------------------------

// configView projects the current persisted config into its secret-free form.
func (s *Server) configView() configView {
	fc := s.store.Snapshot()
	return configView{
		ManagerURL:   fc.ManagerURL,
		WispURL:      fc.WispURL,
		HostName:     fc.HostName,
		ControlPort:  fc.ControlPort,
		HasHostToken: fc.HostToken != "",
		HasWispToken: fc.WispToken != "",
	}
}

// probeWisp reports whether the local wisp broker answers GET /images. It returns
// (reachable, "") on success and (false, reason) otherwise. The wisp URL is not a
// secret and GET /images is unauthenticated, so no token appears in the reason.
func (s *Server) probeWisp(r *http.Request, wispURL string) (bool, string) {
	if strings.TrimSpace(wispURL) == "" {
		return false, "no wisp URL configured"
	}
	ctx, cancel := contextWithTimeout(r, wispProbeTimeout)
	defer cancel()

	target := strings.TrimRight(wispURL, "/") + "/images"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, "invalid wisp URL"
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return false, "wisp unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("wisp /images returned %d", resp.StatusCode)
	}
	return true, ""
}

// validateManagerURL reports an error unless u is an absolute URL with a host and
// an http(s) or ws(s) scheme. The manager URL doubles as the tunnel dial URL
// (ws/wss) and the base for deriving the REST endpoint (http/https), so all four
// schemes are accepted.
func validateManagerURL(u string) error {
	parsed, err := url.Parse(strings.TrimSpace(u))
	if err != nil {
		return fmt.Errorf("manager URL is not a valid URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("manager URL must be an http(s) or ws(s) URL")
	}
	if parsed.Host == "" {
		return fmt.Errorf("manager URL must include a host")
	}
	return nil
}

// randomToken returns a URL-safe random path prefix used to guard the /api
// routes against other local processes and users.
func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is catastrophic; fail loudly rather than serve an
		// unguessable-but-actually-predictable token.
		panic("control: read random token: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// contextWithTimeout derives a timeout context from the request context.
func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// decodeJSON reads a size-capped JSON body into v.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	return json.NewDecoder(r.Body).Decode(v)
}
