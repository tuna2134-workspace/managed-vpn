package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// KeyFileName is the file within the state directory holding the node's
	// WireGuard private key.
	KeyFileName = "private.key"
	// StateFileName is the file within the state directory holding node state.
	StateFileName = "state.json"
)

// State holds the persisted registration state of this VPN node.
type State struct {
	NodeID       string   `json:"node_id"`
	NodeToken    string   `json:"node_token,omitempty"`
	MeshIP       string   `json:"mesh_ip"`
	OrgCIDR      string   `json:"org_cidr"`
	DNSDomain    string   `json:"dns_domain,omitempty"`
	DNSEnabled   bool     `json:"dns_enabled"`
	DNSAddr      string   `json:"dns_addr,omitempty"`
	DNSResolvers []string `json:"dns_resolvers,omitempty"`
	TopologyMode string   `json:"topology_mode,omitempty"`
	IsHub        bool     `json:"is_hub"`
	IsExitNode   bool     `json:"is_exit_node"`
	ExitNodeID   string   `json:"exit_node_id"`
}

// KeyPath returns the path to the WireGuard private key in stateDir.
func KeyPath(stateDir string) string {
	return filepath.Join(stateDir, KeyFileName)
}

// StatePath returns the path to the persisted node state in stateDir.
func StatePath(stateDir string) string {
	return filepath.Join(stateDir, StateFileName)
}

// LoadState reads the persisted node state from stateDir. It returns an error
// wrapping os.ErrNotExist if no state has been saved yet.
func LoadState(stateDir string) (*State, error) {
	data, err := os.ReadFile(StatePath(stateDir))
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state file: %w", err)
	}
	return &st, nil
}

// SaveState persists the node state as JSON with 0600 permissions inside
// stateDir.
func SaveState(stateDir string, st *State) error {
	if st == nil {
		return fmt.Errorf("nil state")
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return fmt.Errorf("create state directory %q: %w", stateDir, err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(StatePath(stateDir), data, 0600); err != nil {
		return err
	}
	return nil
}

// ControlClient talks to the control plane VPN registration and sync APIs.
type ControlClient struct {
	ServerURL  string
	HTTPClient *http.Client
}

// NewControlClient creates a client for the given control plane base URL.
func NewControlClient(serverURL string) *ControlClient {
	return &ControlClient{
		ServerURL:  strings.TrimRight(serverURL, "/"),
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *ControlClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func (c *ControlClient) endpoint(path string) string {
	return strings.TrimRight(c.ServerURL, "/") + path
}

type apiError struct {
	Error string `json:"error"`
}

func decodeError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var e apiError
	if json.Unmarshal(body, &e) == nil && strings.TrimSpace(e.Error) != "" {
		return fmt.Errorf("control plane returned %s: %s", resp.Status, e.Error)
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return fmt.Errorf("control plane returned %s", resp.Status)
	}
	return fmt.Errorf("control plane returned %s: %s", resp.Status, text)
}

func (c *ControlClient) doJSON(ctx context.Context, method, path, bearer string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), body)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// Register calls POST /api/v1/vpn/register.
func (c *ControlClient) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	var resp RegisterResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/vpn/register", "", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Sync calls POST /api/v1/vpn/sync using the node bearer token.
func (c *ControlClient) Sync(ctx context.Context, token string, req SyncRequest) (*SyncResponse, error) {
	var resp SyncResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/vpn/sync", token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
