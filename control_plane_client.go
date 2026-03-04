package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

type ControlPlaneClient struct {
	cfg    Config
	http   *http.Client
	logger *log.Logger
}

func NewControlPlaneClient(cfg Config, logger *log.Logger) *ControlPlaneClient {
	return &ControlPlaneClient{
		cfg: cfg,
		http: &http.Client{
			Timeout: 8 * time.Second,
		},
		logger: logger,
	}
}

// Matches your Spring internal DTOs
type DesiredStateResponse struct {
	GatewayCode   string          `json:"gatewayCode"`
	InterfaceName string          `json:"interfaceName"`
	Peers         []PeerConfigDto `json:"peers"`
}

type PeerConfigDto struct {
	PublicKey  string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIps"`
	Revoked    bool     `json:"revoked"`
}

type GatewayHeartbeatRequest struct {
	CurrentLoad int  `json:"currentLoad"`
	Capacity    int  `json:"capacity"`
	Active      bool `json:"active"`
}

func (c *ControlPlaneClient) FetchDesiredState(ctx context.Context) (DesiredStateResponse, error) {
	var out DesiredStateResponse
	url := fmt.Sprintf("%s/internal/v1/gateways/%s/desired-state", c.cfg.ControlPlaneURL, c.cfg.GatewayID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return out, err
	}
	c.attachAuth(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return out, fmt.Errorf("desired-state http %d", resp.StatusCode)
	}

	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *ControlPlaneClient) SendHeartbeat(ctx context.Context, hb GatewayHeartbeatRequest) error {
	url := fmt.Sprintf("%s/internal/v1/gateways/%s/heartbeat", c.cfg.ControlPlaneURL, c.cfg.GatewayID)

	body, _ := json.Marshal(hb)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.attachAuth(req)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("heartbeat http %d", resp.StatusCode)
	}
	return nil
}

func (c *ControlPlaneClient) attachAuth(req *http.Request) {
	// optional future-hardening (shared secret until you add mTLS)
	if c.cfg.AuthToken != "" {
		req.Header.Set("X-Gateway-Token", c.cfg.AuthToken)
	}
}
