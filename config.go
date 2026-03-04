package main

import (
	"os"
	"strconv"
	"time"
)

type Config struct {
	ControlPlaneURL   string
	GatewayID         string
	AuthToken         string // optional for future (e.g. X-Gateway-Token)
	SyncInterval      time.Duration
	WGInterface       string
	OutboundInterface string

	// Networking
	TunnelSubnetCIDR string // e.g. "10.8.0.0/24"
	Capacity         int

	// nftables
	NFTTableName string // e.g. "vpn"
}

func LoadConfig() Config {
	return Config{
		ControlPlaneURL:   mustEnv("CONTROL_PLANE_URL"),
		GatewayID:         mustEnv("GATEWAY_ID"),
		AuthToken:         os.Getenv("GATEWAY_TOKEN"),
		SyncInterval:      envDuration("SYNC_INTERVAL", 5*time.Second),
		WGInterface:       envStr("WG_INTERFACE", "wg0"),
		OutboundInterface: envStr("OUTBOUND_INTERFACE", "eth0"),
		TunnelSubnetCIDR:  envStr("TUNNEL_SUBNET", "10.8.0.0/24"),
		Capacity:          envInt("CAPACITY", 1000),
		NFTTableName:      envStr("NFT_TABLE", "vpn"),
	}
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		panic("missing env: " + k)
	}
	return v
}

func envStr(k, def string) string {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	return v
}

func envInt(k string, def int) int {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envDuration(k string, def time.Duration) time.Duration {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}
