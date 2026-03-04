package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type WireGuardApplier struct {
	cfg    Config
	client *wgctrl.Client
	logger *log.Logger
}

type ApplyResult struct {
	Updated         int
	Removed         int
	ActivePeerCount int
}

func NewWireGuardApplier(cfg Config, logger *log.Logger) (*WireGuardApplier, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	return &WireGuardApplier{cfg: cfg, client: c, logger: logger}, nil
}

func (w *WireGuardApplier) Sync(ctx context.Context, ds DesiredStateResponse) (ApplyResult, error) {
	var res ApplyResult

	dev, err := w.client.Device(w.cfg.WGInterface)
	if err != nil {
		return res, fmt.Errorf("wg device %s not found or not accessible: %w", w.cfg.WGInterface, err)
	}

	current := map[string]wgtypes.Peer{}
	for _, p := range dev.Peers {
		current[p.PublicKey.String()] = p
	}

	desired := map[string]PeerConfigDto{}
	for _, p := range ds.Peers {
		desired[p.PublicKey] = p
	}

	var peerCfgs []wgtypes.PeerConfig

	// Add/update desired (skip revoked => removed)
	for pub, p := range desired {
		key, err := wgtypes.ParseKey(pub)
		if err != nil {
			w.logger.Printf("skip invalid pubkey=%s err=%v", pub, err)
			continue
		}

		if p.Revoked {
			// remove if exists
			if _, ok := current[pub]; ok {
				peerCfgs = append(peerCfgs, wgtypes.PeerConfig{
					PublicKey: key,
					Remove:    true,
				})
				res.Removed++
			}
			continue
		}

		allowed, err := parseCIDRs(p.AllowedIPs)
		if err != nil {
			w.logger.Printf("skip pubkey=%s invalid allowedIps err=%v", pub, err)
			continue
		}

		peerCfgs = append(peerCfgs, wgtypes.PeerConfig{
			PublicKey:         key,
			AllowedIPs:        allowed,
			ReplaceAllowedIPs: true,
			// Optional: helps clients behind NAT stay alive
			// PersistentKeepaliveInterval: ptrDurationSeconds(25),
		})

		// Count update if new or allowedIPs differ
		if cur, ok := current[pub]; !ok || !sameAllowedIPs(cur.AllowedIPs, allowed) {
			res.Updated++
		}
	}

	// Remove peers that are currently present but not in desired set
	for pub := range current {
		if _, ok := desired[pub]; !ok {
			key, err := wgtypes.ParseKey(pub)
			if err != nil {
				continue
			}
			peerCfgs = append(peerCfgs, wgtypes.PeerConfig{
				PublicKey: key,
				Remove:    true,
			})
			res.Removed++
		}
	}

	// Apply in one shot (idempotent-ish)
	if len(peerCfgs) > 0 {
		cfg := wgtypes.Config{Peers: peerCfgs}
		if err := w.client.ConfigureDevice(w.cfg.WGInterface, cfg); err != nil {
			return res, fmt.Errorf("configure device failed: %w", err)
		}
	}

	// Re-read to compute active peers count (or use desired count excluding revoked)
	dev2, err := w.client.Device(w.cfg.WGInterface)
	if err != nil {
		return res, nil
	}
	res.ActivePeerCount = len(dev2.Peers)

	return res, nil
}

func parseCIDRs(cidrs []string) ([]net.IPNet, error) {
	var out []net.IPNet
	for _, s := range cidrs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("bad cidr %s: %w", s, err)
		}
		out = append(out, *n)
	}
	return out, nil
}

func sameAllowedIPs(a []net.IPNet, b []net.IPNet) bool {
	// Compare in stable order
	aa := make([]string, 0, len(a))
	for _, x := range a {
		aa = append(aa, x.String())
	}
	bb := make([]string, 0, len(b))
	for _, x := range b {
		bb = append(bb, x.String())
	}
	sort.Strings(aa)
	sort.Strings(bb)
	if len(aa) != len(bb) {
		return false
	}
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// func ptrDurationSeconds(sec int) *time.Duration {
// 	d := time.Duration(sec) * time.Second
// 	return &d
// }
