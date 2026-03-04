package main

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
)

type NFTManager struct {
	cfg    Config
	logger *log.Logger
}

func NewNFTManager(cfg Config, logger *log.Logger) *NFTManager {
	return &NFTManager{cfg: cfg, logger: logger}
}

// EnsureRules creates an idempotent nftables setup for:
// - forwarding wg0 <-> outbound
// - NAT masquerade for tunnel subnet
//
// It is intentionally minimal. You can harden input/forward policies later.
func (n *NFTManager) EnsureRules(ctx context.Context) error {
	// Requires nft installed. If not installed, return a helpful error.
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft not found; install nftables (apt install nftables)")
	}

	table := n.cfg.NFTTableName

	// Create table inet vpn if missing
	if err := n.run(ctx, fmt.Sprintf("add table inet %s", table), true); err != nil {
		return err
	}

	// Create chains (ignore if exists)
	_ = n.run(ctx, fmt.Sprintf("add chain inet %s forward { type filter hook forward priority 0; policy accept; }", table), true)
	_ = n.run(ctx, fmt.Sprintf("add chain inet %s postrouting { type nat hook postrouting priority 100; policy accept; }", table), true)

	wg := n.cfg.WGInterface
	out := n.cfg.OutboundInterface
	subnet := n.cfg.TunnelSubnetCIDR

	// Forward rules (insert if not present; best-effort idempotence)
	// Accept wg -> outbound
	_ = n.ensureRule(ctx, fmt.Sprintf("inet %s forward", table),
		fmt.Sprintf("iifname \"%s\" oifname \"%s\" accept", wg, out))

	// Accept established outbound -> wg
	_ = n.ensureRule(ctx, fmt.Sprintf("inet %s forward", table),
		fmt.Sprintf("iifname \"%s\" oifname \"%s\" ct state established,related accept", out, wg))

	// NAT masquerade for tunnel subnet
	_ = n.ensureRule(ctx, fmt.Sprintf("inet %s postrouting", table),
		fmt.Sprintf("oifname \"%s\" ip saddr %s masquerade", out, subnet))

	return nil
}

func (n *NFTManager) ensureRule(ctx context.Context, chain string, rule string) error {
	// Check if rule exists
	parts := strings.Split(chain, " ")
	listArgs := append([]string{"list", "chain"}, parts...)
	listOut, err := n.nft(ctx, listArgs...)

	if err == nil && strings.Contains(listOut, rule) {
		return nil
	}
	// Add rule
	parts = strings.Split(chain, " ")
	cmd := append([]string{"add", "rule"}, parts...)
	cmd = append(cmd, strings.Fields(rule)...)

	return n.nftVoid(ctx, cmd...)
}

func (n *NFTManager) run(ctx context.Context, rule string, ignoreExists bool) error {
	// args := append([]string{"-f"}, "-")
	script := "flush ruleset\n" // DO NOT DO THIS in prod
	_ = script

	// Not using flush; keep safe. We'll run the rule directly.
	return n.nftVoid(ctx, strings.Fields(rule)...)
}

func (n *NFTManager) nft(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	b, err := cmd.CombinedOutput()

	if err != nil {
		return string(b), fmt.Errorf("nft %v failed: %v; out=%s", args, err, string(b))
	}

	return string(b), nil
}

func (n *NFTManager) nftVoid(ctx context.Context, args ...string) error {
	_, err := n.nft(ctx, args...)
	return err
}
