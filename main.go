package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfg := LoadConfig()

	logger := log.New(os.Stdout, "[gateway-agent] ", log.LstdFlags|log.Lmicroseconds)

	httpClient := NewControlPlaneClient(cfg, logger)

	wg, err := NewWireGuardApplier(cfg, logger)
	if err != nil {
		logger.Fatalf("wireguard init failed: %v", err)
	}

	nft := NewNFTManager(cfg, logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Println("shutdown signal received")
		cancel()
	}()

	ticker := time.NewTicker(cfg.SyncInterval)
	defer ticker.Stop()

	logger.Printf("starting with controlPlane=%s gatewayId=%s wgIf=%s outboundIf=%s subnet=%s",
		cfg.ControlPlaneURL, cfg.GatewayID, cfg.WGInterface, cfg.OutboundInterface, cfg.TunnelSubnetCIDR)

	// Run one immediately
	runOnce(ctx, cfg, logger, httpClient, wg, nft)

	for {
		select {
		case <-ctx.Done():
			logger.Println("exiting")
			return
		case <-ticker.C:
			runOnce(ctx, cfg, logger, httpClient, wg, nft)
		}
	}
}

func runOnce(
	ctx context.Context,
	cfg Config,
	logger *log.Logger,
	cp *ControlPlaneClient,
	wg *WireGuardApplier,
	nft *NFTManager,
) {
	// Ensure forwarding/NAT rules exist (idempotent)
	if err := nft.EnsureRules(ctx); err != nil {
		logger.Printf("nft ensure rules error: %v", err)
		// continue; wg sync may still be useful
	}

	ds, err := cp.FetchDesiredState(ctx)
	if err != nil {
		logger.Printf("fetch desired-state error: %v", err)
		return
	}

	applyRes, err := wg.Sync(ctx, ds)
	if err != nil {
		logger.Printf("wireguard sync error: %v", err)
		return
	}

	// Heartbeat (best-effort)
	hb := GatewayHeartbeatRequest{
		CurrentLoad: applyRes.ActivePeerCount,
		Capacity:    cfg.Capacity,
		Active:      true,
	}
	if err := cp.SendHeartbeat(ctx, hb); err != nil {
		logger.Printf("heartbeat error: %v", err)
	}

	logger.Printf("sync ok: peersDesired=%d peersAppliedAddOrUpdate=%d peersRemoved=%d activePeers=%d",
		len(ds.Peers), applyRes.Updated, applyRes.Removed, applyRes.ActivePeerCount)
}
