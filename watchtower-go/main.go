package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	rdk "github.com/qorechain/qorechain-rdk/packages/go"
)

func watchChain(ctx context.Context, restURL, rollupID string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	client := rdk.NewRestClient(restURL, http.DefaultClient)
	height, err := client.GetLatestHeight(reqCtx)
	if err != nil {
		return fmt.Errorf("get latest height: %w", err)
	}
	params, err := client.GetParams(reqCtx)
	if err != nil {
		return fmt.Errorf("get rdk params: %w", err)
	}

	out := map[string]any{
		"status":               "ONLINE",
		"restUrl":              restURL,
		"rollupId":             rollupID,
		"latestHeight":         height,
		"minStakeForRollup":    params.MinStakeForRollup,
		"defaultChallengeSecs": params.DefaultChallengeWindow,
		"maxDaBlobSize":        params.MaxDaBlobSize,
		"checkedAt":            time.Now().UTC().Format(time.RFC3339),
	}

	if rollup, rerr := client.GetRollup(reqCtx, rollupID); rerr == nil {
		out["rollup"] = rollup
		if batch, berr := client.GetLatestBatch(reqCtx, rollupID); berr == nil {
			out["latestBatch"] = batch
		}
		if anchor, aerr := client.GetLatestAnchor(reqCtx, rollup.LayerID); aerr == nil {
			out["latestAnchor"] = anchor
		}
	} else {
		out["rollupRegisteredOnChain"] = false
	}

	enc, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal watch output: %w", err)
	}
	fmt.Println(string(enc))
	return nil
}

func main() {
	verifyPath := flag.String("verify-artifact", "", "Path to a MedVaultBatchArtifact JSON file")
	watchMode := flag.Bool("watch", false, "Query live QoreChain testnet REST API for rollup status")
	rollupID := flag.String("rollup", "medvault-rollup", "Rollup ID to monitor")
	restURL := flag.String("rest", "https://api-testnet.qore.host", "QoreChain REST API endpoint")
	interval := flag.Duration("interval", 0, "Polling interval in --watch mode (0 = run once)")
	flag.Parse()

	if *verifyPath != "" {
		raw, err := os.ReadFile(*verifyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read artifact: %v\n", err)
			os.Exit(1)
		}
		var artifact MedVaultBatchArtifact
		if err := json.Unmarshal(raw, &artifact); err != nil {
			fmt.Fprintf(os.Stderr, "parse artifact: %v\n", err)
			os.Exit(1)
		}
		verdict := VerifyArtifact(artifact)
		enc, err := json.MarshalIndent(verdict, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal verdict: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(enc))
		if verdict.Verdict != "VERIFIED" {
			os.Exit(2)
		}
		return
	}

	if *watchMode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		if err := watchChain(ctx, *restURL, *rollupID); err != nil {
			fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
			os.Exit(1)
		}
		if *interval <= 0 {
			return
		}
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := watchChain(ctx, *restURL, *rollupID); err != nil {
					fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
				}
			}
		}
	}

	flag.Usage()
	os.Exit(1)
}
