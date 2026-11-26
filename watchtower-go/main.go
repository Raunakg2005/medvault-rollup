package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	rdk "github.com/qorechain/qorechain-rdk/packages/go"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			return d
		}
	}
	return fallback
}

func envTimeoutSecs(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return fallback
}

func loadArtifactFile(path string) (MedVaultBatchArtifact, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return MedVaultBatchArtifact{}, fmt.Errorf("read artifact %s: %w", path, err)
	}
	var artifact MedVaultBatchArtifact
	if err := json.Unmarshal(raw, &artifact); err != nil {
		return MedVaultBatchArtifact{}, fmt.Errorf("parse artifact %s: %w", path, err)
	}
	return artifact, nil
}

func saveCursorAtomic(cursorPath string, v AuditVerdict) error {
	if strings.TrimSpace(cursorPath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cursorPath), 0o755); err != nil {
		return err
	}
	payload := map[string]any{
		"rollupId":      v.RollupID,
		"chainId":       v.ChainID,
		"lastBatch":     v.BatchIndex,
		"verdict":       v.Verdict,
		"updatedAtUtc":  time.Now().UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	tmp := cursorPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cursorPath)
}

func sendFraudAlertWebhook(ctx context.Context, webhookURL string, httpTimeout time.Duration, verdict AuditVerdict) {
	if strings.TrimSpace(webhookURL) == "" || verdict.Verdict == "VERIFIED" {
		return
	}
	body, err := json.Marshal(verdict)
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "webhook request error: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: httpTimeout}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "webhook delivery error: %v\n", err)
		return
	}
	resp.Body.Close()
}

func watchChain(ctx context.Context, restURL, rollupID string, httpTimeout time.Duration) error {
	reqCtx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()

	httpClient := &http.Client{Timeout: httpTimeout}
	client := rdk.NewRestClient(restURL, httpClient)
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
	verifyChain := flag.String("verify-chain", "", "Comma-separated ordered list of batch artifact files to verify with continuity")
	watchMode := flag.Bool("watch", false, "Query live QoreChain testnet REST API for rollup status")
	rollupID := flag.String("rollup", envOrDefault("QORE_ROLLUP_ID", "medvault-rollup"), "Rollup ID to monitor")
	restURL := flag.String("rest", envOrDefault("QORE_REST_URL", "https://api-testnet.qore.host"), "QoreChain REST API endpoint")
	expectedPubKey := flag.String("expected-pubkey", envOrDefault("MEDVAULT_EXPECTED_SEQUENCER_PUBKEY_HEX", ""), "Pinned sequencer ML-DSA-87 public key hex")
	httpTimeout := flag.Duration("timeout", envTimeoutSecs("MEDVAULT_HTTP_TIMEOUT_SECS", 15*time.Second), "HTTP client timeout for watch/webhook calls")
	interval := flag.Duration("interval", envDuration("MEDVAULT_WATCH_INTERVAL", 0), "Polling interval in --watch mode (0 = run once)")
	webhookURL := flag.String("webhook", envOrDefault("MEDVAULT_ALERT_WEBHOOK_URL", ""), "Optional HTTP webhook URL invoked on FRAUD_ALERT")
	cursorFile := flag.String("cursor-file", envOrDefault("MEDVAULT_CURSOR_PATH", ""), "Optional JSON file path to persist last verified batch cursor")
	flag.Parse()

	if *verifyPath != "" {
		artifact, err := loadArtifactFile(*verifyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		verdict := VerifyArtifactWithOptions(artifact, VerifyOptions{
			ExpectedSequencerPubKeyHex: *expectedPubKey,
		})
		enc, err := json.MarshalIndent(verdict, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal verdict: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(enc))
		if verdict.Verdict == "VERIFIED" {
			_ = saveCursorAtomic(*cursorFile, verdict)
		} else {
			sendFraudAlertWebhook(context.Background(), *webhookURL, *httpTimeout, verdict)
			os.Exit(2)
		}
		return
	}

	if *verifyChain != "" {
		parts := strings.Split(*verifyChain, ",")
		verdicts := make([]AuditVerdict, 0, len(parts))
		var prev *MedVaultBatchArtifact
		allOk := true
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			artifact, err := loadArtifactFile(trimmed)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			v := VerifyArtifactWithOptions(artifact, VerifyOptions{
				ExpectedSequencerPubKeyHex: *expectedPubKey,
				PreviousArtifact:           prev,
			})
			verdicts = append(verdicts, v)
			if v.Verdict != "VERIFIED" {
				allOk = false
				sendFraudAlertWebhook(context.Background(), *webhookURL, *httpTimeout, v)
			} else {
				_ = saveCursorAtomic(*cursorFile, v)
			}
			curCopy := artifact
			prev = &curCopy
		}
		enc, _ := json.MarshalIndent(verdicts, "", "  ")
		fmt.Println(string(enc))
		if !allOk || len(verdicts) == 0 {
			os.Exit(2)
		}
		return
	}

	if *watchMode {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		if err := watchChain(ctx, *restURL, *rollupID, *httpTimeout); err != nil {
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
				if err := watchChain(ctx, *restURL, *rollupID, *httpTimeout); err != nil {
					fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
				}
			}
		}
	}

	flag.Usage()
	os.Exit(1)
}
