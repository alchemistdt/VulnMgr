// Package agent runs the enroll → heartbeat → scan → upload loop.
package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"time"

	"vulnmgr/agent/internal/client"
	"vulnmgr/agent/internal/collect"
	"vulnmgr/agent/internal/config"
	"vulnmgr/agent/internal/identity"
	"vulnmgr/agent/internal/logging"
	"vulnmgr/agent/internal/queue"
	"vulnmgr/agent/internal/version"
)

const (
	defaultHeartbeat = 15 * time.Minute
	defaultScan      = 24 * time.Hour
)

type Agent struct {
	paths config.Paths
	cfg   *config.Config
	state *config.State
	id    *identity.Identity
	cl    *client.Client
	log   *logging.Logger
	queue *queue.Queue
}

func New(paths config.Paths, cfg *config.Config, log *logging.Logger) (*Agent, error) {
	state, err := paths.LoadState()
	if err != nil {
		return nil, fmt.Errorf("load state: %v", err)
	}
	id, created, err := identity.LoadOrCreate(paths.Key())
	if err != nil {
		return nil, fmt.Errorf("load agent key: %v", err)
	}
	if created && state.AgentID != "" {
		// Key was lost: the old enrollment cannot sign anymore.
		state = &config.State{}
	}
	cl, err := client.New(cfg.ServerURL, cfg.CAPEM, cfg.ProxyURL, id, state.AgentID)
	if err != nil {
		return nil, err
	}
	return &Agent{paths: paths, cfg: cfg, state: state, id: id, cl: cl, log: log, queue: queue.New(paths.QueueDir())}, nil
}

func (a *Agent) State() *config.State { return a.state }
func (a *Agent) Enrolled() bool       { return a.state.AgentID != "" }

func (a *Agent) enrollmentKey() string {
	if a.cfg.EnrollmentKey != "" {
		return a.cfg.EnrollmentKey
	}
	if e, ok := config.ReadEmbedded(); ok {
		return e.EnrollmentKey
	}
	return ""
}

// Enroll trades the company enrollment key for this host's own credential.
func (a *Agent) Enroll(ctx context.Context) error {
	key := a.enrollmentKey()
	if key == "" {
		return errors.New("no enrollment key: reinstall with --key or use an exe downloaded from the panel")
	}
	hostname, domain, guid, uuid, caption, build := collect.Identity()
	resp, err := a.cl.Enroll(ctx, client.EnrollRequest{
		EnrollmentKey: key,
		PublicKey:     a.id.PublicKeyB64(),
		AgentVersion:  version.Version,
		AgentBuild:    version.Build(),
		Host: client.EnrollHost{Hostname: hostname, Domain: domain, MachineGUID: guid,
			SMBIOSUUID: uuid, OSCaption: caption, OSBuild: build},
	})
	if err != nil {
		return err
	}
	a.state = &config.State{
		AgentID: resp.AgentID, AssetID: resp.AssetID, TenantName: resp.TenantName,
		ServerURL: a.cfg.ServerURL, EnrolledAt: time.Now().UTC(),
	}
	a.applyServerConfig(resp.Config)
	if err := a.paths.SaveState(a.state); err != nil {
		return fmt.Errorf("save state: %v", err)
	}
	a.cl.SetAgentID(resp.AgentID)
	// The enrollment key is not needed after this; keep it off disk.
	if a.cfg.EnrollmentKey != "" {
		a.cfg.EnrollmentKey = ""
		_ = a.paths.SaveConfig(a.cfg)
	}
	a.log.Printf("enrolled: agent_id=%s company=%q", resp.AgentID, resp.TenantName)
	return nil
}

func (a *Agent) applyServerConfig(c client.ServerConfig) {
	a.state.HeartbeatIntervalSec = clamp(c.HeartbeatIntervalSec, 60, 86400, int(defaultHeartbeat/time.Second))
	a.state.ScanIntervalSec = clamp(c.ScanIntervalSec, 300, 7*86400, int(defaultScan/time.Second))
	a.state.WUOnlineScan = c.WUOnlineScan
}

func clamp(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func isPermanentEnrollError(err error) bool {
	for _, c := range []string{"invalid_enrollment_key", "enrollment_key_revoked", "enrollment_key_expired", "enrollment_key_exhausted"} {
		if client.IsCode(err, c) {
			return true
		}
	}
	return false
}

// Run is the service loop. It returns only when ctx is cancelled.
func (a *Agent) Run(ctx context.Context) {
	a.log.Printf("VulnMgr agent %s (%s) starting; server %s", version.Version, version.Build(), a.cfg.ServerURL)

	backoff := 30 * time.Second
	for !a.Enrolled() {
		err := a.Enroll(ctx)
		if err == nil {
			break
		}
		wait := backoff
		if isPermanentEnrollError(err) {
			wait = time.Hour
		} else if backoff < 30*time.Minute {
			backoff *= 2
		}
		a.log.Printf("enrollment failed (retry in %s): %v", wait, err)
		if !sleep(ctx, wait) {
			return
		}
	}

	nextHeartbeat := time.Now()
	nextScan := a.initialScanTime()
	hbFailures := 0
	for {
		now := time.Now()
		if !now.Before(nextHeartbeat) {
			scanNow, err := a.heartbeat(ctx)
			switch {
			case a.state.Revoked:
				a.log.Printf("this agent was revoked in the panel; reporting stopped. Reinstall with a new enrollment key to re-add the host.")
				<-ctx.Done()
				return
			case err != nil:
				hbFailures++
				retry := time.Duration(hbFailures) * time.Minute
				if max := a.heartbeatInterval(); retry > max {
					retry = max
				}
				a.log.Printf("heartbeat failed (retry in %s): %v", retry, err)
				nextHeartbeat = time.Now().Add(retry)
			default:
				hbFailures = 0
				nextHeartbeat = time.Now().Add(jitter(a.heartbeatInterval()))
				if scanNow {
					a.log.Printf("scan requested from the panel")
					nextScan = time.Now()
				}
				a.flushQueue(ctx)
			}
		}
		if !time.Now().Before(nextScan) {
			a.scanAndUpload(ctx)
			nextScan = time.Now().Add(jitter(a.scanInterval()))
		}

		wake := nextHeartbeat
		if nextScan.Before(wake) {
			wake = nextScan
		}
		if !sleep(ctx, time.Until(wake)) {
			a.log.Printf("agent stopping")
			return
		}
	}
}

// RunOnce enrolls if needed, sends one heartbeat and one full inventory. Used by "vmagent run --once".
func (a *Agent) RunOnce(ctx context.Context) error {
	if !a.Enrolled() {
		if err := a.Enroll(ctx); err != nil {
			return fmt.Errorf("enroll: %v", err)
		}
	}
	if _, err := a.heartbeat(ctx); err != nil {
		return fmt.Errorf("heartbeat: %v", err)
	}
	if err := a.scanAndUpload(ctx); err != nil {
		return err
	}
	return nil
}

func (a *Agent) heartbeatInterval() time.Duration {
	return time.Duration(clamp(a.state.HeartbeatIntervalSec, 60, 86400, int(defaultHeartbeat/time.Second))) * time.Second
}

func (a *Agent) scanInterval() time.Duration {
	return time.Duration(clamp(a.state.ScanIntervalSec, 300, 7*86400, int(defaultScan/time.Second))) * time.Second
}

// initialScanTime: a host that was never scanned (fresh install or re-enrollment) scans right
// away, so it shows real data in the panel within minutes of deployment. Otherwise the scan is due
// when the interval since the last one has passed, spread by 1-5 minutes to avoid a boot storm.
func (a *Agent) initialScanTime() time.Time {
	if a.state.LastScanAt.IsZero() {
		return time.Now()
	}
	due := a.state.LastScanAt.Add(a.scanInterval())
	earliest := time.Now().Add(time.Duration(60+rand.Intn(240)) * time.Second)
	if due.Before(earliest) {
		return earliest
	}
	return due
}

func (a *Agent) heartbeat(ctx context.Context) (bool, error) {
	req := client.HeartbeatRequest{
		AgentVersion:   version.Version,
		AgentBuild:     version.Build(),
		UptimeSec:      collect.UptimeSec(),
		LastScanStatus: a.state.LastScanStatus,
		QueuedReports:  a.queue.Len(),
	}
	if !a.state.LastScanAt.IsZero() {
		t := a.state.LastScanAt
		req.LastScanAt = &t
	}
	resp, err := a.cl.Heartbeat(ctx, req)
	if err != nil {
		a.handleAuthError(ctx, err)
		return false, err
	}
	a.applyServerConfig(resp.Config)
	a.state.LastHeartbeatAt = time.Now().UTC()
	_ = a.paths.SaveState(a.state)
	return resp.ScanNow, nil
}

// handleAuthError reacts to credential problems reported by the server.
func (a *Agent) handleAuthError(ctx context.Context, err error) {
	switch {
	case client.IsCode(err, "agent_revoked"):
		a.state.Revoked = true
		_ = a.paths.SaveState(a.state)
	case client.IsCode(err, "unknown_agent"), client.IsCode(err, "bad_signature"):
		// Server lost us (asset deleted) or our key no longer matches: re-enroll if we still can.
		if a.enrollmentKey() != "" {
			a.log.Printf("server does not recognise this agent (%v); re-enrolling", err)
			if e := a.Enroll(ctx); e != nil {
				a.log.Printf("re-enrollment failed: %v", e)
			}
		}
	}
}

func (a *Agent) scanAndUpload(ctx context.Context) error {
	if a.state.LastScanAt.IsZero() {
		a.log.Printf("first scan started (new install)")
	} else {
		a.log.Printf("scan started")
	}
	timeout := 30 * time.Minute
	if a.cfg.WUTimeoutMinutes > 0 {
		timeout = time.Duration(a.cfg.WUTimeoutMinutes) * time.Minute
	}
	inv := collect.Collect(collect.Options{
		AgentVersion: version.Version,
		AgentBuild:   version.Build(),
		WUOnlineScan: a.state.WUOnlineScan,
		WUTimeout:    timeout,
	})
	status := ScanStatus(inv)
	a.log.Printf("scan finished in %s: status=%s, software=%d, installed_updates=%d, errors=%d",
		time.Duration(inv.DurationMs)*time.Millisecond, status, len(inv.Software), len(inv.InstalledUpdates), len(inv.Errors))

	gz, err := GzipJSON(inv)
	if err != nil {
		return fmt.Errorf("encode inventory: %v", err)
	}
	a.state.LastScanAt = time.Now().UTC()
	a.state.LastScanStatus = status
	_ = a.paths.SaveState(a.state)

	if _, err := a.cl.UploadInventory(ctx, gz); err != nil {
		a.handleAuthError(ctx, err)
		a.log.Printf("upload failed, queued for retry: %v", err)
		_ = a.queue.Push(gz)
		return fmt.Errorf("upload: %v", err)
	}
	a.state.LastUploadAt = time.Now().UTC()
	_ = a.paths.SaveState(a.state)
	a.clearQueue() // anything queued is older than what the server now has
	a.log.Printf("inventory uploaded (%d KiB compressed)", len(gz)/1024)
	return nil
}

// flushQueue sends only the newest queued report. Older ones would roll the server's
// view of this host backwards, so they are dropped.
func (a *Agent) flushQueue(ctx context.Context) {
	items := a.queue.Items()
	if len(items) == 0 {
		return
	}
	newest := items[len(items)-1]
	gz, err := os.ReadFile(newest)
	if err == nil {
		if _, err = a.cl.UploadInventory(ctx, gz); err != nil {
			a.log.Printf("queued upload failed: %v", err)
			return
		}
		a.log.Printf("queued inventory uploaded")
	}
	a.clearQueue()
}

func (a *Agent) clearQueue() {
	for _, p := range a.queue.Items() {
		os.Remove(p)
	}
}

// Unenroll tells the server this host is being uninstalled. Best effort.
func (a *Agent) Unenroll(ctx context.Context) error {
	if !a.Enrolled() {
		return nil
	}
	return a.cl.Unenroll(ctx)
}

// ScanStatus summarises whether the Windows Update part of a scan succeeded.
func ScanStatus(inv *collect.Inventory) string {
	status := "wu_error"
	for _, s := range inv.WindowsUpdate.Scans {
		switch s.Status {
		case "ok":
			return "ok"
		case "timeout":
			status = "wu_timeout"
		case "skipped":
			if status != "wu_timeout" {
				status = "wu_skipped"
			}
		}
	}
	return status
}

func GzipJSON(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func jitter(d time.Duration) time.Duration {
	spread := int64(d) / 10
	if spread <= 0 {
		return d
	}
	return d - time.Duration(spread) + time.Duration(rand.Int63n(2*spread))
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func init() { rand.Seed(time.Now().UnixNano()) }
