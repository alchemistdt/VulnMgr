// Package client talks to the VulnMgr server. See docs/AGENT_PROTOCOL.md.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"vulnmgr/agent/internal/identity"
	"vulnmgr/agent/internal/version"
)

type ServerConfig struct {
	HeartbeatIntervalSec int  `json:"heartbeat_interval_sec"`
	ScanIntervalSec      int  `json:"scan_interval_sec"`
	WUOnlineScan         bool `json:"wu_online_scan"`
}

type EnrollHost struct {
	Hostname    string `json:"hostname"`
	Domain      string `json:"domain"`
	MachineGUID string `json:"machine_guid"`
	SMBIOSUUID  string `json:"smbios_uuid"`
	OSCaption   string `json:"os_caption"`
	OSBuild     string `json:"os_build"`
}

type EnrollRequest struct {
	EnrollmentKey string     `json:"enrollment_key"`
	PublicKey     string     `json:"public_key"`
	AgentVersion  string     `json:"agent_version"`
	AgentBuild    string     `json:"agent_build"`
	Host          EnrollHost `json:"host"`
}

type EnrollResponse struct {
	AgentID    string       `json:"agent_id"`
	AssetID    string       `json:"asset_id"`
	TenantName string       `json:"tenant_name"`
	Config     ServerConfig `json:"config"`
}

type HeartbeatRequest struct {
	AgentVersion   string     `json:"agent_version"`
	AgentBuild     string     `json:"agent_build"`
	UptimeSec      int64      `json:"uptime_sec"`
	LastScanAt     *time.Time `json:"last_scan_at,omitempty"`
	LastScanStatus string     `json:"last_scan_status"`
	QueuedReports  int        `json:"queued_reports"`
}

type HeartbeatResponse struct {
	ServerTime int64        `json:"server_time"`
	Config     ServerConfig `json:"config"`
	ScanNow    bool         `json:"scan_now"`
}

type UploadResponse struct {
	ReportID string `json:"report_id"`
}

// APIError is a structured error from the server.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server returned %d %s: %s", e.Status, e.Code, e.Message)
}

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

type Client struct {
	base        *url.URL
	http        *http.Client
	id          *identity.Identity
	agentID     string
	clockOffset int64 // seconds to add to local time, learned from X-VM-Server-Time
}

// New validates the server URL: https is required, plain http only for loopback (development).
func New(serverURL, caPEM, proxyURL string, id *identity.Identity, agentID string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(serverURL), "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", serverURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("refusing plain http to %s: use https (http is allowed only for localhost testing)", u.Host)
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("ca_pem contains no valid certificate")
		}
		tlsCfg.RootCAs = pool // pin: only certificates issued by this CA are accepted
	}
	proxy := http.ProxyFromEnvironment
	if proxyURL != "" {
		pu, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %v", err)
		}
		proxy = http.ProxyURL(pu)
	}
	tr := &http.Transport{
		Proxy:                 proxy,
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          2,
	}
	return &Client{base: u, http: &http.Client{Transport: tr, Timeout: 5 * time.Minute}, id: id, agentID: agentID}, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) SetAgentID(id string) { c.agentID = id }

func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	body, _ := json.Marshal(req)
	var out EnrollResponse
	if err := c.do(ctx, "/agent/v1/enroll", body, false, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (*HeartbeatResponse, error) {
	body, _ := json.Marshal(req)
	var out HeartbeatResponse
	if err := c.do(ctx, "/agent/v1/heartbeat", body, false, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadInventory sends an already gzip-compressed inventory document.
func (c *Client) UploadInventory(ctx context.Context, gz []byte) (*UploadResponse, error) {
	var out UploadResponse
	if err := c.do(ctx, "/agent/v1/inventory", gz, true, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Unenroll(ctx context.Context) error {
	return c.do(ctx, "/agent/v1/unenroll", []byte("{}"), false, true, nil)
}

func (c *Client) do(ctx context.Context, path string, body []byte, gzipped, signed bool, out interface{}) error {
	err := c.send(ctx, path, body, gzipped, signed, out)
	if signed && IsCode(err, "clock_skew") {
		return c.send(ctx, path, body, gzipped, signed, out) // offset was corrected from the server's clock
	}
	return err
}

func (c *Client) send(ctx context.Context, path string, body []byte, gzipped, signed bool, out interface{}) error {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", version.UserAgent())
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if signed {
		if c.agentID == "" || c.id == nil {
			return errors.New("agent is not enrolled")
		}
		ts := strconv.FormatInt(time.Now().Unix()+atomic.LoadInt64(&c.clockOffset), 10)
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			return err
		}
		nonce := hex.EncodeToString(nonceBytes)
		sum := sha256.Sum256(body)
		canonical := "VMSIG1\n" + http.MethodPost + "\n" + u.Path + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:])
		req.Header.Set("X-VM-Agent", c.agentID)
		req.Header.Set("X-VM-Timestamp", ts)
		req.Header.Set("X-VM-Nonce", nonce)
		req.Header.Set("X-VM-Signature", base64.StdEncoding.EncodeToString(c.id.Sign([]byte(canonical))))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if st := resp.Header.Get("X-VM-Server-Time"); st != "" {
		if serverNow, err := strconv.ParseInt(st, 10, 64); err == nil {
			off := serverNow - time.Now().Unix()
			if off > 60 || off < -60 {
				atomic.StoreInt64(&c.clockOffset, off)
			} else {
				atomic.StoreInt64(&c.clockOffset, 0)
			}
		}
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, respBody)
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode response: %v", err)
		}
	}
	return nil
}

func parseAPIError(status int, body []byte) error {
	var structured struct {
		Detail struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"detail"`
	}
	if json.Unmarshal(body, &structured) == nil && structured.Detail.Code != "" {
		return &APIError{Status: status, Code: structured.Detail.Code, Message: structured.Detail.Message}
	}
	var plain struct {
		Detail interface{} `json:"detail"`
	}
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &plain) == nil && plain.Detail != nil {
		msg = fmt.Sprint(plain.Detail)
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return &APIError{Status: status, Code: "http_" + strconv.Itoa(status), Message: msg}
}
