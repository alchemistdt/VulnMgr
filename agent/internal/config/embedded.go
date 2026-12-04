package config

import (
	"bytes"
	"encoding/json"
)

// embeddedBlob is a fixed-size slot inside the exe. When a company admin clicks
// "Download agent" in the panel, the server finds the marker and writes that company's
// JSON config (server URL, enrollment key, CA) into the zero padding after it.
// The exe is not rebuilt. It is a mutable var so the linker keeps it as file-backed data.
//
// Layout: 24-byte marker "VMAGENT-EMBEDDED-CFG-v1:", then up to 4072 bytes of JSON, zero padded.
var embeddedBlob = [4096]byte{
	'V', 'M', 'A', 'G', 'E', 'N', 'T', '-', 'E', 'M', 'B', 'E', 'D', 'D', 'E', 'D',
	'-', 'C', 'F', 'G', '-', 'v', '1', ':',
}

const embeddedMarkerLen = 24

type Embedded struct {
	ServerURL     string `json:"server_url"`
	EnrollmentKey string `json:"enrollment_key"`
	CAPEM         string `json:"ca_pem,omitempty"`
	TenantName    string `json:"tenant_name,omitempty"`
}

// ReadEmbedded returns the config the server stamped into this exe, if any.
func ReadEmbedded() (*Embedded, bool) {
	data := embeddedBlob[embeddedMarkerLen:]
	if end := bytes.IndexByte(data, 0); end >= 0 {
		data = data[:end]
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return nil, false
	}
	var e Embedded
	if err := json.Unmarshal(data, &e); err != nil || e.ServerURL == "" {
		return nil, false
	}
	return &e, true
}
