package config

import (
	"bytes"
	"errors"
)

// EmbeddedRaw returns the JSON the server stamped into this binary, or nil.
func EmbeddedRaw() []byte {
	data := embeddedBlob[embeddedMarkerLen:]
	if end := bytes.IndexByte(data, 0); end >= 0 {
		data = data[:end]
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return nil
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out
}

// StampBytes writes cfgJSON into the config slot of another agent binary image
// (the universal installer uses it to hand its company config to the agent it installs).
func StampBytes(image, cfgJSON []byte) ([]byte, error) {
	pattern := make([]byte, embeddedMarkerLen+64)
	copy(pattern, embeddedBlob[:embeddedMarkerLen])
	idx := bytes.Index(image, pattern)
	if idx < 0 {
		return nil, errors.New("config slot not found in agent image")
	}
	if bytes.Index(image[idx+1:], pattern) >= 0 {
		return nil, errors.New("config slot is ambiguous in agent image")
	}
	slotLen := len(embeddedBlob) - embeddedMarkerLen
	if len(cfgJSON) > slotLen {
		return nil, errors.New("config does not fit the slot")
	}
	out := make([]byte, len(image))
	copy(out, image)
	slot := out[idx+embeddedMarkerLen : idx+embeddedMarkerLen+slotLen]
	for i := range slot {
		slot[i] = 0
	}
	copy(slot, cfgJSON)
	return out, nil
}
