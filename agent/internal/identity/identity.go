// Package identity manages the agent's Ed25519 key pair. The private key never
// leaves the host; the server stores only the public key.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const filePrefix = "ed25519-seed:"

type Identity struct {
	priv ed25519.PrivateKey
}

// LoadOrCreate loads the key at path, or generates and stores a new one.
func LoadOrCreate(path string) (*Identity, bool, error) {
	id, err := Load(path)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	id, err = Generate()
	if err != nil {
		return nil, false, err
	}
	return id, true, id.Save(path)
}

func Generate() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{priv: priv}, nil
}

func Load(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	if !strings.HasPrefix(s, filePrefix) {
		return nil, fmt.Errorf("%s: unknown key format", path)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, filePrefix))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: corrupt key", path)
	}
	return &Identity{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Save writes the key. The data directory's ACL (SYSTEM + Administrators only) protects it.
func (i *Identity) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data := filePrefix + base64.StdEncoding.EncodeToString(i.priv.Seed()) + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (i *Identity) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(i.priv.Public().(ed25519.PublicKey))
}

func (i *Identity) Sign(msg []byte) []byte {
	return ed25519.Sign(i.priv, msg)
}
