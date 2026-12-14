package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type PairedConfig struct {
	ClientIDHex      string `json:"client_id"`
	DeviceIDHex      string `json:"device_id,omitempty"`
	DeviceName       string `json:"device_name,omitempty"`
	PersistentKeyHex string `json:"persistent_key,omitempty"`
	LastWifiAddr     string `json:"last_wifi_addr,omitempty"`
	LastBtAddr       string `json:"last_bt_addr,omitempty"`
}

func DefaultConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "ykdroid-usb-bridge", "paired.json")
}

func LoadConfig(path string) (*PairedConfig, error) {
	cfg := &PairedConfig{}
	data, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(data, cfg)
	}
	if raw, decErr := hex.DecodeString(cfg.ClientIDHex); decErr != nil || len(raw) != clientIDLen {
		id := make([]byte, clientIDLen)
		if _, rErr := io.ReadFull(rand.Reader, id); rErr != nil {
			return nil, rErr
		}
		cfg.ClientIDHex = hex.EncodeToString(id)
		_ = SaveConfig(path, cfg)
	}
	return cfg, nil
}

func SaveConfig(path string, cfg *PairedConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *PairedConfig) ClientID() ([]byte, error) {
	raw, err := hex.DecodeString(c.ClientIDHex)
	if err != nil || len(raw) != clientIDLen {
		return nil, fmt.Errorf("corrupt client_id in config")
	}
	return raw, nil
}

func (c *PairedConfig) PersistentKey() ([]byte, bool) {
	if c.PersistentKeyHex == "" {
		return nil, false
	}
	raw, err := hex.DecodeString(c.PersistentKeyHex)
	if err != nil || len(raw) != pairKeyLen {
		return nil, false
	}
	return raw, true
}

func (c *PairedConfig) ClearPairing() {
	c.DeviceIDHex = ""
	c.DeviceName = ""
	c.PersistentKeyHex = ""
	c.LastWifiAddr = ""
	c.LastBtAddr = ""
}
