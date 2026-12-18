package main

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_tun"
)

var (
	errNotInit  = errors.New("mihomo is not initialized")
	errNoConfig = errors.New("config is not loaded")
	errBadFD    = errors.New("tun fd must be a positive file descriptor from VpnConnection")
	errBlocked  = errors.New("blocked")

	mu            sync.Mutex
	lastError     string
	initialized   bool
	currentConfig *config.Config
	configParams  ConfigExtendedParams

	tunListener *sing_tun.Listener
	tunMu       sync.Mutex
)

func setError(err error) {
	if err == nil {
		lastError = ""
		return
	}
	lastError = err.Error()
}

func guard(fn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic: %v", recovered)
		}
	}()
	err = fn()
	setError(err)
	return err
}

func prepareRaw(raw *config.RawConfig) {
	raw.Tun.Enable = false
	raw.Tun.AutoRoute = false
	raw.Tun.AutoDetectInterface = false
	raw.IPTables.Enable = false
	raw.TProxyPort = 0
	raw.RedirPort = 0
	raw.ExternalUI = ""
	raw.ExternalUIURL = ""
}

func ensureHome(dir string) error {
	if dir == "" {
		return errors.New("home dir is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	constant.SetHomeDir(dir)
	return nil
}
