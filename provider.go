package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/go-acme/lego/v5/platform/env"
	upstream "github.com/go-acme/lego/v5/providers/dns/poweradmin"
)

const (
	providerType = "poweradmin-dns"
	accessType   = "poweradmin-dns"
)

type accessConfig struct {
	BaseUrl setting `json:"baseUrl"`
	ApiKey  setting `json:"apiKey"`
}

func (c accessConfig) validate() error {
	if c.BaseUrl == "" {
		return fmt.Errorf("DNS access config requires %s", "baseUrl")
	}
	if c.ApiKey == "" {
		return fmt.Errorf("DNS access config requires %s", "apiKey")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.BaseURL = string(access.BaseUrl)
	config.APIKey = string(access.ApiKey)
	config.HTTPClient.Timeout = 30 * time.Second
	if timeout, err := env.ParseSecond(string(opts.HttpTimeout)); err == nil {
		config.HTTPClient.Timeout = timeout
	}
	if opts.TTL > 0 {
		config.TTL = opts.TTL
	}
	return upstream.NewDNSProviderConfig(config)
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
