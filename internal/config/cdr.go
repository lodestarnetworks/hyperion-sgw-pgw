package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// CDR configures offline charging records (TS 32.251 clause 5.1.2.2): a
// PGW-CDR or SGW-CDR per PDN connection, written as TS 32.297 files.
// Absent, no records are written.
type CDR struct {
	// Directory receives the files; it must exist, belong to the service
	// user and not be writable by others.
	Directory string `yaml:"directory" json:"directory"`
	// NodeID names the files and fills nodeID (1 to 20 characters).
	NodeID string `yaml:"node_id" json:"nodeId"`
	// File rotation: size, age and record count; defaults 10 MiB and 15m.
	MaxFileBytes   int64  `yaml:"max_file_bytes,omitempty" json:"maxFileBytes,omitempty"`
	MaxFileAge     string `yaml:"max_file_age,omitempty" json:"maxFileAge,omitempty"`
	MaxFileRecords uint32 `yaml:"max_file_records,omitempty" json:"maxFileRecords,omitempty"`
	// Partial records (clause 5.1.2.2.4); zero disables each limit.
	VolumeLimitBytes uint64 `yaml:"volume_limit_bytes,omitempty" json:"volumeLimitBytes,omitempty"`
	TimeLimit        string `yaml:"time_limit,omitempty" json:"timeLimit,omitempty"`
	MaxContainers    int    `yaml:"max_containers,omitempty" json:"maxContainers,omitempty"`
	// TariffTimes are UTC times of day ("HH:MM") that close a container.
	TariffTimes []string `yaml:"tariff_times,omitempty" json:"tariffTimes,omitempty"`
	// LocationChangeContainers closes a container at each user location
	// change.
	LocationChangeContainers bool `yaml:"location_change_containers,omitempty" json:"locationChangeContainers,omitempty"`

	// Identity-bearing fields. Each writes personal data into the files
	// and needs Lodestar's privacy sign-off; all require
	// charging_identity_key_file.
	IncludeIMSI         bool `yaml:"include_imsi,omitempty" json:"includeImsi,omitempty"`
	IncludeMSISDN       bool `yaml:"include_msisdn,omitempty" json:"includeMsisdn,omitempty"`
	IncludeIMEISV       bool `yaml:"include_imeisv,omitempty" json:"includeImeisv,omitempty"`
	IncludeUserLocation bool `yaml:"include_user_location,omitempty" json:"includeUserLocation,omitempty"`
}

// NeedsIdentities reports whether the recorder needs a key for private charging data.
func (c CDR) NeedsIdentities() bool {
	return c.IncludeIMSI || c.IncludeMSISDN || c.IncludeIMEISV || c.IncludeUserLocation
}

// FileAge is the rotation age.
func (c CDR) FileAge() time.Duration {
	value, err := time.ParseDuration(c.MaxFileAge)
	if err != nil || value <= 0 {
		return 15 * time.Minute
	}
	return value
}

// FileBytes is the rotation size.
func (c CDR) FileBytes() int64 {
	if c.MaxFileBytes <= 0 {
		return 10 << 20
	}
	return c.MaxFileBytes
}

// RecordTimeLimit is the partial-record duration, zero for none.
func (c CDR) RecordTimeLimit() time.Duration {
	value, _ := time.ParseDuration(c.TimeLimit)
	return value
}

// TariffMinutes returns the tariff times as minutes after UTC midnight.
func (c CDR) TariffMinutes() []int {
	out := make([]int, 0, len(c.TariffTimes))
	for _, value := range c.TariffTimes {
		at, err := time.Parse("15:04", value)
		if err == nil {
			out = append(out, at.Hour()*60+at.Minute())
		}
	}
	return out
}

func (c CDR) Validate() error {
	if !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) == "/" {
		return errors.New("cdr: directory must be an absolute path")
	}
	if c.NodeID == "" || len(c.NodeID) > 20 || strings.ContainsAny(c.NodeID, "/_. ") {
		return errors.New("cdr: node_id needs 1 to 20 characters without / _ . or spaces")
	}
	if c.MaxFileBytes < 0 || c.MaxFileBytes > 0 && c.MaxFileBytes < 4096 {
		return errors.New("cdr: max_file_bytes must be at least 4096")
	}
	if c.MaxFileAge != "" {
		if value, err := time.ParseDuration(c.MaxFileAge); err != nil || value < time.Minute || value > 24*time.Hour {
			return errors.New("cdr: max_file_age must be between 1m and 24h")
		}
	}
	if c.TimeLimit != "" {
		if value, err := time.ParseDuration(c.TimeLimit); err != nil || value < time.Minute {
			return errors.New("cdr: time_limit must be at least 1m")
		}
	}
	if c.MaxContainers < 0 || c.MaxContainers > 1000 {
		return errors.New("cdr: max_containers must be between 0 and 1000")
	}
	for _, value := range c.TariffTimes {
		if _, err := time.Parse("15:04", value); err != nil {
			return fmt.Errorf("cdr: tariff time %q is not HH:MM", value)
		}
	}
	return nil
}
