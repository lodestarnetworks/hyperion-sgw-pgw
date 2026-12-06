package main

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func exportManagedRatePair(configPath, dest string) error {
	cfg, err := config.LoadPGWC(configPath)
	if err != nil {
		return errors.New("invalid PGW-C source configuration")
	}
	if cfg.StateFile == "" || cfg.Gx == nil {
		return errors.New("managed export requires a durable PGW-C and its Gx configuration")
	}
	identity, err := pgwcStateIdentity(cfg)
	if err != nil {
		return err
	}
	if err := controlstate.RequireRollbackDirectory(filepath.Dir(cfg.StateFile)); err != nil {
		return err
	}
	gxPath := cfg.StateFile + ".gx"
	for _, path := range []string{cfg.StateFile, gxPath} {
		if err := controlstate.RequireRollbackOwner(path); err != nil {
			return err
		}
	}
	base := filepath.Base(cfg.StateFile)
	retained := 0
	err = session.WithPreSubscribedRateProjection(cfg.StateFile, cfg.StateWALMaxBytes, identity, func(rows []session.Session, writeWAL func(string) error) error {
		retained = len(rows)
		return gx.WithPreSubscribedProjection(*cfg.Gx, gxPath, cfg.StateWALMaxBytes, cfg.MaxSessions, identity, rows, func(writeGx func(string) error) error {
			return controlstate.PublishRollbackDirectory(dest, func(stage string) error {
				path := filepath.Join(stage, base)
				if err := writeWAL(path); err != nil {
					return err
				}
				return writeGx(path + ".gx")
			})
		})
	})
	if err == nil {
		fmt.Printf("Previous-reader PGW-C and Gx journals validated with %d retained policy bindings.\n", retained)
	}
	return err
}
