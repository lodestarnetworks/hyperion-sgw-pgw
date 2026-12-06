package main

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// Offline check, also usable on a controller without the UP's interfaces.
func checkWorkerMTUFiles(cpFile, upFile string) error {
	cp, err := config.LoadPGWC(cpFile)
	if err != nil {
		return err
	}
	up, err := config.LoadPGWU(upFile)
	if err != nil {
		return err
	}
	listen, err := netip.ParseAddrPort(up.PFCPListen)
	if err != nil {
		return err
	}
	advertise, err := netip.ParseAddr(up.PFCPAdvertise)
	if err != nil {
		return err
	}
	remote := netip.AddrPortFrom(advertise, listen.Port()).String()
	if cp.PFCPRemote != remote && !slices.ContainsFunc(cp.Workers, func(w config.PGWCWorker) bool { return w.PFCPRemote == remote }) {
		return fmt.Errorf("PGW-U %s is not a configured PFCP peer of this PGW-C", remote)
	}
	apns := make(map[string]bool, len(up.UEPools))
	if len(up.UEPools) == 0 {
		apns[up.APN] = true
	}
	for _, pool := range up.UEPools {
		apns[pool.APN] = true
	}
	var matched bool
	for _, profile := range cp.APNProfiles {
		if !apns[profile.APN] {
			continue
		}
		matched = true
		if profile.UEPoolPrefix != "" && uint32(profile.IPv4LinkMTU) > up.KernelGTPMTU {
			return fmt.Errorf("APN %s advertises IPv4 MTU %d above the worker link MTU %d", profile.APN, profile.IPv4LinkMTU, up.KernelGTPMTU)
		}
	}
	if !matched {
		return fmt.Errorf("no common APN between the PGW-C and its PGW-U configuration")
	}
	return cp.GTPUPathMTU.CheckWorkerMTU(up.KernelGTPMTU)
}
