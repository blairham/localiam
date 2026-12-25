// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/kindstack-io/localiam/internal/policy"
	"github.com/kindstack-io/localiam/internal/server"
	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// configFiles are the files `localiam server` is configured from: the
// principals, the spec directory and the session key. A reload re-reads them
// all and takes the result up only when every one parses, so a half-written
// change never replaces a working configuration.
//
// They are read as bytes first and parsed from those bytes, and what the
// server reports holding (server.ConfigState) is the digest of exactly those
// bytes. A Kubernetes Secret volume swaps all of its files at once, but a
// reader can still straddle the swap; it then holds a mix, reports the mix's
// digests, and the next poll sees the files differ and reloads again.
type configFiles struct {
	principals string
	specs      string
	sessionKey string
	issuer     string
	trust      string
}

// snapshot is the configuration files' content, by path.
type snapshot map[string][]byte

// read returns the files' content. Spec files are the directory's *.yaml, as
// policy.LoadDir reads them.
func (c configFiles) read() (snapshot, error) {
	snap := snapshot{}
	paths := []string{}
	if c.principals != "" {
		paths = append(paths, c.principals)
	}
	if c.sessionKey != "" {
		paths = append(paths, c.sessionKey)
	}
	if c.trust != "" {
		paths = append(paths, c.trust)
	}
	if c.specs != "" {
		specs, err := filepath.Glob(filepath.Join(c.specs, "*.yaml"))
		if err != nil {
			return nil, fmt.Errorf("policy: globbing %s: %w", c.specs, err)
		}
		paths = append(paths, specs...)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // operator-provided path
		if err != nil {
			return nil, err
		}
		snap[p] = b
	}
	return snap, nil
}

// digests are the snapshot's per-file SHA-256s, as ConfigState reports them.
func (s snapshot) digests() map[string]string {
	out := make(map[string]string, len(s))
	for p, b := range s {
		sum := sha256.Sum256(b)
		out[p] = "sha256:" + hex.EncodeToString(sum[:])
	}
	return out
}

// loadedConfig is a snapshot parsed.
type loadedConfig struct {
	// specs is nil when no spec directory is configured: authenticate only.
	specs      map[string]*policy.Spec
	sessionKey *verify.SessionKey
	// trust is nil without a trust file: no role may be assumed.
	trust      *sts.Trust
	principals []verify.Principal
}

// parse parses a snapshot of c's files.
func (c configFiles) parse(snap snapshot) (loadedConfig, error) {
	var out loadedConfig
	if c.principals != "" {
		ps, err := verify.ParsePrincipals(snap[c.principals])
		if err != nil {
			return out, fmt.Errorf("parsing principals %s: %w", c.principals, err)
		}
		out.principals = ps
	}
	if c.sessionKey != "" {
		k, err := verify.ParseSessionKey(snap[c.sessionKey], c.issuer)
		if err != nil {
			return out, fmt.Errorf("session key %s: %w", c.sessionKey, err)
		}
		out.sessionKey = k
	}
	if c.trust != "" {
		t, err := sts.ParseTrust(snap[c.trust])
		if err != nil {
			return out, fmt.Errorf("%s: %w", c.trust, err)
		}
		out.trust = t
	}
	if c.specs != "" {
		out.specs = map[string]*policy.Spec{}
		paths := make([]string, 0, len(snap))
		for p := range snap {
			if filepath.Dir(p) == filepath.Clean(c.specs) && filepath.Ext(p) == ".yaml" {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		for _, p := range paths {
			s, err := policy.Parse(p, snap[p])
			if err != nil {
				return out, err
			}
			out.specs[s.Name] = s
		}
	}
	return out, nil
}

// reloader keeps a server and its store holding what the configuration files
// say.
type reloader struct {
	now     func() time.Time
	store   *verify.Store
	srv     *server.Server
	sts     *sts.Handler
	held    map[string]string
	files   configFiles
	reloads int
	mu      sync.Mutex
}

// load reads and parses the files, without applying them: the first load,
// whose failure stops the server from starting.
func (r *reloader) load() (snapshot, loadedConfig, error) {
	snap, err := r.files.read()
	if err != nil {
		return nil, loadedConfig{}, err
	}
	cfg, err := r.files.parse(snap)
	return snap, cfg, err
}

// apply makes the store and the server hold cfg, read as snap.
func (r *reloader) apply(snap snapshot, cfg loadedConfig) {
	r.store.ReplacePreloaded(cfg.principals)
	if r.files.sessionKey != "" {
		r.store.SetSessionKey(cfg.sessionKey)
	}
	if r.srv != nil {
		r.srv.SetSpecs(cfg.specs)
	}
	if r.sts != nil {
		r.sts.SetTrust(cfg.trust)
	}
	r.held = snap.digests()
	r.publish("")
}

// publish records what the server holds, and the last reload's error.
func (r *reloader) publish(errMsg string) {
	if r.srv == nil {
		return
	}
	r.srv.SetConfigState(server.ConfigState{
		LoadedAt: r.now().UTC(), Files: maps.Clone(r.held), Error: errMsg, Reloads: r.reloads,
	})
}

// reload takes up the files if they changed since the last load. It reports
// whether it did; a change that does not parse is logged and recorded in the
// config state, and the server keeps what it held.
func (r *reloader) reload() (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap, err := r.files.read()
	if err == nil && maps.Equal(snap.digests(), r.held) {
		return false, nil
	}
	var cfg loadedConfig
	if err == nil {
		cfg, err = r.files.parse(snap)
	}
	if err != nil {
		r.publish(err.Error())
		return false, err
	}
	r.reloads++
	r.apply(snap, cfg)
	return true, nil
}

// run reloads every interval until ctx is done.
func (r *reloader) run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := r.reload()
		switch {
		case err != nil:
			slog.Warn("localiam: reload failed, keeping the configuration held", "error", err)
		case changed:
			slog.Info("localiam: reloaded the configuration",
				"principals", r.store.Len(), "reloads", r.reloads)
		}
	}
}
