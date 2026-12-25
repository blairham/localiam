// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kindstack-io/localiam/internal/server"
	"github.com/kindstack-io/localiam/internal/sts"
	"github.com/kindstack-io/localiam/verify"
)

// secretVolume lays files out as a Kubernetes Secret volume does: each name a
// symlink into ..data, itself a symlink to a timestamped directory, so an
// update is one rename of ..data. write is that update.
type secretVolume struct {
	t   *testing.T
	dir string
	gen int
}

func newSecretVolume(t *testing.T) *secretVolume {
	t.Helper()
	return &secretVolume{t: t, dir: t.TempDir()}
}

func (v *secretVolume) write(files map[string]string) {
	v.t.Helper()
	v.gen++
	ts := filepath.Join(v.dir, "..v"+strings.Repeat("x", v.gen))
	if err := os.Mkdir(ts, 0o700); err != nil {
		v.t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(ts, name), []byte(content), 0o600); err != nil {
			v.t.Fatal(err)
		}
		link := filepath.Join(v.dir, name)
		if _, err := os.Lstat(link); err != nil {
			if err := os.Symlink(filepath.Join("..data", name), link); err != nil {
				v.t.Fatal(err)
			}
		}
	}
	tmp := filepath.Join(v.dir, "..data_tmp")
	if err := os.Symlink(filepath.Base(ts), tmp); err != nil {
		v.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(v.dir, "..data")); err != nil {
		v.t.Fatal(err)
	}
	// A name the update no longer has is removed, as the kubelet removes it.
	entries, err := os.ReadDir(v.dir)
	if err != nil {
		v.t.Fatal(err)
	}
	for _, e := range entries {
		if _, keep := files[e.Name()]; !keep && !strings.HasPrefix(e.Name(), "..") {
			if err := os.Remove(filepath.Join(v.dir, e.Name())); err != nil {
				v.t.Fatal(err)
			}
		}
	}
}

func principalsJSON(t *testing.T, ps ...verify.Principal) string {
	t.Helper()
	b, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// started is a server configured from the volumes as runServer configures it.
func started(t *testing.T, files configFiles) (*reloader, *server.Server, *verify.Store) {
	t.Helper()
	snap, cfg, err := (&reloader{files: files}).load()
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	store := verify.NewStore()
	srv, err := server.New(server.Options{Store: store, Specs: cfg.specs, Token: "t", Region: testRegion})
	if err != nil {
		t.Fatal(err)
	}
	r := &reloader{files: files, store: store, srv: srv, now: time.Now}
	r.apply(snap, cfg)
	return r, srv, store
}

func configState(t *testing.T, srv *server.Server) server.ConfigState {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		server.PathConfig, http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", server.PathConfig, rec.Code)
	}
	var st server.ConfigState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

var (
	keyA = verify.Principal{AccessKeyID: "AKIDA", SecretKey: "secret-a", Service: "app.a", ARN: "arn:aws:iam::1:role/a"}
	keyB = verify.Principal{AccessKeyID: "AKIDB", SecretKey: "secret-b", Service: "app.b", ARN: "arn:aws:iam::1:role/b"}
)

// An association added and another removed, as a Secret volume delivers it,
// is taken up without a restart: the new principal and spec are held, the
// removed ones are gone, a principal an agent registered is kept, and
// /v1/config names the bytes now held.
func TestReloadTakesUpAChangeWithoutARestart(t *testing.T) {
	t.Parallel()
	main, specs := newSecretVolume(t), newSecretVolume(t)
	main.write(map[string]string{"principals.json": principalsJSON(t, keyA)})
	specs.write(map[string]string{"app.a.yaml": "podIdentity: {}\n"})
	files := configFiles{principals: filepath.Join(main.dir, "principals.json"), specs: specs.dir}
	r, srv, store := started(t, files)
	registered := verify.Principal{AccessKeyID: "AKIDREG", SecretKey: "s", Service: "app.r"}
	store.Add(registered)

	if changed, err := r.reload(); changed || err != nil {
		t.Fatalf("reload of unchanged files = %v, %v; want no change", changed, err)
	}

	newPrincipals := principalsJSON(t, keyB)
	main.write(map[string]string{"principals.json": newPrincipals})
	specs.write(map[string]string{"app.b.yaml": "podIdentity: {}\n"})
	changed, err := r.reload()
	if !changed || err != nil {
		t.Fatalf("reload = %v, %v; want the change taken up", changed, err)
	}
	if _, ok := store.Lookup(keyA.AccessKeyID); ok {
		t.Error("the removed principal is still held")
	}
	if _, ok := store.Lookup(keyB.AccessKeyID); !ok {
		t.Error("the added principal is not held")
	}
	if _, ok := store.Lookup(registered.AccessKeyID); !ok {
		t.Error("a reload dropped a principal an agent registered")
	}
	ctx := context.Background()
	if ok, reason, _ := srv.Authorize(ctx, "app.a", "Connect", ""); ok {
		t.Errorf("the removed spec still allows: %s", reason)
	}
	if ok, reason, _ := srv.Authorize(ctx, "app.b", "Connect", ""); !ok {
		t.Errorf("the added spec does not allow: %s", reason)
	}
	st := configState(t, srv)
	want := map[string]string{
		files.principals:                       sha(newPrincipals),
		filepath.Join(specs.dir, "app.b.yaml"): sha("podIdentity: {}\n"),
	}
	if len(st.Files) != len(want) || st.Reloads != 1 || st.Error != "" {
		t.Fatalf("config state = %+v; want files %v after one reload", st, want)
	}
	for p, d := range want {
		if st.Files[p] != d {
			t.Errorf("config state %s = %q, want %q", p, st.Files[p], d)
		}
	}
}

// A change that does not parse is refused whole: the server keeps the
// configuration it held, and /v1/config says why and still names what is held.
func TestReloadKeepsTheHeldConfigurationWhenAChangeDoesNotParse(t *testing.T) {
	t.Parallel()
	main := newSecretVolume(t)
	good := principalsJSON(t, keyA)
	main.write(map[string]string{"principals.json": good})
	files := configFiles{principals: filepath.Join(main.dir, "principals.json")}
	r, srv, store := started(t, files)

	main.write(map[string]string{"principals.json": `[{"accessKeyId": "AKIDB"`})
	if changed, err := r.reload(); changed || err == nil {
		t.Fatalf("reload of a broken file = %v, %v; want it refused", changed, err)
	}
	if _, ok := store.Lookup(keyA.AccessKeyID); !ok {
		t.Error("a refused reload dropped the principal held")
	}
	st := configState(t, srv)
	if st.Error == "" || st.Files[files.principals] != sha(good) {
		t.Errorf("config state = %+v; want the error and the held file's digest", st)
	}
}

// The session key reloads too, so a rotated key verifies the sessions it signs.
func TestReloadTakesUpARotatedSessionKey(t *testing.T) {
	t.Parallel()
	main := newSecretVolume(t)
	k1 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("1", 32)))
	k2 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("2", 32)))
	main.write(map[string]string{"session.key": k1})
	files := configFiles{sessionKey: filepath.Join(main.dir, "session.key"), issuer: "kind-aws"}
	r, srv, _ := started(t, files)

	main.write(map[string]string{"session.key": k2})
	if changed, err := r.reload(); !changed || err != nil {
		t.Fatalf("reload = %v, %v", changed, err)
	}
	if got := configState(t, srv).Files[files.sessionKey]; got != sha(k2) {
		t.Errorf("held session key digest %q, want the rotated key's", got)
	}
}

// The trust file is reloaded like the others: a role added to it may be
// assumed without a restart, and one that does not parse keeps the held trust.
func TestReloadTakesUpTheTrustFile(t *testing.T) {
	t.Parallel()
	vol := newSecretVolume(t)
	const reader, writer = "arn:aws:iam::1:role/reader", "arn:aws:iam::1:role/writer"
	vol.write(map[string]string{"trust.yaml": "roles:\n  " + reader + ": [arn:aws:iam::1:role/a]\n"})
	files := configFiles{trust: filepath.Join(vol.dir, "trust.yaml")}
	snap, cfg, err := (&reloader{files: files}).load()
	if err != nil {
		t.Fatal(err)
	}
	store := verify.NewStore()
	h := sts.New(store)
	r := &reloader{files: files, store: store, sts: h, now: time.Now}
	r.apply(snap, cfg)
	if !h.Trust().Allows(keyA, reader) || h.Trust().Allows(keyA, writer) {
		t.Fatal("the first load is not the trust held")
	}

	vol.write(map[string]string{"trust.yaml": "roles:\n  " + writer + ": [arn:aws:iam::1:role/a]\n"})
	if changed, err := r.reload(); !changed || err != nil {
		t.Fatalf("reload = %v, %v", changed, err)
	}
	if h.Trust().Allows(keyA, reader) || !h.Trust().Allows(keyA, writer) {
		t.Error("the reloaded trust is not held")
	}

	vol.write(map[string]string{"trust.yaml": "roles:\n  arn:aws:iam::1:user/x: []\n"})
	if _, err := r.reload(); err == nil {
		t.Fatal("a trust naming a user parsed")
	}
	if !h.Trust().Allows(keyA, writer) {
		t.Error("a trust that does not parse replaced the held one")
	}
}
