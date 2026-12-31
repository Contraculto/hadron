package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/crypto"
)

func TestCoreRootMyFilesAndCacheRoundTrip(t *testing.T) {
	w := newWorld(t)
	var myFilesCalls atomic.Int32
	var legacyShareCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("my-files method = %s", r.Method)
		}
		myFilesCalls.Add(1)
		_, _ = rw.Write(coreMyFilesPayload(t, w))
	})
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) {
		legacyShareCalls.Add(1)
		rw.WriteHeader(http.StatusGone)
	})
	mux.HandleFunc("/drive/shares/", func(rw http.ResponseWriter, r *http.Request) {
		legacyShareCalls.Add(1)
		rw.WriteHeader(http.StatusGone)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cc, err := cache.Open(filepath.Join(t.TempDir(), "c.sqlite"), filepath.Join(t.TempDir(), "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	c1, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc), WithStrictSignatures())
	if err != nil {
		t.Fatal(err)
	}
	root1, err := c1.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if root1.ShareID != w.shareID || root1.LinkID != w.rootID || root1.VolumeID != "vol1" || root1.Type != NodeTypeFolder {
		t.Fatalf("root = %+v", root1)
	}
	if root1.kr == nil || len(root1.hashKey) == 0 || root1.link == nil || root1.link.FolderProperties == nil {
		t.Fatalf("root key material not populated: %+v", root1)
	}
	if myFilesCalls.Load() != 1 {
		t.Fatalf("my-files calls = %d, want 1", myFilesCalls.Load())
	}

	// A second client sharing the cache resolves Root without hitting my-files again.
	c2, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc), WithStrictSignatures())
	if err != nil {
		t.Fatal(err)
	}
	root2, err := c2.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if root2.ShareID != root1.ShareID || root2.LinkID != root1.LinkID || root2.VolumeID != "vol1" {
		t.Fatalf("cached root = %+v", root2)
	}
	if myFilesCalls.Load() != 1 {
		t.Fatalf("cache round-trip called my-files again: %d calls", myFilesCalls.Load())
	}
	if legacyShareCalls.Load() != 0 {
		t.Fatalf("deprecated /drive/shares routes called %d times", legacyShareCalls.Load())
	}
}

func TestCoreRootRejectsBadPassphraseSignatureWithoutExternalFetch(t *testing.T) {
	w := newWorld(t)
	otherPass := crypto.RandomPassphrase(32)
	_, otherArmor, err := crypto.GenerateNodeKey("other", otherPass)
	if err != nil {
		t.Fatal(err)
	}
	otherKR, err := crypto.UnlockNodeKey(otherArmor, otherPass)
	if err != nil {
		t.Fatal(err)
	}
	obj := coreMyFilesObject(t, w)
	linkDto := obj["Link"].(map[string]any)["Link"].(map[string]any)
	// PassphraseSignature still valid; node pass sig forged by a different key.
	rootPassMsg := obj["Link"].(map[string]any)["Link"].(map[string]any)["NodePassphrase"].(string)
	rootPass, err := w.shareKR.DecryptArmored(rootPassMsg)
	if err != nil {
		t.Fatal(err)
	}
	badSig, err := otherKR.SignDetached(rootPass)
	if err != nil {
		t.Fatal(err)
	}
	linkDto["NodePassphraseSignature"] = badSig
	linkDto["SignatureEmail"] = w.addrEmail
	linkDto["NameSignatureEmail"] = "external-unrelated@example.org"

	var extKeyCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r *http.Request) {
		extKeyCalls.Add(1)
		_, _ = rw.Write([]byte(`{"Code":1000,"Keys":[]}`))
	})
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(obj)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	if _, err := c.Root(context.Background()); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("Root err = %v, want ErrCryptoVerification", err)
	}
	if extKeyCalls.Load() != 0 {
		t.Fatalf("own address signature failure fetched external keys %d times", extKeyCalls.Load())
	}
}

func TestCorePassphraseSigEmailSemantics(t *testing.T) {
	w := newWorld(t)
	c := &Client{
		keys: &crypto.KeyringSet{
			Addresses: map[string]*crypto.Keyring{w.addrID: w.addrKR},
		},
		addrID:        w.addrID,
		addrEmail:     w.addrEmail,
		addressEmails: map[string]string{w.addrID: w.addrEmail},
	}
	ctx := context.Background()

	if kr := c.ownAddressKeyringForEmail("ROD@test.local"); kr != w.addrKR {
		t.Fatalf("case-insensitive ownAddressKeyringForEmail failed: %v", kr)
	}

	payload := []byte("node-passphrase")
	sigByAddr, err := w.addrKR.SignDetached(payload)
	if err != nil {
		t.Fatal(err)
	}
	// Non-empty SignatureEmail of own address: only that address key verifies,
	// never the parent key even when parent key signed.
	parentSig, err := w.rootKR.SignDetached(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !c.verifyPassphraseSig(ctx, payload, []byte(sigByAddr), w.addrEmail, w.rootKR) {
		t.Fatal("own SignatureEmail with valid addr signature rejected")
	}
	if c.verifyPassphraseSig(ctx, payload, []byte(parentSig), w.addrEmail, w.rootKR) {
		t.Fatal("own SignatureEmail fell back to parent key on bad signature")
	}

	// Empty SignatureEmail (anonymous): parent key only.
	if !c.verifyPassphraseSig(ctx, payload, []byte(parentSig), "", w.rootKR) {
		t.Fatal("anonymous passphrase signature rejected with parent key")
	}
	if c.verifyPassphraseSig(ctx, payload, []byte(sigByAddr), "", w.rootKR) {
		t.Fatal("anonymous passphrase signature accepted non-parent address signature")
	}
	if c.verifyPassphraseSig(ctx, payload, []byte(parentSig), "", nil) {
		t.Fatal("anonymous passphrase signature accepted with nil parent key")
	}

	// External signer fetches and caches public keys by email.
	extPass := crypto.RandomPassphrase(32)
	_, extArmor, err := crypto.GenerateNodeKey("ext", extPass)
	if err != nil {
		t.Fatal(err)
	}
	extKR, err := crypto.UnlockNodeKey(extArmor, extPass)
	if err != nil {
		t.Fatal(err)
	}
	pubArmor, err := extKR.PublicArmored()
	if err != nil {
		t.Fatal(err)
	}
	extSig, err := extKR.SignDetached(payload)
	if err != nil {
		t.Fatal(err)
	}
	var extCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r *http.Request) {
		extCalls.Add(1)
		if r.URL.Query().Get("Email") != "signer@external.example" {
			t.Errorf("Email query = %q", r.URL.Query().Get("Email"))
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"Code": 1000,
			"Keys": []map[string]any{{"PublicKey": pubArmor, "Flags": 1}},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c.api = apiNew(srv)

	email := "signer@external.example"
	if !c.verifyPassphraseSig(ctx, payload, []byte(extSig), email, w.rootKR) {
		t.Fatal("valid external signer signature rejected")
	}
	if !c.verifyPassphraseSig(ctx, payload, []byte(extSig), email, w.rootKR) {
		t.Fatal("second external verify failed")
	}
	if extCalls.Load() != 1 {
		t.Fatalf("external public key HTTP calls = %d, want 1 (cached)", extCalls.Load())
	}
	// Bad external signature must NOT fall back to a key that actually signed it.
	if c.verifyPassphraseSig(ctx, payload, []byte(sigByAddr), email, w.addrKR) {
		t.Fatal("external SignatureEmail fell back to parent/own key")
	}
	if !bytes.Contains([]byte(pubArmor), []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Fatal("sanity public key armor")
	}
}
