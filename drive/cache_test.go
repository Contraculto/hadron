package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/cache"
)

func TestNewUsesCryptoCache(t *testing.T) {
	w := newWorld(t)

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	if err := c.SetCrypto("u1", &cache.CachedCrypto{
		User: api.User{
			ID:    "u1",
			Name:  "rod",
			Email: w.addrEmail,
			Keys:  []api.Key{{ID: "k1", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		},
		Addresses: []api.Address{{
			ID:     w.addrID,
			Email:  w.addrEmail,
			Order:  0,
			Status: 1,
			Keys:   []api.Key{{ID: "k2", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		}},
		Salts: []api.KeySalt{},
	}, time.Hour); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "User": map[string]any{
			"ID": "u1", "Name": "rod", "Email": w.addrEmail,
			"Keys": []map[string]any{{"ID": "k1", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}},
		}})
	})
	mux.HandleFunc("/core/v4/addresses", func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected address fetch") })
	mux.HandleFunc("/core/v4/keys/salts", func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected salts fetch") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(c))
	if err != nil {
		t.Fatal(err)
	}
	if client.addrEmail != w.addrEmail {
		t.Fatalf("addrEmail = %q", client.addrEmail)
	}
}

func TestNewUsesEntityCache(t *testing.T) {
	w := newWorld(t)

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	if err := c.SetCrypto("u1", &cache.CachedCrypto{
		User: api.User{
			ID:    "u1",
			Name:  "rod",
			Email: w.addrEmail,
			Keys:  []api.Key{{ID: "k1", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		},
		Addresses: []api.Address{{
			ID:     w.addrID,
			Email:  w.addrEmail,
			Order:  0,
			Status: 1,
			Keys:   []api.Key{{ID: "k2", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		}},
		Salts: []api.KeySalt{},
	}, time.Hour); err != nil {
		t.Fatal(err)
	}

	passMsg, err := w.addrKR.EncryptArmored(w.sharePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(w.sharePass)
	if err != nil {
		t.Fatal(err)
	}
	rootHashKeyMsg, err := w.rootKR.EncryptArmored(w.rootHashKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rootPassMsg, err := w.shareKR.EncryptArmored(w.rootPass, nil)
	if err != nil {
		t.Fatal(err)
	}

	sharesList, _ := json.Marshal([]api.ShareMetadata{{
		ShareID:  w.shareID,
		LinkID:   w.rootID,
		VolumeID: "vol1",
		Type:     1,
		State:    1,
		Flags:    1,
	}})
	share := api.Share{
		ShareMetadata: api.ShareMetadata{
			ShareID:  w.shareID,
			LinkID:   w.rootID,
			VolumeID: "vol1",
			Type:     1,
			State:    1,
			Flags:    1,
		},
		AddressID:           w.addrID,
		AddressKeyID:        "k2",
		Key:                 w.shareArmor,
		Passphrase:          passMsg,
		PassphraseSignature: passSig,
	}
	shareData, _ := json.Marshal(share)
	rootLink := api.Link{
		LinkID:         w.rootID,
		Type:           1,
		State:          1,
		NodeKey:        w.rootArmor,
		NodePassphrase: rootPassMsg,
		FolderProperties: &api.FolderProperties{
			NodeHashKey: rootHashKeyMsg,
		},
	}
	rootLinkData, _ := json.Marshal(rootLink)

	if err := c.SetEntity("u1", "shares", "list", sharesList, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "share", w.shareID, shareData, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "root_link", w.rootID, rootLinkData, time.Hour); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "User": map[string]any{
			"ID": "u1", "Name": "rod", "Email": w.addrEmail,
			"Keys": []map[string]any{{"ID": "k1", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}},
		}})
	})
	mux.HandleFunc("/core/v4/addresses", func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected address fetch") })
	mux.HandleFunc("/core/v4/keys/salts", func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected salts fetch") })
	mux.HandleFunc("/drive/v2/shares/my-files", func(http.ResponseWriter, *http.Request) {
		t.Fatal("unexpected my-files fetch on warm root cache")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(c))
	if err != nil {
		t.Fatal(err)
	}
	root, err := client.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if root.ShareID != w.shareID || root.LinkID != w.rootID {
		t.Fatalf("root = %+v", root)
	}
	if len(root.hashKey) == 0 {
		t.Fatal("root hash key not decrypted")
	}
}
