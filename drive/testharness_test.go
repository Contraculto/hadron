package drive

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

// world holds a fully generated fake account for drive tests.
type world struct {
	pass      string
	addrID    string
	addrEmail string
	addrArmor string
	addrKR    *crypto.Keyring

	sharePass   []byte
	shareArmor  string
	shareKR     *crypto.Keyring
	shareID     string
	rootID      string
	rootPass    []byte
	rootArmor   string
	rootKR      *crypto.Keyring
	rootHashKey []byte
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		pass:      "mailbox-pw",
		addrID:    "addr1",
		addrEmail: "rod@test.local",
		shareID:   "share1",
		rootID:    "rootlink1",
	}

	// Address key doubles as the user key (direct unlock, no token).
	_, addrArmor, err := crypto.GenerateNodeKey("rod", []byte(w.pass))
	if err != nil {
		t.Fatal(err)
	}
	w.addrArmor = addrArmor
	w.addrKR, err = crypto.UnlockNodeKey(addrArmor, []byte(w.pass))
	if err != nil {
		t.Fatal(err)
	}

	// Share key.
	w.sharePass = crypto.RandomPassphrase(32)
	_, w.shareArmor, err = crypto.GenerateNodeKey("share", w.sharePass)
	if err != nil {
		t.Fatal(err)
	}
	w.shareKR, err = crypto.UnlockNodeKey(w.shareArmor, w.sharePass)
	if err != nil {
		t.Fatal(err)
	}

	// Root folder has its own node key; the share key only unlocks its passphrase.
	w.rootPass = crypto.RandomPassphrase(32)
	_, w.rootArmor, err = crypto.GenerateNodeKey("root", w.rootPass)
	if err != nil {
		t.Fatal(err)
	}
	w.rootKR, err = crypto.UnlockNodeKey(w.rootArmor, w.rootPass)
	if err != nil {
		t.Fatal(err)
	}

	// Root folder's name-hash key (used by Upload later).
	w.rootHashKey = crypto.RandomPassphrase(32)
	return w
}

// userPayload builds GET /core/v4/users response bytes.
func (w *world) userPayload() []byte {
	payload := map[string]any{"Code": 1000, "User": map[string]any{
		"ID": "u1", "Name": "rod", "Email": w.addrEmail,
		"Keys": []map[string]any{{"ID": "k1", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}},
	}}
	b, _ := json.Marshal(payload)
	return b
}

// addressesPayload builds GET /core/v4/addresses response bytes.
func (w *world) addressesPayload() []byte {
	payload := map[string]any{"Code": 1000, "Addresses": []map[string]any{{
		"ID": w.addrID, "Email": w.addrEmail, "Order": 0, "Status": 1,
		"Keys": []map[string]any{{"ID": "k2", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}},
	}}}
	b, _ := json.Marshal(payload)
	return b
}

// saltsPayload builds GET /core/v4/keys/salts response bytes.
func (w *world) saltsPayload() []byte {
	return []byte(`{"Code":1000,"KeySalts":[]}`)
}

// sharePayloads returns the /drive/shares list and /drive/shares/{id} detail
// responses for this world.
func (w *world) sharePayloads(t *testing.T) (list, detail []byte) {
	t.Helper()
	passMsg, err := w.addrKR.EncryptArmored(w.sharePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(w.sharePass)
	if err != nil {
		t.Fatal(err)
	}

	listObj := map[string]any{"Code": 1000, "Shares": []map[string]any{{
		"ShareID": w.shareID, "LinkID": w.rootID, "VolumeID": "vol1", "Type": 1, "State": 1, "Flags": 1,
	}}}
	detailObj := map[string]any{"Code": 1000,
		"ShareID": w.shareID, "LinkID": w.rootID, "VolumeID": "vol1", "Type": 1, "State": 1,
		"AddressID": w.addrID, "AddressKeyID": "k2",
		"Key": w.shareArmor, "Passphrase": passMsg, "PassphraseSignature": passSig,
	}
	list, _ = json.Marshal(listObj)
	detail, _ = json.Marshal(detailObj)
	return list, detail
}

// rootLinkPayload returns the GET /drive/shares/{shareID}/links/{rootID} payload.
func (w *world) rootLinkPayload(t *testing.T) []byte {
	t.Helper()
	rootPassMsg, err := w.shareKR.EncryptArmored(w.rootPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	rootPassSig, err := w.addrKR.SignDetached(w.rootPass)
	if err != nil {
		t.Fatal(err)
	}
	rootHashKeyMsg, err := w.rootKR.EncryptArmored(w.rootHashKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"Code": 1000, "Link": map[string]any{
		"LinkID": w.rootID, "ParentLinkID": "", "Type": 1, "State": 1, "Name": "", "Size": 0,
		"NodeKey": w.rootArmor, "NodePassphrase": rootPassMsg, "NodePassphraseSignature": rootPassSig,
		"FolderProperties": map[string]any{"NodeHashKey": rootHashKeyMsg},
	}}
	b, _ := json.Marshal(payload)
	return b
}

// verificationPayload returns the GET /drive/v2/volumes/.../verification
// response used by data-integrity v2 upload tests.
func verificationPayload() []byte {
	return []byte(`{"Code":1000,"VerificationCode":"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="}`)
}

// newServer serves keys, salts, v2 my-files, and default v2 volume routes for
// this world. Extra handlers are registered on their own mux that takes
// precedence over every default route, so overrides never collide on pattern
// registration.
func (w *world) newServer(t *testing.T, extra func(mux *http.ServeMux)) *httptest.Server {
	t.Helper()
	list, detail := w.sharePayloads(t)
	mux := http.NewServeMux()
	defaults := http.NewServeMux()
	defaults.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	defaults.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	defaults.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	defaults.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	defaults.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(detail) })
	defaults.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	defaults.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = rw.Write(coreMyFilesPayload(t, w))
	})
	var srv *httptest.Server
	defaults.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req api.BlockUploadReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		links := make([]map[string]any, len(req.BlockList))
		for i := range req.BlockList {
			links[i] = map[string]any{
				"Index": req.BlockList[i].Index, "Token": "tok", "BareURL": srv.URL + "/block-upload",
			}
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "UploadLinks": links})
	})
	defaults.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	defaults.HandleFunc("/drive/v2/volumes/", func(rw http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/verification"):
			_, _ = rw.Write(verificationPayload())
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/trash_multiple"):
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		case r.Method == http.MethodGet && strings.Contains(path, "/folders/") && strings.HasSuffix(path, "/children"):
			_, _ = rw.Write(coreChildrenJSON(t, []string{}, nil, false))
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/links"):
			_, _ = rw.Write([]byte(`{"Code":1000,"Links":[]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/files"):
			_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"rev1"}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/revisions"):
			_, _ = rw.Write([]byte(`{"Code":1000,"Revision":{"ID":"newrev"}}`))
		case r.Method == http.MethodPut && strings.Contains(path, "/files/") && strings.Contains(path, "/revisions/"):
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	})
	if extra != nil {
		extra(mux)
	}
	root := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(rw, r)
			return
		}
		defaults.ServeHTTP(rw, r)
	})
	srv = httptest.NewServer(root)
	return srv
}

func manifestSigForHashes(t *testing.T, w *world, b64Hashes ...string) string {
	t.Helper()
	var input []byte
	for _, h := range b64Hashes {
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, raw...)
	}
	sig, err := w.addrKR.SignDetached(input)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func apiNew(srv *httptest.Server) *api.Client {
	c := api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})
	c.SetAuth("uid", "tok")
	return c
}

func (w *world) newClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := New(context.Background(), apiNew(srv), w.pass)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
