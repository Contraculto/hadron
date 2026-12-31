package drive

import (
	"bytes"
	"context"

	"errors"

	"net/http"

	"sync/atomic"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func xferSecondAddress(t *testing.T, w *world) (*crypto.Keyring, string, string, []map[string]any) {
	t.Helper()
	pass := []byte(w.pass)
	_, armor, err := crypto.GenerateNodeKey("second", pass)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.UnlockNodeKey(armor, pass)
	if err != nil {
		t.Fatal(err)
	}
	email := "second@test.local"
	addrs := []map[string]any{
		{"ID": w.addrID, "Email": w.addrEmail, "Order": 0, "Status": 1,
			"Keys": []map[string]any{{"ID": "k2", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}}},
		{"ID": "addr2", "Email": email, "Order": 1, "Status": 1,
			"Keys": []map[string]any{{"ID": "k3", "PrivateKey": armor, "Primary": 1, "Active": 1}}},
	}
	return kr, armor, email, addrs
}

func TestDecryptLinkNameCheckedExactVerifierRules(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	keyB, _, emailB, addrs := xferSecondAddress(t, w)
	extPass := []byte("extpw")
	_, extArmor, err := crypto.GenerateNodeKey("ext", extPass)
	if err != nil {
		t.Fatal(err)
	}
	extKR, err := crypto.UnlockNodeKey(extArmor, extPass)
	if err != nil {
		t.Fatal(err)
	}
	extPub, err := extKR.PublicArmored()
	if err != nil {
		t.Fatal(err)
	}
	extEmail := "extsigner@other.example"
	otherEmail := "otheremail@other.example"

	var keyFetchEmails []string
	srv := xferBaseServer(t, w, map[string]bool{"addresses": true}, func(mux *http.ServeMux) {
		mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Addresses": addrs})
		})
		mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r *http.Request) {
			email := r.URL.Query().Get("Email")
			keyFetchEmails = append(keyFetchEmails, email)
			switch email {
			case extEmail:
				xferWriteJSON(rw, map[string]any{"Code": 1000, "Keys": []map[string]any{{"PublicKey": extPub, "Flags": 3}}})
			default:
				xferWriteJSON(rw, map[string]any{"Code": 1000, "Keys": []map[string]any{}})
			}
		})
	})
	defer srv.Close()
	c := xferNewClient(t, w, srv)
	parentKR := w.rootKR

	t.Run("own B signer verified via own B keyring without HTTP and not merged with own A", func(t *testing.T) {
		nameMsg, err := parentKR.EncryptArmoredSigned([]byte("from-b"), nil, keyB)
		if err != nil {
			t.Fatal(err)
		}
		before := len(keyFetchEmails)
		got, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l1", Name: nameMsg, NameSignatureEmail: emailB, SignatureEmail: w.addrEmail,
		})
		if err != nil || got != "from-b" {
			t.Fatalf("own B signed name: %q, %v", got, err)
		}
		if len(keyFetchEmails) != before {
			t.Fatalf("own email caused HTTP key fetch: %v", keyFetchEmails[before:])
		}

		// NameSignatureEmail claims own A while signature is from own B -> fails.
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l2", Name: nameMsg, NameSignatureEmail: w.addrEmail, SignatureEmail: w.addrEmail,
		}); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("own B sig with own A NameSignatureEmail must fail, got %v", err)
		}
	})

	t.Run("external NameSignatureEmail verified only against that email public keys", func(t *testing.T) {
		nameMsg, err := parentKR.EncryptArmoredSigned([]byte("ext-name"), nil, extKR)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l3", Name: nameMsg, NameSignatureEmail: extEmail, SignatureEmail: w.addrEmail,
		})
		if err != nil || got != "ext-name" {
			t.Fatalf("external signer name: %q, %v", got, err)
		}

		// Claimed NameSignatureEmail differs -> fetch returns no keys for otherEmail -> error, never accepts extKR.
		_, err = c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l4", Name: nameMsg, NameSignatureEmail: otherEmail, SignatureEmail: w.addrEmail,
		})
		if !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("mismatched NameSignatureEmail err = %v, want ErrCryptoVerification", err)
		}
	})

	t.Run("empty NameSignatureEmail with non-empty SignatureEmail uses parent key only", func(t *testing.T) {
		signedByParent, err := parentKR.EncryptArmoredSigned([]byte("p"), nil, parentKR)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l5", Name: signedByParent, NameSignatureEmail: "", SignatureEmail: w.addrEmail,
		})
		if err != nil || got != "p" {
			t.Fatalf("parent-signed with empty NameSignatureEmail: %q, %v", got, err)
		}
		signedByAddr, err := parentKR.EncryptArmoredSigned([]byte("p"), nil, w.addrKR)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{
			LinkID: "l6", Name: signedByAddr, NameSignatureEmail: "", SignatureEmail: w.addrEmail,
		}); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("address-signed with empty NameSignatureEmail must not verify against address key: %v", err)
		}
	})

	t.Run("both emails empty falls back to parent key", func(t *testing.T) {
		signedByParent, err := parentKR.EncryptArmoredSigned([]byte("pk"), nil, parentKR)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{LinkID: "l7", Name: signedByParent}); err != nil || got != "pk" {
			t.Fatalf("parent fallback: %q %v", got, err)
		}
		signedByAddr, err := parentKR.EncryptArmoredSigned([]byte("pk"), nil, w.addrKR)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{LinkID: "l8", Name: signedByAddr}); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("both emails empty with address-signed inline must fail: %v", err)
		}
	})

	t.Run("unsigned names and strict mode and nil guards", func(t *testing.T) {
		unsigned, err := parentKR.EncryptArmored([]byte("plain"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{LinkID: "u1", Name: unsigned}); err != nil {
			t.Fatalf("unsigned default: %v", err)
		}
		c.strictSignatures = true
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, &api.Link{LinkID: "u2", Name: unsigned}); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("unsigned strict: %v", err)
		}
		c.strictSignatures = false
		if _, err := c.decryptLinkNameChecked(ctx, nil, &api.Link{LinkID: "u3", Name: unsigned}); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("nil parentKR: %v", err)
		}
		if _, err := c.decryptLinkNameChecked(ctx, parentKR, nil); !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("nil link: %v", err)
		}
	})
}

func TestManifestSignatureAuthorBinding(t *testing.T) {
	w := newWorld(t)

	keyB, _, emailB, addrs := xferSecondAddress(t, w)
	extPass := []byte("extpw")
	_, extArmor, err := crypto.GenerateNodeKey("ext", extPass)
	if err != nil {
		t.Fatal(err)
	}
	extKR, err := crypto.UnlockNodeKey(extArmor, extPass)
	if err != nil {
		t.Fatal(err)
	}
	extPub, err := extKR.PublicArmored()
	if err != nil {
		t.Fatal(err)
	}
	extEmail := "manifest-author@other.example"

	rig := newXferDLRigChunks(t, w, [][]byte{[]byte("alpha-"), []byte("beta")}, true)
	rig.keyCalls = &atomic.Int32{}
	rig.extKeys = map[string]string{extEmail: extPub}
	srv2 := xferBaseServer(t, w, map[string]bool{"addresses": true}, func(mux *http.ServeMux) {
		mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Addresses": addrs})
		})
		rig.mount(t, mux)
	})
	defer srv2.Close()
	rig.setServerURL(srv2.URL)

	c := xferNewClient(t, w, srv2)

	// 1. Regression: manifest signed by own key B while SignatureEmail claims
	// own key A MUST fail (old code added all own keyrings and accepted it).
	rig.manifestSig = rig.signManifestWith(t, keyB)
	rig.signerEmail = w.addrEmail
	if _, err := downloadRigAll(t, c, rig); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("own key B manifest with claimed key A email: err=%v, want ErrCryptoVerification", err)
	}

	// Claimed own key B email with signature from key B passes using local key
	// (case-insensitive email match, no external fetch).
	rig.signerEmail = "SECOND@TEST.LOCAL"
	_ = emailB
	before := rig.keyCalls.Load()
	got, err := downloadRigAll(t, c, rig)
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("claimed own B manifest: err=%v", err)
	}
	if rig.keyCalls.Load() != before {
		t.Fatalf("own email triggered external key HTTP fetch: %d", rig.keyCalls.Load()-before)
	}

	// 2. External claimed email manifest signed by external key passes via pubkey fetch.
	rig.manifestSig = rig.signManifestWith(t, extKR)
	rig.signerEmail = extEmail
	got, err = downloadRigAll(t, c, rig)
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("external manifest author: err=%v", err)
	}

	// 3. Anonymous manifest (SignatureEmail empty): node key passes, address key fails.
	rig.signerEmail = ""
	rig.manifestSig = rig.signManifestWith(t, rig.fileKR)
	got, err = downloadRigAll(t, c, rig)
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("anonymous node-key manifest: err=%v", err)
	}
	rig.manifestSig = rig.signManifestWith(t, w.addrKR)
	if _, err := downloadRigAll(t, c, rig); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("anonymous manifest signed by address key must fail: %v", err)
	}

	// WithoutManifestVerification still opts out explicitly.
	got, err = downloadRigAll(t, c, rig, WithoutManifestVerification())
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("WithoutManifestVerification: err=%v", err)
	}
}

func TestCKPSignatureEmailSelection(t *testing.T) {
	w := newWorld(t)
	rig := newXferDLRigChunks(t, w, [][]byte{[]byte("ckp-body")}, true)

	// CKP signed by address A with link.SignatureEmail = A and decoy NameSignatureEmail
	// pointing at nonexistent external email must verify via SignatureEmail (and
	// SignatureEmail on revision set to node key author so manifest also passes).
	skBytes := rig.sk.Key
	addrSig, err := w.addrKR.SignDetached(skBytes)
	if err != nil {
		t.Fatal(err)
	}
	rig.link.FileProperties.ContentKeyPacketSignature = addrSig
	rig.link.SignatureEmail = w.addrEmail
	rig.link.NameSignatureEmail = "decoy-name-sig@other.example"
	rig.manifestSig = rig.signManifestWith(t, rig.fileKR)
	rig.signerEmail = "" // anonymous manifest verified by node key

	srv := xferNewServer(t, w, func(mux *http.ServeMux) { rig.mount(t, mux) })
	defer srv.Close()
	rig.setServerURL(srv.URL)
	c := xferNewClient(t, w, srv)

	got, err := downloadRigAll(t, c, rig)
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("CKP signed by SignatureEmail address rejected: %v", err)
	}

	// CKP signed by address A with SignatureEmail empty (NameSignatureEmail = A decoy):
	// must NOT trust NameSignatureEmail; with node-key CKP replaced by address-only
	// signature it fails CKP verification.
	rig.link.SignatureEmail = ""
	rig.link.NameSignatureEmail = w.addrEmail
	if _, err := downloadRigAll(t, c, rig); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("CKP must not use NameSignatureEmail: err=%v", err)
	}
}
