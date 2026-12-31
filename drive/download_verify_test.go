package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

type multiFileFixture struct {
	link   map[string]any
	blocks []map[string]any
	bodies map[string][]byte
	hashes []string
}

func makeMultiFileFixture(t *testing.T, w *world, id string, chunks [][]byte, blockSigner *crypto.Keyring, blockEmail string) *multiFileFixture {
	t.Helper()
	nodePass := crypto.RandomPassphrase(32)
	_, nodeArmor, err := crypto.GenerateNodeKey("filenode", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(nodeArmor, nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := w.rootKR.EncryptArmored([]byte("multi.bin"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	ckpSig, err := nodeKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}

	fx := &multiFileFixture{bodies: map[string][]byte{}}
	total := 0
	for i, chunk := range chunks {
		enc, err := sk.EncryptBlock(chunk)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(enc)
		hashB64 := base64.StdEncoding.EncodeToString(sum[:])
		path := fmt.Sprintf("/blocks/%s/%d", id, i+1)
		blk := map[string]any{
			"Index": i + 1, "BareURL": path, "Token": fmt.Sprintf("tok-%d", i+1), "Hash": hashB64,
		}
		if blockSigner != nil {
			rawSig, err := blockSigner.SignDetachedRaw(chunk)
			if err != nil {
				t.Fatal(err)
			}
			sigPacket, err := sk.EncryptDetachedSignature(rawSig)
			if err != nil {
				t.Fatal(err)
			}
			keyPacket, err := sk.EncryptKeyPacket(nodeKR)
			if err != nil {
				t.Fatal(err)
			}
			encSig, err := crypto.ArmorPackets(append(keyPacket, sigPacket...))
			if err != nil {
				t.Fatal(err)
			}
			blk["EncSignature"] = encSig
		}
		if blockEmail != "" {
			blk["SignatureEmail"] = blockEmail
		}
		fx.blocks = append(fx.blocks, blk)
		fx.bodies[path] = enc
		fx.hashes = append(fx.hashes, hashB64)
		total += len(chunk)
	}
	fx.link = map[string]any{
		"LinkID": id, "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 1,
		"Name": nameMsg, "Size": total,
		"NodeKey": nodeArmor, "NodePassphrase": passMsg,
		"FileProperties": map[string]any{
			"ContentKeyPacket": ckp, "ContentKeyPacketSignature": ckpSig,
			"ActiveRevision": map[string]any{"ID": "rev1", "Size": total, "State": 1},
		},
	}
	return fx
}

func manifestForHashes(t *testing.T, signer *crypto.Keyring, hashes []string, thumbHashes ...string) string {
	t.Helper()
	var input []byte
	for _, h := range append(append([]string{}, thumbHashes...), hashes...) {
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, raw...)
	}
	sig, err := signer.SignDetached(input)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func serveMultiFixture(t *testing.T, w *world, fx *multiFileFixture, revExtra map[string]any, customBlocks []map[string]any, srvHolder **httptest.Server) (*httptest.Server, *int32) {
	t.Helper()
	fetches := new(int32)
	bodies := fx.bodies
	var srv *httptest.Server
	extra := func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, fx.link["LinkID"].(string)))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(fx.link), true))
		mux.HandleFunc("/drive/v2/volumes/vol1/files/", func(rw http.ResponseWriter, r *http.Request) {
			blocks := customBlocks
			if blocks == nil {
				blocks = fx.blocks
			}
			from, _ := strconv.Atoi(r.URL.Query().Get("FromBlockIndex"))
			if from < 1 {
				from = 1
			}
			ps, _ := strconv.Atoi(r.URL.Query().Get("PageSize"))
			if ps <= 0 {
				ps = 20
			}
			var selected []map[string]any
			if ps == 1 {
				for _, b := range blocks {
					if idx, ok := b["Index"].(int); ok && idx == from {
						selected = append(selected, b)
						break
					}
				}
			} else {
				for _, b := range blocks {
					idx, ok := b["Index"].(int)
					if !ok || idx < from {
						continue
					}
					selected = append(selected, b)
					if len(selected) >= ps {
						break
					}
				}
			}
			outBlocks := make([]map[string]any, 0, len(selected))
			for _, b := range selected {
				cp := map[string]any{}
				for k, v := range b {
					cp[k] = v
				}
				cp["BareURL"] = srv.URL + b["BareURL"].(string)
				outBlocks = append(outBlocks, cp)
			}
			rev := map[string]any{"ID": "rev1", "State": 1, "Blocks": outBlocks, "SignatureEmail": w.addrEmail}
			for k, v := range revExtra {
				rev[k] = v
			}
			b, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": rev})
			_, _ = rw.Write(b)
		})
		mux.HandleFunc("/blocks/", func(rw http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(fetches, 1)
			_, _ = rw.Write(bodies[r.URL.Path])
		})
	}
	srv = w.newServer(t, extra)
	*srvHolder = srv
	return srv, fetches
}

func downloadListedFile(t *testing.T, srv *httptest.Server, w *world, opts ...TransferOption) (io.ReadCloser, error, error) {
	t.Helper()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		return nil, nil, err
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		return nil, nil, fmt.Errorf("list failed: %v (%d)", err, len(nodes))
	}
	rc, dlErr := c.Download(context.Background(), nodes[0], opts...)
	return rc, dlErr, nil
}

func TestDownloadRejectsBadManifestAndMetadataBeforeStreaming(t *testing.T) {
	w := newWorld(t)
	chunks := [][]byte{[]byte("hello-"), []byte("world")}
	_, foreignArmor, err := crypto.GenerateNodeKey("foreign", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	fkr, err := crypto.UnlockNodeKey(foreignArmor, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}

	base := makeMultiFileFixture(t, w, "file1", chunks, w.addrKR, w.addrEmail)
	validManifest := manifestForHashes(t, w.addrKR, base.hashes)
	unrelatedManifest := manifestForHashes(t, fkr, base.hashes)
	swapped := []string{base.hashes[1], base.hashes[0]}
	wrongOrderManifest := manifestForHashes(t, w.addrKR, swapped)

	gapBlocks := []map[string]any{base.blocks[0], cloneMap(base.blocks[1])}
	gapBlocks[1]["Index"] = 3
	gapHashes := []string{base.hashes[0], base.hashes[1]}
	gapManifest := manifestForHashes(t, w.addrKR, gapHashes)

	for _, tc := range []struct {
		name     string
		revExtra map[string]any
		blocks   []map[string]any
		wantIs   error
	}{
		{"missing manifest", map[string]any{"ManifestSignature": ""}, nil, ErrCryptoVerification},
		{"garbage manifest", map[string]any{"ManifestSignature": "garbage"}, nil, ErrCryptoVerification},
		{"unrelated signer manifest", map[string]any{"ManifestSignature": unrelatedManifest}, nil, ErrCryptoVerification},
		{"manifest wrong block order", map[string]any{"ManifestSignature": wrongOrderManifest}, nil, ErrCryptoVerification},
		{"non-contiguous blocks 1 and 3", map[string]any{"ManifestSignature": gapManifest}, gapBlocks, ErrCryptoVerification},
		{"empty blocks", map[string]any{"ManifestSignature": validManifest}, []map[string]any{}, ErrNoActiveRevision},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			s, fetches := serveMultiFixture(t, w, base, tc.revExtra, tc.blocks, &srv)
			defer s.Close()
			rc, err, setupErr := downloadListedFile(t, s, w)
			if setupErr != nil {
				t.Fatal(setupErr)
			}
			if rc != nil {
				_ = rc.Close()
			}
			if !errors.Is(err, tc.wantIs) {
				t.Fatalf("Download err = %v, want %v", err, tc.wantIs)
			}
			if got := atomic.LoadInt32(fetches); got != 0 {
				t.Fatalf("%d blocks fetched before manifest verification failed", got)
			}
		})
	}
}

func cloneMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestDownloadWithoutManifestVerificationOption(t *testing.T) {
	w := newWorld(t)
	chunks := [][]byte{[]byte("hello-"), []byte("world")}
	fx := makeMultiFileFixture(t, w, "file1", chunks, w.addrKR, w.addrEmail)

	for _, sig := range []string{"", "garbage"} {
		var srv *httptest.Server
		s, _ := serveMultiFixture(t, w, fx, map[string]any{"ManifestSignature": sig}, nil, &srv)
		if _, err, setupErr := downloadListedFile(t, s, w); setupErr != nil || !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("without opt-out: err = %v (setup %v), want ErrCryptoVerification", err, setupErr)
		}
		rc, err, setupErr := downloadListedFile(t, s, w, WithoutManifestVerification())
		if setupErr != nil || err != nil {
			s.Close()
			t.Fatalf("with opt-out: err = %v (setup %v)", err, setupErr)
		}
		got, readErr := io.ReadAll(rc)
		_ = rc.Close()
		s.Close()
		if readErr != nil || !bytes.Equal(got, []byte("hello-world")) {
			t.Fatalf("opt-out read = %q, %v", got, readErr)
		}
	}
}

func TestDownloadContentKeyPacketSignatureChecks(t *testing.T) {
	w := newWorld(t)
	fx := makeMultiFileFixture(t, w, "file1", [][]byte{[]byte("body")}, w.addrKR, w.addrEmail)
	validManifest := manifestForHashes(t, w.addrKR, fx.hashes)

	// Legacy CKP signature by address key verifies via address fallback.
	filePassMsg, _ := fx.link["NodePassphrase"].(string)
	pass, err := w.rootKR.DecryptArmored(filePassMsg)
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(fx.link["NodeKey"].(string), pass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := nodeKR.SessionKeyFromPacket(fx.link["FileProperties"].(map[string]any)["ContentKeyPacket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	legacyAddrSig, err := w.addrKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}
	fp := fx.link["FileProperties"].(map[string]any)
	origCkpSig := fp["ContentKeyPacketSignature"].(string)

	t.Run("address-signed CKP accepted", func(t *testing.T) {
		fp["ContentKeyPacketSignature"] = legacyAddrSig
		fx.link["SignatureEmail"] = w.addrEmail
		defer func() {
			fp["ContentKeyPacketSignature"] = origCkpSig
			delete(fx.link, "SignatureEmail")
		}()
		var srv *httptest.Server
		s, _ := serveMultiFixture(t, w, fx, map[string]any{"ManifestSignature": validManifest}, nil, &srv)
		defer s.Close()
		rc, err, setupErr := downloadListedFile(t, s, w)
		if setupErr != nil || err != nil {
			t.Fatalf("Download: %v (setup %v)", err, setupErr)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || string(got) != "body" {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	t.Run("garbage CKP signature rejected before blocks", func(t *testing.T) {
		fp["ContentKeyPacketSignature"] = "garbage"
		defer func() { fp["ContentKeyPacketSignature"] = origCkpSig }()
		var srv *httptest.Server
		s, fetches := serveMultiFixture(t, w, fx, map[string]any{"ManifestSignature": validManifest}, nil, &srv)
		defer s.Close()
		rc, err, setupErr := downloadListedFile(t, s, w)
		if setupErr != nil || !errors.Is(err, ErrCryptoVerification) {
			t.Fatalf("err = %v (setup %v), want ErrCryptoVerification", err, setupErr)
		}
		if rc != nil {
			_ = rc.Close()
		}
		if atomic.LoadInt32(fetches) != 0 {
			t.Fatal("blocks were fetched despite bad CKP signature")
		}
	})

	t.Run("empty CKP signature allowed when manifest valid", func(t *testing.T) {
		fp["ContentKeyPacketSignature"] = ""
		defer func() { fp["ContentKeyPacketSignature"] = origCkpSig }()
		var srv *httptest.Server
		s, _ := serveMultiFixture(t, w, fx, map[string]any{"ManifestSignature": validManifest}, nil, &srv)
		defer s.Close()
		rc, err, setupErr := downloadListedFile(t, s, w)
		if setupErr != nil || err != nil {
			t.Fatalf("Download: %v (setup %v)", err, setupErr)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || string(got) != "body" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestDownloadBlockSignatureByUnrelatedKeyRejected(t *testing.T) {
	// Default behavior (official SDK): bad EncSignature is ignored on download
	// as long as manifest signature, ciphertext SHA-256 and SEIPD integrity hold.
	w := newWorld(t)
	_, foreignArmor, err := crypto.GenerateNodeKey("evil", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	foreignKR, err := crypto.UnlockNodeKey(foreignArmor, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	fx := makeMultiFileFixture(t, w, "file1", [][]byte{[]byte("secret")}, foreignKR, "attacker@other.test")
	manifestSig := manifestForHashes(t, w.addrKR, fx.hashes)

	var srv *httptest.Server
	s, _ := serveMultiFixture(t, w, fx, map[string]any{
		"ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
	}, nil, &srv)
	defer s.Close()

	rc, err, setupErr := downloadListedFile(t, s, w)
	if setupErr != nil || err != nil {
		t.Fatalf("manifest is valid so Download should return a reader: err=%v setup=%v", err, setupErr)
	}
	body, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil || string(body) != "secret" {
		t.Fatalf("default download with bad EncSignature = %q, err=%v; want plaintext and nil err", body, readErr)
	}

	// Opt-in WithBlockSignatureVerification enforces EncSignature and rejects it.
	rc, err, setupErr = downloadListedFile(t, s, w, WithBlockSignatureVerification())
	if setupErr != nil || err != nil {
		t.Fatalf("opt-in manifest valid: err=%v setup=%v", err, setupErr)
	}
	_, readErr = io.ReadAll(rc)
	_ = rc.Close()
	if !errors.Is(readErr, ErrCryptoVerification) {
		t.Fatalf("opt-in ReadAll err = %v, want ErrCryptoVerification for foreign block signature", readErr)
	}
}

func TestDownloadMultiAddressSignerVerification(t *testing.T) {
	w := newWorld(t)
	secondaryPass := w.pass
	_, secondArmor, err := crypto.GenerateNodeKey("second", []byte(secondaryPass))
	if err != nil {
		t.Fatal(err)
	}
	secondKR, err := crypto.UnlockNodeKey(secondArmor, []byte(secondaryPass))
	if err != nil {
		t.Fatal(err)
	}
	secondaryEmail := "second@test.local"

	// File manifest and block signature both signed by non-primary address 2,
	// with SignatureEmail mixed-case to exercise case-insensitive lookup.
	chunks := [][]byte{[]byte("part1-"), []byte("part2")}
	fx := makeMultiFileFixture(t, w, "file1", chunks, secondKR, secondaryEmail)
	manifestSig := manifestForHashes(t, secondKR, fx.hashes)

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(map[string]any{"Code": 1000, "Addresses": []map[string]any{
			{"ID": w.addrID, "Email": w.addrEmail, "Order": 0, "Status": 1,
				"Keys": []map[string]any{{"ID": "k2", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}}},
			{"ID": "addr2", "Email": secondaryEmail, "Order": 1, "Status": 1,
				"Keys": []map[string]any{{"ID": "k3", "PrivateKey": secondArmor, "Primary": 1, "Active": 1}}},
		}})
		_, _ = rw.Write(b)
	})
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, fx.link["LinkID"].(string)))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(fx.link), true))
	var srv *httptest.Server
	revSigEmail := "SECOND@test.local"
	mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		blocks := []map[string]any{}
		if r.URL.Query().Get("FromBlockIndex") != "3" {
			// Reverse server order within the page: client must sort before manifest hashing and streaming.
			for i := len(fx.blocks) - 1; i >= 0; i-- {
				cp := cloneMap(fx.blocks[i])
				cp["BareURL"] = srv.URL + cp["BareURL"].(string)
				blocks = append(blocks, cp)
			}
		}
		b, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": "rev1", "State": 1, "ManifestSignature": manifestSig,
			"SignatureEmail": revSigEmail, "Blocks": blocks,
		}})
		_, _ = rw.Write(b)
	})
	mux.HandleFunc("/blocks/", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(fx.bodies[r.URL.Path])
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	if c.addressEmails["addr2"] != secondaryEmail {
		t.Fatalf("New did not populate addressEmails: %v", c.addressEmails)
	}
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("List: %v", err)
	}
	rc, err := c.Download(context.Background(), nodes[0])
	if err != nil {
		t.Fatalf("Download with non-primary address signatures: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, []byte("part1-part2")) {
		t.Fatalf("got %q, err %v", got, err)
	}

	// Opt-in block signature verification also passes with matching block SignatureEmail.
	rcB, err := c.Download(context.Background(), nodes[0], WithBlockSignatureVerification())
	if err != nil {
		t.Fatalf("Download with opt-in block sigs: %v", err)
	}
	gotB, err := io.ReadAll(rcB)
	_ = rcB.Close()
	if err != nil || !bytes.Equal(gotB, []byte("part1-part2")) {
		t.Fatalf("opt-in block sig got %q, err %v", gotB, err)
	}

	// Anonymous (empty SignatureEmail) verifies ONLY with node key, never all
	// address keyrings: manifest signed by secondKR must now fail.
	revSigEmail = ""
	if _, err := c.Download(context.Background(), nodes[0]); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("empty SignatureEmail with address-signed manifest: err=%v, want ErrCryptoVerification", err)
	}
}

func TestDownloadThumbnailManifestAndBase64Errors(t *testing.T) {
	w := newWorld(t)
	fx := makeMultiFileFixture(t, w, "file1", [][]byte{[]byte("content")}, nil, "")
	thumbHash := sha256.Sum256([]byte("encrypted-thumb"))
	thumbB64 := base64.StdEncoding.EncodeToString(thumbHash[:])
	thumbOnlyWrong := manifestForHashes(t, w.addrKR, fx.hashes)
	withThumb := manifestForHashes(t, w.addrKR, fx.hashes, thumbB64)

	var srv *httptest.Server
	revExtra := map[string]any{
		"ManifestSignature": withThumb,
		"Thumbnails":        []map[string]any{{"Hash": thumbB64}},
	}
	s, fetches := serveMultiFixture(t, w, fx, revExtra, nil, &srv)
	rc, err, setupErr := downloadListedFile(t, s, w)
	if setupErr != nil || err != nil {
		t.Fatalf("Download with thumbnails manifest: %v (setup %v)", err, setupErr)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "content" {
		t.Fatalf("got %q, %v", got, err)
	}

	revExtra["Thumbnails"] = []map[string]any{{"Hash": "!!!not-base64!!!"}}
	revExtra["ManifestSignature"] = withThumb
	if _, err, setupErr := downloadListedFile(t, s, w); setupErr != nil || !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("invalid thumbnail base64: err = %v (setup %v), want ErrCryptoVerification", err, setupErr)
	}

	revExtra["Thumbnails"] = []map[string]any{{"Hash": thumbB64}}
	revExtra["ManifestSignature"] = thumbOnlyWrong
	if _, err, setupErr := downloadListedFile(t, s, w); setupErr != nil || !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("manifest ignoring thumbnail hash: err = %v (setup %v), want ErrCryptoVerification", err, setupErr)
	}
	if atomic.LoadInt32(fetches) != 1 {
		t.Fatalf("only the first valid download should have fetched a block, fetched=%d", atomic.LoadInt32(fetches))
	}
}
