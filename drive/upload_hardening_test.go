package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/crypto"
)

var uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestClientUIDGenerationOptionAndCachePersistence(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()

	c1, err := New(context.Background(), apiNew(srv), w.pass)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := New(context.Background(), apiNew(srv), w.pass)
	if err != nil {
		t.Fatal(err)
	}
	if !uuidV4Re.MatchString(c1.clientUID) || !uuidV4Re.MatchString(c2.clientUID) {
		t.Fatalf("invalid UUIDv4 ClientUIDs: %q, %q", c1.clientUID, c2.clientUID)
	}
	if c1.clientUID == c2.clientUID {
		t.Fatal("distinct cacheless Client instances must not share a generated ClientUID")
	}
	if got := c1.getClientUID(); got != c1.clientUID {
		t.Fatalf("getClientUID not stable: %q vs %q", got, c1.clientUID)
	}

	cOpt, err := New(context.Background(), apiNew(srv), w.pass, WithClientUID("fixed-client-uid"))
	if err != nil {
		t.Fatal(err)
	}
	if cOpt.clientUID != "fixed-client-uid" {
		t.Fatalf("WithClientUID ignored: %q", cOpt.clientUID)
	}

	dir := t.TempDir()
	cc, err := cache.Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	cached1, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	cached2, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	if cached1.clientUID == "" || cached1.clientUID != cached2.clientUID {
		t.Fatalf("ClientUID not persisted/restored via cache: %q vs %q", cached1.clientUID, cached2.clientUID)
	}

	manual1, manual2 := &Client{}, &Client{}
	if manual1.getClientUID() == "" || manual1.getClientUID() == manual2.getClientUID() {
		t.Fatal("manual Clients must lazily get distinct stable ClientUIDs")
	}
}

func TestIntendedUploadSize(t *testing.T) {
	for _, tc := range []struct {
		size, offset int64
		want         int64
		nil          bool
	}{
		{size: 0, offset: 0, nil: true},
		{size: 50_000, offset: 0, nil: true},
		{size: 100_000, offset: 0, nil: true},
		{size: 100_001, offset: 0, want: 100_000},
		{size: 250_999, offset: 123, want: 200_000},
	} {
		r := bytes.NewReader(make([]byte, tc.size))
		if _, err := r.Seek(tc.offset, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		got := intendedUploadSize(r)
		if tc.nil {
			if got != nil {
				t.Fatalf("size %d: got %d, want nil", tc.size, *got)
			}
		} else if got == nil || *got != tc.want {
			t.Fatalf("size %d offset %d: got %v, want %d", tc.size, tc.offset, got, tc.want)
		}
		if pos, _ := r.Seek(0, io.SeekCurrent); pos != tc.offset {
			t.Fatalf("size %d: reader position not restored: %d", tc.size, pos)
		}
	}
	if got := intendedUploadSize(bytes.NewBuffer(make([]byte, 500_000))); got != nil {
		t.Fatalf("non-seeker should return nil, got %d", *got)
	}
}

func TestUploadBodyClientUIDAndIntendedSizePreserveContent(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("z"), 150_500)

	var createBody map[string]any
	uploaded := map[string][]byte{}
	var mu sync.Mutex
	var srv *httptest.Server
	srv = w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&createBody)
			_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"sizef","RevisionID":"sizerev"}}`))
		})
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"UploadLinks":[{"Index":1,"Token":"size-tok","BareURL":"` + srv.URL + `/up"}]}`))
		})
		mux.HandleFunc("/up", func(rw http.ResponseWriter, r *http.Request) {
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			fh, _, err := r.FormFile("Block")
			if err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = fh.Close() }()
			data, _ := io.ReadAll(fh)
			mu.Lock()
			uploaded["size-tok"] = data
			mu.Unlock()
			_, _ = rw.Write([]byte(`ok`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/sizef/revisions/sizerev", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(context.Background(), root, "sized.bin", bytes.NewReader(plaintext)); err != nil {
		t.Fatal(err)
	}
	if createBody["ClientUID"] != c.clientUID || c.clientUID == "" {
		t.Fatalf("create ClientUID = %v, client = %q", createBody["ClientUID"], c.clientUID)
	}
	if createBody["IntendedUploadSize"] != float64(100_000) {
		t.Fatalf("IntendedUploadSize = %v, want 100000", createBody["IntendedUploadSize"])
	}

	nodePass, err := w.rootKR.DecryptArmored(createBody["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(createBody["NodeKey"].(string), nodePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := nodeKR.SessionKeyFromPacket(createBody["ContentKeyPacket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	enc := uploaded["size-tok"]
	mu.Unlock()
	plain, err := sk.DecryptBlock(enc)
	if err != nil || !bytes.Equal(plain, plaintext) {
		t.Fatalf("uploaded content changed by size/sniff handling: len=%d err=%v", len(plain), err)
	}
}

func TestUploadDraftConflictOwnershipSafety(t *testing.T) {
	w := newWorld(t)
	nameHash := crypto.NameHash("notes.txt", w.rootHashKey)

	for _, tc := range []struct {
		name            string
		createStatus    int
		createCode      int
		pending         func(clientUID string) []map[string]any
		checkFails      bool
		deleteItemFails bool
		wantErr         bool
		wantCreates     int
		wantDeletes     int
		wantDeletedID   string
	}{
		{
			name: "422 non-conflict code never cleans", createStatus: 422, createCode: 2501,
			wantErr: true, wantCreates: 1,
		},
		{
			name: "500 server error never cleans", createStatus: 500, createCode: 500,
			wantErr: true, wantCreates: 4, // api client retries 500s (initial + 3 retries)
		},
		{
			name: "own pending draft cleaned once then retried", createStatus: 409, createCode: 2500,
			pending: func(uid string) []map[string]any {
				return []map[string]any{
					{"Hash": nameHash, "LinkID": "own-draft", "ClientUID": uid},
					{"Hash": nameHash, "LinkID": "foreign-draft", "ClientUID": "someone-else"},
				}
			},
			wantErr: false, wantCreates: 2, wantDeletes: 1, wantDeletedID: "own-draft",
		},
		{
			name: "foreign ClientUID draft is never deleted", createStatus: 409, createCode: 2500,
			pending: func(string) []map[string]any {
				return []map[string]any{{"Hash": nameHash, "LinkID": "foreign-draft", "ClientUID": "other-client"}}
			},
			wantErr: true, wantCreates: 1, wantDeletes: 0,
		},
		{
			name: "empty ClientUID draft is never deleted", createStatus: 409, createCode: 2500,
			pending: func(string) []map[string]any {
				return []map[string]any{{"Hash": nameHash, "LinkID": "legacy-draft", "ClientUID": ""}}
			},
			wantErr: true, wantCreates: 1, wantDeletes: 0,
		},
		{
			name: "checkAvailableHashes failure returns original conflict without delete", createStatus: 409, createCode: 2500,
			pending:    func(uid string) []map[string]any { return nil },
			checkFails: true,
			wantErr:    true, wantCreates: 1, wantDeletes: 0,
		},
		{
			name: "verified delete per-link failure stops recovery", createStatus: 409, createCode: 2500,
			pending: func(uid string) []map[string]any {
				return []map[string]any{{"Hash": nameHash, "LinkID": "own-draft", "ClientUID": uid}}
			},
			deleteItemFails: true,
			wantErr:         true, wantCreates: 1, wantDeletes: 1, wantDeletedID: "own-draft",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			creates, checks, deletes := 0, 0, 0
			var deletedIDs []string
			var srv *httptest.Server
			srv = w.newServer(t, func(mux *http.ServeMux) {
				mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
					mu.Lock()
					creates++
					call := creates
					mu.Unlock()
					if tc.createCode != 1000 && (call == 1 || tc.createStatus == http.StatusInternalServerError) {
						rw.WriteHeader(tc.createStatus)
						resp := map[string]any{"Code": tc.createCode, "Error": "conflict or failure"}
						if tc.createCode == 2500 {
							resp["Details"] = map[string]any{"ConflictLinkID": "active-link-id"}
						}
						b, _ := json.Marshal(resp)
						_, _ = rw.Write(b)
						return
					}
					_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"recovered","RevisionID":"r1"}}`))
				})
				mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/checkAvailableHashes") {
						mu.Lock()
						checks++
						mu.Unlock()
						if tc.checkFails {
							rw.WriteHeader(http.StatusForbidden)
							_, _ = rw.Write([]byte(`{"Code":9100,"Error":"denied"}`))
							return
						}
						var req struct{ ClientUID []string }
						_ = json.NewDecoder(r.Body).Decode(&req)
						uid := ""
						if len(req.ClientUID) > 0 {
							uid = req.ClientUID[0]
						}
						pending := []map[string]any{}
						if tc.pending != nil {
							pending = tc.pending(uid)
						}
						b, _ := json.Marshal(map[string]any{"Code": 1000, "AvailableHashes": []string{}, "PendingHashes": pending})
						_, _ = rw.Write(b)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/verification") {
						_, _ = rw.Write(verificationPayload())
						return
					}
					rw.WriteHeader(http.StatusNotFound)
				})
				mux.HandleFunc("/drive/v2/volumes/vol1/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
					var body struct{ LinkIDs []string }
					_ = json.NewDecoder(r.Body).Decode(&body)
					mu.Lock()
					deletes++
					deletedIDs = append(deletedIDs, body.LinkIDs...)
					mu.Unlock()
					id := ""
					if len(body.LinkIDs) > 0 {
						id = body.LinkIDs[0]
					}
					code := 1000
					msg := ""
					if tc.deleteItemFails {
						code, msg = 2501, "refused"
					}
					b, _ := json.Marshal(map[string]any{"Code": 1000, "Responses": []map[string]any{{
						"LinkID": id, "Response": map[string]any{"Code": code, "Error": msg},
					}}})
					_, _ = rw.Write(b)
				})
				mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
					_, _ = rw.Write([]byte(`{"Code":1000,"UploadLinks":[{"Index":1,"Token":"t1","BareURL":"` + srv.URL + `/up"}]}`))
				})
				mux.HandleFunc("/up", func(rw http.ResponseWriter, r *http.Request) {
					rw.WriteHeader(http.StatusOK)
				})
				mux.HandleFunc("/drive/v2/volumes/vol1/files/recovered/revisions/r1", func(rw http.ResponseWriter, r *http.Request) {
					_, _ = rw.Write([]byte(`{"Code":1000}`))
				})
			})
			defer srv.Close()

			c := w.newClient(t, srv)
			root, err := c.Root(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Upload(context.Background(), root, "notes.txt", bytes.NewReader([]byte("data")))
			if (err != nil) != tc.wantErr {
				t.Fatalf("Upload err = %v, wantErr %v", err, tc.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if creates != tc.wantCreates || deletes != tc.wantDeletes {
				t.Fatalf("creates=%d (want %d), checks=%d, deletes=%d (want %d)", creates, tc.wantCreates, checks, deletes, tc.wantDeletes)
			}
			for _, id := range deletedIDs {
				if id != tc.wantDeletedID {
					t.Fatalf("deleted wrong draft ID %q (want %q)", id, tc.wantDeletedID)
				}
			}
		})
	}
}

func TestUploadConflictInDetailsWithoutPendingNeverDeletesConflictLink(t *testing.T) {
	w := newWorld(t)
	creates, deletes, checks := 0, 0, 0
	var clientUID string
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
			creates++
			rw.WriteHeader(http.StatusConflict)
			b, _ := json.Marshal(map[string]any{
				"Code": 2500, "Error": "conflict",
				"Details": map[string]any{
					"ConflictLinkID": "active-file", "ConflictDraftClientUID": clientUID,
					"ConflictDraftRevisionID": "active-rev",
				},
			})
			_, _ = rw.Write(b)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/checkAvailableHashes") {
				checks++
				_, _ = rw.Write([]byte(`{"Code":1000,"PendingHashes":[]}`))
				return
			}
			rw.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
			deletes++
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	clientUID = c.clientUID
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Upload(context.Background(), root, "x.txt", bytes.NewReader(nil))
	if err == nil {
		t.Fatal("expected create conflict error")
	}
	if creates != 1 || checks != 1 || deletes != 0 {
		t.Fatalf("creates=%d checks=%d deletes=%d, want 1, 1, 0", creates, checks, deletes)
	}
}

func TestUploadCleansUpItsOwnDraftOnFailureAndCancellation(t *testing.T) {
	w := newWorld(t)

	t.Run("verification failure deletes created draft", func(t *testing.T) {
		var mu2 sync.Mutex
		var deleted2 []string
		s2 := w.newServer(t, func(mux *http.ServeMux) {
			mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"draft-x","RevisionID":"rev-x"}}`))
			})
			mux.HandleFunc("/drive/v2/volumes/vol1/links/draft-x/revisions/rev-x/verification", func(rw http.ResponseWriter, r *http.Request) {
				rw.WriteHeader(http.StatusForbidden)
				_, _ = rw.Write([]byte(`{"Code":9100,"Error":"no verification"}`))
			})
			mux.HandleFunc("/drive/v2/volumes/vol1/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
				var body struct{ LinkIDs []string }
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu2.Lock()
				deleted2 = append(deleted2, body.LinkIDs...)
				mu2.Unlock()
				_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"draft-x","Response":{"Code":1000}}]}`))
			})
		})
		defer s2.Close()
		c := w.newClient(t, s2)
		root, err := c.Root(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Upload(context.Background(), root, "a.txt", bytes.NewReader([]byte("content")))
		if err == nil {
			t.Fatal("expected verification fetch failure")
		}
		mu2.Lock()
		defer mu2.Unlock()
		if len(deleted2) != 1 || deleted2[0] != "draft-x" {
			t.Fatalf("cleanup deleted %v, want [draft-x]", deleted2)
		}
	})

	t.Run("mid-upload cancellation still cleans own draft", func(t *testing.T) {
		var mu sync.Mutex
		var deleted []string
		srv := w.newServer(t, func(mux *http.ServeMux) {
			mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"draft-c","RevisionID":"rev-c"}}`))
			})
			mux.HandleFunc("/drive/v2/volumes/vol1/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
				var body struct{ LinkIDs []string }
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				deleted = append(deleted, body.LinkIDs...)
				mu.Unlock()
				_, _ = rw.Write([]byte(`{"Code":1000}`))
			})
		})
		defer srv.Close()
		c := w.newClient(t, srv)
		root, err := c.Root(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		reader := &cancelOnSecondRead{r: bytes.NewReader(bytes.Repeat([]byte("q"), 10_000)), cancel: cancel}
		_, err = c.Upload(ctx, root, "cancel.txt", reader)
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Upload err = %v, want context.Canceled", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(deleted) != 1 || deleted[0] != "draft-c" {
			t.Fatalf("cleanup after cancellation deleted %v, want [draft-c]", deleted)
		}
	})
}

type cancelOnSecondRead struct {
	r      io.Reader
	n      int
	cancel context.CancelFunc
}

func (c *cancelOnSecondRead) Read(p []byte) (int, error) {
	c.n++
	if c.n >= 2 {
		c.cancel()
	}
	return c.r.Read(p)
}

func TestUploadRevisionConcurrencyBodyAndFailureCleanup(t *testing.T) {
	w := newWorld(t)
	filePass := crypto.RandomPassphrase(32)
	_, fileArmor, err := crypto.GenerateNodeKey("", filePass)
	if err != nil {
		t.Fatal(err)
	}
	fileKR, err := crypto.UnlockNodeKey(fileArmor, filePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(fileKR)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		nodeRevID      string
		linkRevID      string
		commitFails    bool
		wantCurrentRev string
		wantDeletes    int
	}{
		{name: "uses f.RevisionID and no cleanup on success", nodeRevID: "rev-current", linkRevID: "rev-link", wantCurrentRev: "rev-current", wantDeletes: 0},
		{name: "falls back to ActiveRevision ID and deletes failed revision", nodeRevID: "", linkRevID: "rev-link", commitFails: true, wantCurrentRev: "rev-link", wantDeletes: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var revBody map[string]any
			deletes := 0
			var srv *httptest.Server
			srv = w.newServer(t, func(mux *http.ServeMux) {
				mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions", func(rw http.ResponseWriter, r *http.Request) {
					_ = json.NewDecoder(r.Body).Decode(&revBody)
					_, _ = rw.Write([]byte(`{"Code":1000,"Revision":{"ID":"draft-rev"}}`))
				})

				mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
					_, _ = rw.Write([]byte(`{"Code":1000,"UploadLinks":[{"Index":1,"Token":"t1","BareURL":"` + srv.URL + `/up"}]}`))
				})
				mux.HandleFunc("/up", func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(http.StatusOK) })
				mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/draft-rev", func(rw http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodDelete {
						mu.Lock()
						deletes++
						mu.Unlock()
						_, _ = rw.Write([]byte(`{"Code":1000}`))
						return
					}
					if tc.commitFails {
						rw.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = rw.Write([]byte(`{"Code":2500,"Error":"commit conflict"}`))
						return
					}
					_, _ = rw.Write([]byte(`{"Code":1000}`))
				})
			})
			defer srv.Close()

			c := w.newClient(t, srv)
			f := &Node{
				ShareID: w.shareID, VolumeID: "vol1", LinkID: "file1", Name: "f.txt", Type: NodeTypeFile,
				RevisionID: tc.nodeRevID, kr: fileKR,
				link: &api.Link{LinkID: "file1", FileProperties: &api.FileProperties{
					ContentKeyPacket: ckp, ActiveRevision: api.RevisionMetadata{ID: tc.linkRevID},
				}},
			}
			_, err := c.UploadRevision(context.Background(), f, bytes.NewReader([]byte("hello world")))
			if (err != nil) != tc.commitFails {
				t.Fatalf("UploadRevision err = %v, commitFails=%v", err, tc.commitFails)
			}
			if revBody["CurrentRevisionID"] != tc.wantCurrentRev {
				t.Fatalf("CurrentRevisionID = %v, want %s", revBody["CurrentRevisionID"], tc.wantCurrentRev)
			}
			mu.Lock()
			gotDeletes := deletes
			mu.Unlock()
			if gotDeletes != tc.wantDeletes {
				t.Fatalf("revision draft deletes = %d, want %d", gotDeletes, tc.wantDeletes)
			}
		})
	}
}

func TestRequestBlockURLsBatchingAndIndexMapping(t *testing.T) {
	makeBlocks := func(n int) []*block {
		out := make([]*block, n)
		for i := range out {
			out[i] = &block{index: i + 1, enc: []byte("x"), hash: bytes.Repeat([]byte{byte(i)}, 32), encSig: "sig"}
		}
		return out
	}

	t.Run("batches of 100 and out-of-order Index mapping", func(t *testing.T) {
		var batchSizes []int
		c := &Client{addrID: "addr1", api: api.New(api.Config{
			BaseURL: "http://127.0.0.1", AppVersion: "test",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var req api.BlockUploadReq
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return nil, err
				}
				batchSizes = append(batchSizes, len(req.BlockList))
				links := make([]map[string]any, len(req.BlockList))
				for i := range req.BlockList {
					// Reverse order in response.
					j := len(req.BlockList) - 1 - i
					links[i] = map[string]any{
						"Index":   req.BlockList[j].Index,
						"Token":   fmt.Sprintf("tok-%d", req.BlockList[j].Index),
						"BareURL": fmt.Sprintf("http://127.0.0.1/b/%d", req.BlockList[j].Index),
					}
				}
				b, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b))}, nil
			})},
		})}

		blocks := makeBlocks(250)
		links, err := c.requestBlockURLs(context.Background(), "vol1", "sh1", "l1", "r1", blocks)
		if err != nil {
			t.Fatal(err)
		}
		if len(batchSizes) != 3 || batchSizes[0] != 100 || batchSizes[1] != 100 || batchSizes[2] != 50 {
			t.Fatalf("batch sizes = %v, want [100 100 50]", batchSizes)
		}
		for i, b := range blocks {
			wantTok := fmt.Sprintf("tok-%d", b.index)
			if b.token != wantTok || links[i].Token != wantTok || !strings.HasSuffix(links[i].BareURL, fmt.Sprintf("/%d", b.index)) {
				t.Fatalf("block %d mapped token=%q link=%+v, want %s", b.index, b.token, links[i], wantTok)
			}
		}
	})

	t.Run("rejects invalid link index sets", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			links string
		}{
			{"duplicate indices", `[{"Index":1,"Token":"a"},{"Index":1,"Token":"b"}]`},
			{"missing index", `[{"Index":2,"Token":"a"},{"Index":3,"Token":"b"}]`},
			{"out of range index", `[{"Index":1,"Token":"a"},{"Index":99,"Token":"b"}]`},
			{"partial zero indices", `[{"Index":1,"Token":"a"},{"Index":0,"Token":"b"}]`},
			{"wrong length", `[{"Index":1,"Token":"a"}]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := &Client{addrID: "addr1", api: api.New(api.Config{
					BaseURL: "http://127.0.0.1", AppVersion: "test",
					HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
							Body: io.NopCloser(strings.NewReader(`{"Code":1000,"UploadLinks":` + tc.links + `}`))}, nil
					})},
				})}
				if _, err := c.requestBlockURLs(context.Background(), "v", "s", "l", "r", makeBlocks(2)); err == nil {
					t.Fatal("expected error")
				}
			})
		}
	})
}

func TestBlockBytesShortReadFails(t *testing.T) {
	spool, err := os.CreateTemp(t.TempDir(), "spool-*")
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool(spool)
	if _, err := spool.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	b := &block{index: 1, encLen: 100}
	if _, err := b.bytes(spool); err == nil {
		t.Fatal("expected error for short ReadAt from spool")
	}
	b2 := &block{index: 1, encLen: 10}
	got, err := b2.bytes(spool)
	if err != nil || string(got) != "0123456789" {
		t.Fatalf("full read = %q, %v", got, err)
	}
}

func TestNilGuardsAndNameValidation(t *testing.T) {
	c := &Client{}
	ctx := context.Background()
	if _, err := c.CreateFolder(ctx, nil, "x"); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("CreateFolder nil parent: %v", err)
	}
	if _, err := c.Upload(ctx, nil, "x", bytes.NewReader(nil)); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Upload nil parent: %v", err)
	}
	if _, err := c.UploadTree(ctx, nil, t.TempDir(), TreeOptions{}); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("UploadTree nil parent: %v", err)
	}
	if _, err := c.UploadRevision(ctx, nil, bytes.NewReader(nil)); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("UploadRevision nil file: %v", err)
	}

	for _, name := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b", "a\nb", strings.Repeat("a", 256), strings.Repeat("é", 256)} {
		if err := validateNodeName(name); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("validateNodeName(%q) = %v, want ErrInvalidName", name, err)
		}
	}
	for _, name := range []string{"ok.txt", "üñî.txt", strings.Repeat("é", 255)} {
		if err := validateNodeName(name); err != nil {
			t.Fatalf("validateNodeName(%q) = %v, want nil", name, err)
		}
	}

	w := newWorld(t)
	posts := 0
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/shares/"+w.shareID+"/folders", func(rw http.ResponseWriter, r *http.Request) {
			posts++
			_, _ = rw.Write([]byte(`{"Code":1000,"Folder":{"ID":"x"}}`))
		})
	})
	defer srv.Close()
	cw := w.newClient(t, srv)
	root, err := cw.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cw.CreateFolder(ctx, root, "../bad"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("CreateFolder bad name err = %v", err)
	}
	if _, err := cw.Upload(ctx, root, "bad\x00name", bytes.NewReader(nil)); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("Upload bad name err = %v", err)
	}
	if posts != 0 {
		t.Fatalf("invalid folder name reached create-folder endpoint (%d posts)", posts)
	}
}
