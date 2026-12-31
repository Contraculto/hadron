package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
)

func TestCoreListPaginationBatchingAndFiltering(t *testing.T) {
	w := newWorld(t)

	type page struct {
		ids    []string
		anchor *string
		more   any
	}
	strptr := func(s string) *string { return &s }

	const totalLinks = 230
	allIDs := make([]string, 0, totalLinks+3)
	byID := make(map[string]map[string]any, totalLinks+6)
	wantOrder := []string{}

	addFile := func(id, name string, size int64, revID string, createTime int64) {
		lm := childLink(t, w, id, name, NodeTypeFile)
		lm["Size"] = size
		lm["MIMEType"] = "application/octet-stream"
		lm["Hash"] = "hash-" + id
		lm["FileProperties"] = map[string]any{
			"ContentKeyPacket":          "ckp-" + id,
			"ContentKeyPacketSignature": "ckpsig-" + id,
			"ActiveRevision": map[string]any{
				"RevisionID": revID, "EncryptedSize": size - 10, "CreateTime": createTime,
				"ManifestSignature": "msig", "SignatureEmail": w.addrEmail,
				"ChecksumVerified": true, "XAttr": "xattr-" + id,
			},
		}
		byID[id] = lm
	}

	for i := 0; i < totalLinks; i++ {
		id := fmt.Sprintf("link-%03d", i)
		allIDs = append(allIDs, id)
		if i%10 == 0 {
			lm := childLink(t, w, id, fmt.Sprintf("folder-%03d", i), NodeTypeFolder)
			lm["FolderProperties"].(map[string]any)["XAttr"] = "folder-xattr"
			byID[id] = lm
			wantOrder = append(wantOrder, id)
		} else {
			addFile(id, fmt.Sprintf("file-%03d.txt", i), int64(5000+i), "rev-"+id, int64(1700001000+i))
			wantOrder = append(wantOrder, id)
		}
	}

	// Add links that must be skipped and interleave them into the ID pages.
	draftNullRev := childLink(t, w, "draft-nullrev", "draft-null.txt", NodeTypeFile)
	draftNullRev["FileProperties"] = map[string]any{"ActiveRevision": nil, "TotalEncryptedSize": 12}
	byID["draft-nullrev"] = draftNullRev
	draftState := childLink(t, w, "draft-state0", "draft-state.txt", NodeTypeFile)
	draftState["State"] = 0
	byID["draft-state0"] = draftState
	trashed := childLink(t, w, "trashed-1", "trashed.txt", NodeTypeFile)
	trashed["State"] = 2
	byID["trashed-1"] = trashed
	album := childLink(t, w, "album-1", "album", 3)
	byID["album-1"] = album
	folderNoProps := childLink(t, w, "folder-nofp", "nofp", NodeTypeFolder)
	folderNoProps["FolderProperties"] = nil
	byID["folder-nofp"] = folderNoProps

	requestIDs := append(append([]string{}, allIDs...),
		"draft-nullrev", "draft-state0", "trashed-1", "album-1", "folder-nofp", "missing-from-api", allIDs[0])
	pages := []page{
		{ids: requestIDs[:110], anchor: strptr("anchor+1/="), more: true},
		{ids: requestIDs[110:205], anchor: strptr("anchor-two"), more: 1},
		{ids: requestIDs[205:], anchor: nil, more: false},
	}

	var mu sync.Mutex
	var seenAnchors []string
	var sawAnchorKey []bool
	batchSizes := []int{}
	linksCalls := 0

	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			idx := len(seenAnchors)
			if idx >= len(pages) {
				t.Errorf("unexpected extra children page request %d", idx)
				_, _ = rw.Write(coreChildrenJSON(t, []string{}, nil, false))
				return
			}
			if r.URL.Query().Has("Page") || r.URL.Query().Has("PageSize") {
				t.Errorf("legacy Page/PageSize query present: %s", r.URL.RawQuery)
			}
			seenAnchors = append(seenAnchors, r.URL.Query().Get("AnchorID"))
			sawAnchorKey = append(sawAnchorKey, r.URL.Query().Has("AnchorID"))
			p := pages[idx]
			_, _ = rw.Write(coreChildrenJSON(t, p.ids, p.anchor, p.more))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			var req struct {
				LinkIDs []string `json:"LinkIDs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode links body: %v", err)
			}
			mu.Lock()
			batchSizes = append(batchSizes, len(req.LinkIDs))
			linksCalls++
			mu.Unlock()
			items := make([]any, 0, len(req.LinkIDs))
			// Return envelopes in reverse request order to prove List orders by LinkIDs.
			for i := len(req.LinkIDs) - 1; i >= 0; i-- {
				id := req.LinkIDs[i]
				if id == "missing-from-api" {
					continue
				}
				if lm, ok := byID[id]; ok {
					env := coreLinkEnvelope(lm)
					items = append(items, env)
				}
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": items})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}

	if len(seenAnchors) != 3 {
		t.Fatalf("children pages fetched = %d, want 3", len(seenAnchors))
	}
	if sawAnchorKey[0] {
		t.Fatalf("first page must omit AnchorID query param, got anchors %q", seenAnchors)
	}
	if seenAnchors[1] != "anchor+1/=" || seenAnchors[2] != "anchor-two" {
		t.Fatalf("subsequent anchors = %q", seenAnchors[1:])
	}
	if linksCalls != 3 {
		t.Fatalf("links batch calls = %d, want 3 batches for %d unique IDs", linksCalls, len(allIDs))
	}
	for _, sz := range batchSizes {
		if sz == 0 || sz > 100 {
			t.Fatalf("batch size = %d, want 1..100 (all batches: %v)", sz, batchSizes)
		}
	}

	if len(nodes) != len(wantOrder) {
		t.Fatalf("List returned %d nodes, want %d", len(nodes), len(wantOrder))
	}
	for i, n := range nodes {
		if n.LinkID != wantOrder[i] {
			t.Fatalf("node[%d] LinkID = %s, want %s", i, n.LinkID, wantOrder[i])
		}
		if n.VolumeID != "vol1" || n.ShareID != w.shareID || n.ParentLinkID != w.rootID {
			t.Fatalf("node identity fields = %+v", n)
		}
		if n.Type == NodeTypeFile {
			num := 0
			_, _ = fmt.Sscanf(n.LinkID, "link-%d", &num)
			if n.Size != int64(5000+num) || n.RevisionID != "rev-"+n.LinkID || n.RevisionTime != int64(1700001000+num) {
				t.Fatalf("file fields not mapped from sibling File: %+v", n)
			}
			if n.link == nil || n.link.FileProperties == nil {
				t.Fatalf("file link/FileProperties nil: %+v", n.link)
			}
			ar := n.link.FileProperties.ActiveRevision
			if ar.Size != n.Size-10 || !ar.ChecksumVerified || ar.SignatureEmail != w.addrEmail || ar.State != 1 || ar.XAttr != "xattr-"+n.LinkID {
				t.Fatalf("ActiveRevision metadata not mapped: %+v", ar)
			}
			if n.link.FolderProperties != nil {
				t.Fatal("file link has non-nil FolderProperties")
			}
		} else {
			if n.kr == nil || len(n.hashKey) == 0 || n.link.FolderProperties == nil || n.link.FolderProperties.XAttr != "folder-xattr" {
				t.Fatalf("folder fields not mapped: %+v", n)
			}
			if n.link.FileProperties != nil {
				t.Fatal("folder link has non-nil FileProperties")
			}
		}
	}
}

func TestCoreListNonAdvancingAnchorGuard(t *testing.T) {
	for _, tc := range []struct {
		name      string
		anchors   []*string
		wantCalls int
	}{
		{"empty anchor with More true", []*string{nil}, 1},
		{"same anchor repeated", []*string{coreStrptr("a1"), coreStrptr("a1")}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			calls := 0
			linksCalls := 0
			srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
				mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
					idx := calls
					calls++
					if idx >= len(tc.anchors) {
						rw.WriteHeader(http.StatusInternalServerError)
						return
					}
					_, _ = rw.Write(coreChildrenJSON(t, []string{"f1"}, tc.anchors[idx], true))
				})
				mux.HandleFunc("/drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
					linksCalls++
					_, _ = rw.Write([]byte(`{"Code":1000,"Links":[]}`))
				})
			})
			defer srv.Close()

			c := w.newClient(t, srv)
			root, err := c.Root(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.List(context.Background(), root); err == nil {
				t.Fatal("expected non-advancing anchor error")
			}
			if calls != tc.wantCalls {
				t.Fatalf("children calls = %d, want %d", calls, tc.wantCalls)
			}
			if linksCalls != 0 {
				t.Fatalf("links POST called %d times on broken pagination", linksCalls)
			}
		})
	}
}

func coreStrptr(s string) *string { return &s }

func TestDecodeBatchLinkMapsEnvelopeAndFallbacks(t *testing.T) {
	raw, err := json.Marshal(map[string]any{
		"Link": map[string]any{
			"LinkID": "f1", "ParentLinkID": "p1", "Type": 2, "State": 1,
			"NameHash": "name-hash", "Name": "encrypted-name",
			"NodeKey": "key", "NodePassphrase": "pass", "NodePassphraseSignature": "sig",
			"SignatureEmail": "sig@example.com", "NameSignatureEmail": "name@example.com",
		},
		"File": map[string]any{
			"ActiveRevision": map[string]any{
				"RevisionID": "rev-9", "EncryptedSize": 8192, "CreateTime": 1701234567,
				"ManifestSignature": "manifest", "SignatureEmail": "rev@example.com",
				"XAttr": "ax", "ChecksumVerified": true,
			},
			"TotalEncryptedSize":        16384,
			"ContentKeyPacket":          "packet",
			"ContentKeyPacketSignature": "packetsig",
			"MediaType":                 "video/mp4",
		},
		"Folder": nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	l := decodeBatchLink(raw)
	if l == nil {
		t.Fatal("decodeBatchLink returned nil")
	}
	if l.Hash != "name-hash" || l.NameHash != "name-hash" || l.SignatureEmail != "sig@example.com" || l.NameSignatureEmail != "name@example.com" {
		t.Fatalf("Link fields = %+v", l)
	}
	if l.Size != 16384 || l.MIMEType != "video/mp4" || l.FolderProperties != nil {
		t.Fatalf("Size/MIMEType mapping failed: %+v", l)
	}
	if l.FileProperties == nil || l.FileProperties.ContentKeyPacket != "packet" || l.FileProperties.ContentKeyPacketSignature != "packetsig" {
		t.Fatalf("FileProperties = %+v", l.FileProperties)
	}
	ar := l.FileProperties.ActiveRevision
	if ar.ID != "rev-9" || ar.Size != 8192 || ar.CreateTime != 1701234567 || ar.State != 1 || ar.SignatureEmail != "rev@example.com" || ar.XAttr != "ax" || !ar.ChecksumVerified {
		t.Fatalf("ActiveRevision = %+v", ar)
	}

	folderRaw, _ := json.Marshal(map[string]any{
		"Link":   map[string]any{"LinkID": "d1", "Type": 1, "State": 1},
		"Folder": map[string]any{"NodeHashKey": "hk-msg", "XAttr": "fk-xattr"},
		"File":   nil,
	})
	fl := decodeBatchLink(folderRaw)
	if fl == nil || fl.FolderProperties == nil || fl.FolderProperties.NodeHashKey != "hk-msg" || fl.FolderProperties.XAttr != "fk-xattr" || fl.FileProperties != nil {
		t.Fatalf("folder decode = %+v", fl)
	}

	// Draft file: ActiveRevision null -> FileProperties present but ActiveRevision.ID empty.
	draftRaw, _ := json.Marshal(map[string]any{
		"Link": map[string]any{"LinkID": "df1", "Type": 2, "State": 1},
		"File": map[string]any{"ActiveRevision": nil, "TotalEncryptedSize": 0},
	})
	dl := decodeBatchLink(draftRaw)
	if dl == nil || dl.FileProperties == nil || dl.FileProperties.ActiveRevision.ID != "" {
		t.Fatalf("draft decode = %+v", dl)
	}

	// Legacy nested link and flat link fallbacks keep legacy fields.
	legacyRaw, _ := json.Marshal(map[string]any{
		"Link": map[string]any{"LinkID": "leg1", "Type": 2, "State": 2, "Size": 42, "MIMEType": "text/plain",
			"FileProperties": map[string]any{"ActiveRevision": map[string]any{"ID": "old", "Size": 42}}},
	})
	leg := decodeBatchLink(legacyRaw)
	if leg == nil || leg.Size != 42 || leg.MIMEType != "text/plain" || leg.FileProperties == nil || leg.FileProperties.ActiveRevision.ID != "old" {
		t.Fatalf("legacy nested fallback = %+v", leg)
	}
	flatRaw, _ := json.Marshal(map[string]any{"LinkID": "flat1", "Type": 1, "Size": 7, "MIMEType": "x/y",
		"FolderProperties": map[string]any{"NodeHashKey": "hk"}})
	flFlat := decodeBatchLink(flatRaw)
	if flFlat == nil || flFlat.LinkID != "flat1" || flFlat.FolderProperties == nil || flFlat.FolderProperties.NodeHashKey != "hk" {
		t.Fatalf("flat fallback = %+v", flFlat)
	}
}
