package drive

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMoveRejectsFolderCyclesBeforeAPICalls(t *testing.T) {
	w := newWorld(t)
	rootID := w.rootID
	links := map[string]map[string]any{
		rootID: {"LinkID": rootID, "ParentLinkID": nil, "Type": 1, "State": 1},
	}
	addFolder := func(id, parentID string) {
		m, _ := makeFolderLink(t, w, id, id)
		m["LinkID"] = id
		m["ParentLinkID"] = parentID
		links[id] = m
	}
	addPlain := func(id, parentID string) {
		links[id] = map[string]any{"LinkID": id, "ParentLinkID": parentID, "Type": 1, "State": 1}
	}
	addFolder("A", rootID)
	addPlain("B", "A")
	addPlain("C", "B")
	addFolder("D", rootID)
	addPlain("E", "D")
	addPlain("cyc1", "cyc2")
	addPlain("cyc2", "cyc1")
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("dp%d", i)
		parentID := ""
		if i < 299 {
			parentID = fmt.Sprintf("dp%d", i+1)
		}
		addPlain(id, parentID)
	}
	fileMap := childLink(t, w, "file1", "file.txt", NodeTypeFile)
	links["file1"] = fileMap

	childrenMap := map[string][]string{
		rootID: {"A", "D", "file1"},
		"A":    {"B"},
		"B":    {"C"},
		"D":    {"E"},
	}

	var moveCalls atomic.Int32
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/", func(rw http.ResponseWriter, r *http.Request) {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/drive/v2/volumes/vol1/folders/"), "/children")
			_, _ = rw.Write(coreChildrenJSON(t, childrenMap[id], nil, false))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, links, false))
		mux.HandleFunc("PUT /drive/volumes/vol1/links/move-multiple", func(rw http.ResponseWriter, r *http.Request) {
			moveCalls.Add(1)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c, err := New(context.Background(), apiNew(srv), w.pass)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	root, err := c.Root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	findInList := func(parent *Node, id string) *Node {
		kids, err := c.List(ctx, parent)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range kids {
			if k.LinkID == id {
				return k
			}
		}
		t.Fatalf("child %s not listed under %s", id, parent.LinkID)
		return nil
	}
	nodeA := findInList(root, "A")
	fileNode := findInList(root, "file1")

	cloneTarget := func(tpl *Node, id, parentID string) *Node {
		cp := *tpl
		cp.LinkID = id
		cp.ParentLinkID = parentID
		if tpl.link != nil {
			lc := *tpl.link
			lc.LinkID = id
			lc.ParentLinkID = parentID
			cp.link = &lc
		}
		return &cp
	}
	nodeB := cloneTarget(nodeA, "B", "A")
	nodeC := cloneTarget(nodeA, "C", "B")
	nodeE := cloneTarget(nodeA, "E", "D")

	cycTarget := cloneTarget(nodeE, "cycTarget", "cyc1")
	deepTarget := cloneTarget(nodeE, "deepTarget", "dp0")

	expectCycle := func(name string, src, dst *Node) {
		t.Run(name, func(t *testing.T) {
			before := moveCalls.Load()
			cp := *src
			_, err := c.Move(ctx, &cp, dst)
			if !errors.Is(err, ErrMoveCycle) {
				t.Fatalf("Move cycle err = %v, want ErrMoveCycle", err)
			}
			if got := moveCalls.Load(); got != before {
				t.Fatalf("move-multiple API called %d times for rejected cycle", got-before)
			}
		})
	}
	expectCycle("into self", nodeA, nodeA)
	expectCycle("into direct child", nodeA, nodeB)
	expectCycle("into deep descendant", nodeA, nodeC)
	expectCycle("into cyclic parent metadata", nodeA, cycTarget)
	expectCycle("parent chain exceeds depth cap", nodeA, deepTarget)

	t.Run("safe sibling and cross folder move succeeds", func(t *testing.T) {
		before := moveCalls.Load()
		cp := *nodeA
		moved, err := c.Move(ctx, &cp, nodeE)
		if err != nil || moved == nil || moved.ParentLinkID != "E" {
			t.Fatalf("safe Move = %+v, err %v", moved, err)
		}
		if moveCalls.Load() != before+1 {
			t.Fatalf("move-multiple calls delta = %d, want 1", moveCalls.Load()-before)
		}
	})

	t.Run("move into current parent allowed", func(t *testing.T) {
		before := moveCalls.Load()
		cp := *nodeB
		if _, err := c.Move(ctx, &cp, nodeA); err != nil {
			t.Fatalf("Move to current parent: %v", err)
		}
		if moveCalls.Load() != before+1 {
			t.Fatalf("move-multiple calls delta = %d, want 1", moveCalls.Load()-before)
		}
	})

	t.Run("non-folder file move skips cycle walk", func(t *testing.T) {
		before := moveCalls.Load()
		cp := *fileNode
		if _, err := c.Move(ctx, &cp, nodeC); err != nil {
			t.Fatalf("Move file into folder C: %v", err)
		}
		if moveCalls.Load() != before+1 {
			t.Fatalf("move-multiple calls delta = %d, want 1", moveCalls.Load()-before)
		}
	})

	t.Run("ValidateMoveTarget arg checks and cancel", func(t *testing.T) {
		if err := c.ValidateMoveTarget(ctx, nil, nodeA); !errors.Is(err, ErrUnresolvedNode) {
			t.Fatalf("nil node err = %v", err)
		}
		if err := c.ValidateMoveTarget(ctx, nodeA, fileNode); !errors.Is(err, ErrNotAFolder) {
			t.Fatalf("non-folder target err = %v", err)
		}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := c.ValidateMoveTarget(cctx, nodeA, deepTarget); err == nil {
			t.Fatal("cancelled context should fail cycle walk")
		}
	})
}
