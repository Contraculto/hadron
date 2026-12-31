package drive

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestTrashMovesFileToTrash(t *testing.T) {
	w := newWorld(t)
	var trashed string
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash_multiple", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			trashed = r.URL.Path
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	node := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "file1", Type: NodeTypeFile}
	if err := c.Trash(context.Background(), node); err != nil {
		t.Fatal(err)
	}
	if trashed == "" {
		t.Fatal("trash endpoint was not called")
	}
}

func TestTrashPerLinkFailureReturnsBatchItemError(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash_multiple", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"file1","Response":{"Code":2501,"Error":"Link not found"}}]}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	err := c.Trash(context.Background(), &Node{VolumeID: "vol1", LinkID: "file1", Type: NodeTypeFile})
	if err == nil {
		t.Fatal("expected per-link trash failure")
	}
	var itemErr *BatchItemError
	if !errors.As(err, &itemErr) {
		t.Fatalf("err type = %T (%v), want *BatchItemError", err, err)
	}
	if itemErr.LinkID != "file1" || itemErr.Code != 2501 || itemErr.Message != "Link not found" {
		t.Fatalf("BatchItemError = %+v", itemErr)
	}
}

func TestTrashAcceptsNonThousandOKCodes(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash_multiple", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1001,"Responses":[{"LinkID":"file1","Response":{"Code":1001}}]}`))
		})
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	if err := c.Trash(context.Background(), &Node{VolumeID: "vol1", LinkID: "file1"}); err != nil {
		t.Fatalf("Trash: %v", err)
	}
}

func TestDeleteTrashesThenPermanentlyDeletesFilesAndFolders(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  int
	}{
		{"file", NodeTypeFile},
		{"folder", NodeTypeFolder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			var steps []string
			srv := w.newServer(t, func(mux *http.ServeMux) {
				mux.HandleFunc("/drive/v2/volumes/vol1/trash_multiple", func(rw http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodPost {
						t.Errorf("trash method = %s", r.Method)
					}
					steps = append(steps, "trash")
					_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"node1","Response":{"Code":1000}}]}`))
				})
				mux.HandleFunc("/drive/v2/volumes/vol1/trash/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodPost {
						t.Errorf("delete_multiple method = %s", r.Method)
					}
					steps = append(steps, "delete")
					_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"node1","Response":{"Code":1000}}]}`))
				})
			})
			defer srv.Close()

			c := w.newClient(t, srv)
			node := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "node1", Type: tc.typ}
			if err := c.Delete(context.Background(), node); err != nil {
				t.Fatal(err)
			}
			if len(steps) != 2 || steps[0] != "trash" || steps[1] != "delete" {
				t.Fatalf("steps = %v, want [trash delete]", steps)
			}
		})
	}
}

func TestDeletePropagatesPermanentPerLinkFailure(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash_multiple", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"node1","Response":{"Code":1000}}]}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/trash/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1001,"Responses":[{"LinkID":"node1","Response":{"Code":2501,"Error":"still active"}}]}`))
		})
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	if err := c.Delete(context.Background(), &Node{VolumeID: "vol1", LinkID: "node1"}); err == nil {
		t.Fatal("expected permanent delete failure")
	}
}

func TestTrashAndDeleteNilNode(t *testing.T) {
	c := &Client{}
	if err := c.Trash(context.Background(), nil); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Trash(nil) err = %v, want ErrUnresolvedNode", err)
	}
	if err := c.Delete(context.Background(), nil); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Delete(nil) err = %v, want ErrUnresolvedNode", err)
	}
}
