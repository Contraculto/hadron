package drive

import (
	"context"
	"testing"
)

func TestNewUnlocksKeyring(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()

	c, err := New(context.Background(), apiNew(srv), w.pass)
	if err != nil {
		t.Fatal(err)
	}
	if c.addrEmail != w.addrEmail {
		t.Fatalf("addrEmail = %q", c.addrEmail)
	}
}

func TestRootResolvesMainShare(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, nil)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if root.ShareID != w.shareID || root.LinkID != w.rootID {
		t.Fatalf("root = %+v", root)
	}
	if root.VolumeID != "vol1" {
		t.Fatalf("root.VolumeID = %q", root.VolumeID)
	}
	if root.Type != NodeTypeFolder {
		t.Fatalf("root type = %d", root.Type)
	}
	if len(root.hashKey) == 0 {
		t.Fatal("root hash key not decrypted")
	}
}

func TestNewWrongPassword(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()

	_, err := New(context.Background(), apiNew(srv), "wrong-pw")
	if err == nil {
		t.Fatal("expected keyring unlock failure")
	}
}
