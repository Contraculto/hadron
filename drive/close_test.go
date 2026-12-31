package drive

import (
	"path/filepath"
	"testing"

	"github.com/Contraculto/hadron/cache"
)

func TestClientCloseClosesCacheOnce(t *testing.T) {
	dir := t.TempDir()
	cc, err := cache.Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{cache: cc}
	if err := c.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := cc.PurgeEntities("u1"); err == nil {
		t.Fatal("expected cache DB to be closed after Client.Close")
	}
	var nilClient *Client
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil receiver Close: %v", err)
	}
}
