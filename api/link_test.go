package api

import (
	"encoding/json"
	"testing"
)

func TestLinkUnmarshalNameHashFallbackAndSignerFields(t *testing.T) {
	var l Link
	if err := json.Unmarshal([]byte(`{"LinkID":"l1","NameHash":"abc123","NameSignatureEmail":"a@b.me","SignatureEmail":"c@d.me"}`), &l); err != nil {
		t.Fatal(err)
	}
	if l.Hash != "abc123" || l.NameHash != "abc123" || l.NameSignatureEmail != "a@b.me" || l.SignatureEmail != "c@d.me" {
		t.Fatalf("decoded Link = %+v", l)
	}

	var explicit Link
	if err := json.Unmarshal([]byte(`{"LinkID":"l2","Hash":"legacy","NameHash":"v2hash"}`), &explicit); err != nil {
		t.Fatal(err)
	}
	if explicit.Hash != "legacy" {
		t.Fatalf("explicit Hash overwritten: %q", explicit.Hash)
	}
}
