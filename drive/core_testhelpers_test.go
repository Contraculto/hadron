package drive

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func coreMyFilesObject(t *testing.T, w *world) map[string]any {
	t.Helper()
	passMsg, err := w.addrKR.EncryptArmored(w.sharePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(w.sharePass)
	if err != nil {
		t.Fatal(err)
	}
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
	return map[string]any{
		"Code":   1000,
		"Volume": map[string]any{"VolumeID": "vol1", "UsedSpace": 0},
		"Share": map[string]any{
			"ShareID": w.shareID, "CreatorEmail": w.addrEmail,
			"Key": w.shareArmor, "Passphrase": passMsg, "PassphraseSignature": passSig,
			"AddressID": w.addrID,
		},
		"Link": map[string]any{
			"Link": map[string]any{
				"LinkID": w.rootID, "ParentLinkID": nil, "Type": 1, "State": 1,
				"CreateTime": 1700000000, "ModifyTime": 1700000000,
				"Name": "", "NameHash": "", "NodeKey": w.rootArmor,
				"NodePassphrase": rootPassMsg, "NodePassphraseSignature": rootPassSig,
				"SignatureEmail": w.addrEmail, "NameSignatureEmail": w.addrEmail,
			},
			"Folder": map[string]any{"NodeHashKey": rootHashKeyMsg, "XAttr": nil},
			"File":   nil,
		},
	}
}

func coreMyFilesPayload(t *testing.T, w *world) []byte {
	t.Helper()
	b, err := json.Marshal(coreMyFilesObject(t, w))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// coreLinkEnvelope converts a legacy-shaped test link map (LinkID, Size, MIMEType,
// FileProperties, FolderProperties at top level) into the official v2
// FileDetailsDto/FolderDetailsDto envelope with Link/File/Folder siblings.
func coreLinkEnvelope(legacy map[string]any) map[string]any {
	l := map[string]any{
		"LinkID":                  legacy["LinkID"],
		"ParentLinkID":            legacy["ParentLinkID"],
		"Type":                    legacy["Type"],
		"State":                   legacy["State"],
		"CreateTime":              legacy["CreateTime"],
		"ModifyTime":              legacy["ModifyTime"],
		"Name":                    legacy["Name"],
		"NameHash":                legacy["NameHash"],
		"NodeKey":                 legacy["NodeKey"],
		"NodePassphrase":          legacy["NodePassphrase"],
		"NodePassphraseSignature": legacy["NodePassphraseSignature"],
		"SignatureEmail":          legacy["SignatureEmail"],
		"NameSignatureEmail":      legacy["NameSignatureEmail"],
	}
	if l["NameHash"] == nil {
		if h, ok := legacy["Hash"]; ok {
			l["NameHash"] = h
		}
	}
	if l["SignatureEmail"] == nil {
		l["SignatureEmail"] = ""
	}
	if l["NameSignatureEmail"] == nil {
		l["NameSignatureEmail"] = ""
	}

	env := map[string]any{"Link": l, "File": nil, "Folder": nil}
	typ, _ := legacy["Type"].(int)
	if typ == NodeTypeFolder {
		fpRaw, hasFP := legacy["FolderProperties"]
		if hasFP && fpRaw == nil {
			return env
		}
		folder := map[string]any{"NodeHashKey": nil, "XAttr": nil}
		if fp, ok := fpRaw.(map[string]any); ok && fp != nil {
			folder["NodeHashKey"] = fp["NodeHashKey"]
			folder["XAttr"] = fp["XAttr"]
		}
		env["Folder"] = folder
		return env
	}
	if typ == NodeTypeFile {
		var activeRevision any
		totalSize := legacy["Size"]
		fileObj := map[string]any{
			"TotalEncryptedSize": totalSize,
			"ContentKeyPacket":   "",
			"MediaType":          legacy["MIMEType"],
		}
		if fp, ok := legacy["FileProperties"].(map[string]any); ok && fp != nil {
			fileObj["ContentKeyPacket"] = fp["ContentKeyPacket"]
			if sig, exists := fp["ContentKeyPacketSignature"]; exists {
				fileObj["ContentKeyPacketSignature"] = sig
			}
			if ar, ok := fp["ActiveRevision"].(map[string]any); ok && ar != nil {
				size := ar["EncryptedSize"]
				if size == nil {
					size = ar["Size"]
				}
				revID := ar["RevisionID"]
				if revID == nil || revID == "" {
					revID = ar["ID"]
				}
				state := ar["State"]
				if state == nil {
					state = 1
				}
				arMap := map[string]any{
					"RevisionID":        revID,
					"EncryptedSize":     size,
					"CreateTime":        ar["CreateTime"],
					"ManifestSignature": ar["ManifestSignature"],
					"State":             state,
					"SignatureEmail":    ar["SignatureEmail"],
					"XAttr":             ar["XAttr"],
					"ChecksumVerified":  ar["ChecksumVerified"],
				}
				if totalSize == nil {
					fileObj["TotalEncryptedSize"] = size
				}
				activeRevision = arMap
			}
		}
		fileObj["ActiveRevision"] = activeRevision
		if fileObj["MediaType"] == nil {
			fileObj["MediaType"] = ""
		}
		env["File"] = fileObj
	}
	return env
}

func coreLinksPostHandler(t *testing.T, links map[string]map[string]any, wrap bool) http.HandlerFunc {
	t.Helper()
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			LinkIDs []string `json:"LinkIDs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		items := make([]any, 0, len(req.LinkIDs))
		for _, id := range req.LinkIDs {
			lm, ok := links[id]
			if !ok {
				continue
			}
			if wrap {
				items = append(items, coreLinkEnvelope(lm))
			} else {
				items = append(items, lm)
			}
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": items})
	}
}

func coreChildrenJSON(t *testing.T, ids []string, anchor *string, more any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"Code": 1000, "LinkIDs": ids, "AnchorID": anchor, "More": more,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func coreChildrenHandler(t *testing.T, ids ...string) http.HandlerFunc {
	t.Helper()
	if ids == nil {
		ids = []string{}
	}
	return func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(coreChildrenJSON(t, ids, nil, false))
	}
}

func coreLinksByID(links ...map[string]any) map[string]map[string]any {
	byID := make(map[string]map[string]any, len(links))
	for _, l := range links {
		if id, ok := l["LinkID"].(string); ok {
			byID[id] = l
		}
	}
	return byID
}

func coreBlocksPage(r *http.Request, blocks []map[string]any, defaultPageSize int) []map[string]any {
	from, _ := strconv.Atoi(r.URL.Query().Get("FromBlockIndex"))
	if from < 1 {
		from = 1
	}
	ps, _ := strconv.Atoi(r.URL.Query().Get("PageSize"))
	if ps <= 0 {
		ps = defaultPageSize
	}
	out := make([]map[string]any, 0, len(blocks))
	if ps == 1 {
		for _, b := range blocks {
			if idx, ok := b["Index"].(int); ok && idx == from {
				return append(out, b)
			}
		}
		return out
	}
	for _, b := range blocks {
		idx, ok := b["Index"].(int)
		if !ok || idx < from {
			continue
		}
		out = append(out, b)
		if len(out) >= ps {
			break
		}
	}
	return out
}

func coreWorldServer(t *testing.T, w *world, extra func(mux *http.ServeMux)) *httptest.Server {
	t.Helper()
	return w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = rw.Write(coreMyFilesPayload(t, w))
		})
		if extra != nil {
			extra(mux)
		}
	})
}
