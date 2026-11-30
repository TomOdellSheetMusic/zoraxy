package acme

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/certcrypto"
	"imuslab.com/zoraxy/mod/database"
)

func TestCertificateKeyTypeSetting(t *testing.T) {
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "settings.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.NewTable("settings"); err != nil {
		t.Fatal(err)
	}
	handler := &ACMEHandler{Database: db}
	if got := handler.certificateKeyType(); got != certcrypto.RSA2048 {
		t.Fatalf("default = %s, want RSA2048", got)
	}

	for value, want := range map[string]certcrypto.KeyType{
		"rsa-2048": certcrypto.RSA2048, "rsa-3072": certcrypto.RSA3072,
		"rsa-4096": certcrypto.RSA4096, "ecdsa-p256": certcrypto.EC256,
		"ecdsa-p384": certcrypto.EC384,
	} {
		form := url.Values{"set": {value}}
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		handler.HandleCertificateKeyType(response, req)
		if strings.Contains(response.Body.String(), "error") {
			t.Fatalf("saving %s: %s", value, response.Body.String())
		}
		if got := handler.certificateKeyType(); got != want {
			t.Errorf("%s: got %s, want %s", value, got, want)
		}
	}

	previous := handler.certificateKeyType()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("set=ecdsa-p521"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.HandleCertificateKeyType(response, req)
	if !strings.Contains(response.Body.String(), "error") || handler.certificateKeyType() != previous {
		t.Fatalf("invalid choice must be rejected without changing setting: %s", response.Body.String())
	}
}
