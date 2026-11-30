package acme

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/database"
)

func TestDNSCredentialEditPreservesSecrets(t *testing.T) {
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "dns.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.NewTable("acme"); err != nil {
		t.Fatal(err)
	}
	db.Write("acme", "example_dns_provider", "cloudflare")
	db.Write("acme", "example_dns_credentials", `{"AuthEmail":"user@example.com","AuthKey":"old-secret","AuthToken":"old-token"}`)
	a := &AutoRenewer{AcmeHandler: &ACMEHandler{Database: db}}
	response := httptest.NewRecorder()
	a.HandleGetDNS(response, httptest.NewRequest(http.MethodGet, "/?filename=example", nil))
	if !strings.Contains(response.Body.String(), "user@example.com") || strings.Contains(response.Body.String(), "old-secret") || strings.Contains(response.Body.String(), "old-token") {
		t.Fatalf("unexpected public response: %s", response.Body.String())
	}
	form := url.Values{"filename": {"example"}, "dnsProvider": {"cloudflare"}, "preserveSecrets": {"true"}, "dnsCredentials": {`{"AuthEmail":"new@example.com","AuthKey":"","AuthToken":"new-token"}`}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	a.HandleSetDNS(response, req)
	if strings.Contains(response.Body.String(), "error") {
		t.Fatal(response.Body.String())
	}
	var raw string
	if err := db.Read("acme", "example_dns_credentials", &raw); err != nil {
		t.Fatal(err)
	}
	var values map[string]string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		t.Fatal(err)
	}
	if values["AuthEmail"] != "new@example.com" || values["AuthKey"] != "old-secret" || values["AuthToken"] != "new-token" {
		t.Fatalf("unexpected saved credentials: %#v", values)
	}
}

func TestDNSPublicFieldsExcludeSensitiveURLs(t *testing.T) {
	if !isPublicDNSField("Email", "string", "user@example.com") || !isPublicDNSField("BaseURL", "*url.URL", "https://example.com/api") {
		t.Fatal("expected ordinary email and URL to be public")
	}
	for _, value := range []string{"https://user:password@example.com/", "https://example.com/?token=secret", "https://example.com/#secret"} {
		if isPublicDNSField("BaseURL", "*url.URL", value) {
			t.Fatalf("sensitive URL was public: %s", value)
		}
	}
	if isPublicDNSField("APIToken", "string", "secret") {
		t.Fatal("token was public")
	}
}
