package acme

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"imuslab.com/zoraxy/mod/acme/acmedns"
	"imuslab.com/zoraxy/mod/utils"
)

// Only explicitly recognized non-secret fields are returned to the browser.
func isPublicDNSField(name, datatype string, value any) bool {
	if datatype == "bool" || datatype == "int" || datatype == "time.Duration" {
		return true
	}
	switch name {
	case "Email", "AuthEmail", "APIUser", "APIUsername", "Username", "User", "Login",
		"Account", "AccountName", "AccountReference", "DomainName", "DNSName", "DNSZone",
		"Zone", "ZoneName", "HostedZoneID", "Region", "RegionID", "ProjectID", "ProjectName",
		"TenantID", "TenantName", "SubscriptionID", "ResourceGroup", "Server", "ServerName",
		"Hostname", "Host", "Port", "Scheme", "Nameserver", "View", "ViewName", "DNSView",
		"APIBase", "APIEndpoint", "APIURL", "BaseURL", "DNSEndpoint", "Endpoint", "IdentityEndpoint",
		"OIDCRequestURL", "ServerURL", "StorageBaseURL", "APIMode", "AuthMethod", "WapiVersion",
		"AgentID", "APIID", "AppID", "ApplicationID", "AssumeRoleArn", "AuthID", "AuthUserID",
		"CACertificate", "ClientID", "ClientIP", "ConfigName", "Customer", "CustomerID", "CustomerName",
		"FolderID", "GroupName", "Line", "LocationID", "MasterID", "Mode", "Nickname", "OrderID",
		"PublicKey", "RAMRole", "ServiceCode", "ServiceConnectionID", "ServiceDiscoveryFilter", "ServiceID",
		"ServiceInstanceID", "StackID", "StoragePath", "SubAuthID", "System", "TeamID", "TSIGAlgorithm",
		"TSIGGSSRealm", "TSIGGSSUsername", "UserID", "WebsiteID":
	default:
		return false
	}
	if text, ok := value.(string); ok && (datatype == "*url.URL" || strings.Contains(text, "://")) && text != "" {
		parsed, err := url.Parse(text)
		if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return false
		}
	}
	return true
}

// HandleGetDNS returns only non-secret fields for the certificate's saved provider.
func (a *AutoRenewer) HandleGetDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	filename, err := utils.GetPara(r, "filename")
	if err != nil {
		utils.SendErrorResponse(w, "filename not set")
		return
	}
	var provider, raw string
	if a.AcmeHandler.Database.Read("acme", filename+"_dns_provider", &provider) != nil ||
		a.AcmeHandler.Database.Read("acme", filename+"_dns_credentials", &raw) != nil {
		utils.SendErrorResponse(w, "DNS credentials not found for this certificate")
		return
	}
	fields, err := acmedns.GetProviderConfigStructure(provider)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	var values map[string]any
	if json.Unmarshal([]byte(raw), &values) != nil {
		utils.SendErrorResponse(w, "invalid saved DNS credentials")
		return
	}
	public := make(map[string]any)
	publicFields := []string{}
	for name, datatype := range fields {
		value := values[name]
		if isPublicDNSField(name, datatype, value) {
			publicFields = append(publicFields, name)
			if value != nil {
				public[name] = value
			}
		}
	}
	result, _ := json.Marshal(map[string]any{"provider": provider, "fields": public, "publicFields": publicFields})
	utils.SendJSONResponse(w, string(result))
}
