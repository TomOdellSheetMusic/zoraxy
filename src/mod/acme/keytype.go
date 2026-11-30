package acme

import (
	"encoding/json"
	"net/http"

	"github.com/go-acme/lego/v5/certcrypto"
	"imuslab.com/zoraxy/mod/utils"
)

const defaultCertificateKeyType = "rsa-2048"

// ACME supports P-256 and P-384 in lego; P-521 is available only for self-signed certificates.
func parseCertificateKeyType(value string) (certcrypto.KeyType, bool) {
	switch value {
	case "rsa-2048":
		return certcrypto.RSA2048, true
	case "rsa-3072":
		return certcrypto.RSA3072, true
	case "rsa-4096":
		return certcrypto.RSA4096, true
	case "ecdsa-p256":
		return certcrypto.EC256, true
	case "ecdsa-p384":
		return certcrypto.EC384, true
	default:
		return "", false
	}
}

func (a *ACMEHandler) configuredCertificateKeyType() string {
	value := defaultCertificateKeyType
	if a.Database != nil && a.Database.KeyExists("settings", "acmeCertificateKeyType") {
		if err := a.Database.Read("settings", "acmeCertificateKeyType", &value); err != nil {
			return defaultCertificateKeyType
		}
	}
	if _, ok := parseCertificateKeyType(value); !ok {
		return defaultCertificateKeyType
	}
	return value
}

func (a *ACMEHandler) certificateKeyType() certcrypto.KeyType {
	keyType, _ := parseCertificateKeyType(a.configuredCertificateKeyType())
	return keyType
}

// HandleCertificateKeyType controls the key used for future ACME issuance and renewal.
func (a *ACMEHandler) HandleCertificateKeyType(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		value, _ := json.Marshal(a.configuredCertificateKeyType())
		utils.SendJSONResponse(w, string(value))
	case http.MethodPost:
		value, err := utils.PostPara(r, "set")
		if _, ok := parseCertificateKeyType(value); err != nil || !ok {
			utils.SendErrorResponse(w, "invalid ACME certificate key type")
			return
		}
		if err := a.Database.Write("settings", "acmeCertificateKeyType", value); err != nil {
			utils.SendErrorResponse(w, "failed to save ACME certificate key type")
			return
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}
