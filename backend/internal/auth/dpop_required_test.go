package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientCredentials_DPoPRequiredAccountNeedsAProof(t *testing.T) {
	store := &clientCredentialsStore{record: &ServiceAccountRecord{
		Name: "Bound Bot", ClientSecretHash: "valid-hash", IsActive: true, DPoPRequired: true,
	}}
	svc := newClientCredentialsService(t, store)

	if _, err := svc.ClientCredentials(context.Background(), "svc_1", "valid-secret", "", ""); !errors.Is(err, ErrDPoPRequired) {
		t.Errorf("without a proof: got %v, want ErrDPoPRequired", err)
	}
	// A wrong secret must not reveal how the account is configured.
	if _, err := svc.ClientCredentials(context.Background(), "svc_1", "wrong", "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong secret: got %v, want ErrInvalidCredentials", err)
	}
	resp, err := svc.ClientCredentials(context.Background(), "svc_1", "valid-secret", "key-thumbprint", "")
	if err != nil {
		t.Fatalf("with a proof: %v", err)
	}
	claims, err := ValidateAccessToken(svc.ks, resp.AccessToken)
	if err != nil || claims.Confirmation == nil || claims.Confirmation.JKT != "key-thumbprint" {
		t.Errorf("the token is not bound to the key: %+v, %v", claims, err)
	}
}

func TestToken_DPoPErrors(t *testing.T) {
	plain := func(*testing.T) *http.Request {
		return httptest.NewRequest(http.MethodPost, "/api/v1/auth/token",
			bytes.NewReader([]byte(`{"grant_type":"client_credentials","client_id":"c1","client_secret":"s1"}`)))
	}
	for _, tc := range []struct {
		name   string
		svc    *fakeAuthService
		req    func(*testing.T) *http.Request
		status int
		code   string
	}{
		{"proof required", &fakeAuthService{clientErr: ErrDPoPRequired}, plain, http.StatusBadRequest, "dpop_proof_required"},
		{"replay check down", &fakeAuthService{dpopErr: ErrDPoPUnavailable}, tokenRequestWithDPoP, http.StatusServiceUnavailable, "dpop_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			NewHandler(tc.svc, nil, nil, false, false, nil, "", nil).Token(rr, tc.req(t))
			if rr.Code != tc.status || !strings.Contains(rr.Body.String(), tc.code) {
				t.Errorf("got %d %s, want %d %s", rr.Code, rr.Body.String(), tc.status, tc.code)
			}
		})
	}
}

func TestValidateDPoPProofForToken_ChecksTheTokenHash(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		token []string
		ok    bool
	}{
		{"proof for this token", []string{"token-a"}, true},
		{"proof for another token", []string{"token-b"}, false},
		{"proof without ath", nil, false},
	} {
		proof, err := GenerateDPoPProofForTest(priv, "GET", "/x", tc.token...)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ValidateDPoPProofForToken(proof, "GET", "/x", "token-a"); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// Switching dpop_required on must not leave a stolen unbound token usable.
func TestEvaluateAccess_DPoPRequiredRefusesUnboundTokens(t *testing.T) {
	record := &ServiceAccountRecord{Name: "Bot", ClientSecretHash: "valid-hash", IsActive: true}
	svc := newClientCredentialsService(t, &clientCredentialsStore{record: record})
	evaluate := func(jkt string) error {
		t.Helper()
		resp, err := GenerateServiceToken(svc.ks, "svc_1", "Bot", nil, serviceTokenTTL, jkt)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := ValidateAccessToken(svc.ks, resp.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		return svc.EvaluateAccess(context.Background(), claims, "10.0.0.1:1", "", nil)
	}
	if err := evaluate(""); err != nil {
		t.Fatalf("unbound token of an ordinary account: %v", err)
	}
	record.DPoPRequired = true
	if err := evaluate(""); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("unbound token: err=%v want ErrInvalidToken", err)
	}
	if err := evaluate("key-thumbprint"); err != nil {
		t.Errorf("bound token: %v", err)
	}
}
