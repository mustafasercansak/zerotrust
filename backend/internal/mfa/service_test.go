package mfa

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"

	"github.com/zerotrust/backend/internal/auth"
	appCrypto "github.com/zerotrust/backend/pkg/crypto"
)

// stubStore implements store for testing without a real database.
type stubStore struct {
	enabled       bool
	enabledErr    error
	enabledWith   string // pending secret that Enable was asked to activate
	secretEnc     string // active encrypted secret
	pendingEnc    string // pending encrypted secret (written by UpsertPending)
	upsertErr     error
	enableErr     error
	deleteErr     error
	updateErr     error
	consumeErr    error
	enableCalled  bool
	deleteCalled  bool
	recoveryCodes []string
	pendingCodes  []string
}

func (s *stubStore) IsEnabled(_ context.Context, _ string) (bool, error) {
	return s.enabled, s.enabledErr
}

func (s *stubStore) UpsertPending(_ context.Context, _ string, _ int64, enc string, pendingCodes []string) error {
	s.pendingEnc = enc
	s.pendingCodes = pendingCodes
	return s.upsertErr
}

func (s *stubStore) Enable(_ context.Context, _ string, _ int64, pendingEnc string) error {
	s.enabledWith = pendingEnc
	s.enableCalled = true
	s.recoveryCodes = s.pendingCodes
	s.pendingCodes = nil
	return s.enableErr
}

func (s *stubStore) Delete(_ context.Context, _ string) error {
	s.deleteCalled = true
	return s.deleteErr
}

func (s *stubStore) SecretEnc(_ context.Context, _ string) (string, error) {
	if s.secretEnc == "" {
		return "", ErrNotFound
	}
	return s.secretEnc, nil
}

func (s *stubStore) PendingSecretEnc(_ context.Context, _ string) (string, error) {
	if s.pendingEnc == "" {
		return "", ErrNotFound
	}
	return s.pendingEnc, nil
}

func (s *stubStore) RecoveryCodes(_ context.Context, _ string) ([]string, error) {
	return s.recoveryCodes, nil
}

func (s *stubStore) UpdateRecoveryCodes(_ context.Context, _ string, codes []string) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	s.recoveryCodes = codes
	return nil
}

func (s *stubStore) ConsumeRecoveryCode(_ context.Context, _ string, match func(hashes []string) (int, bool)) (bool, error) {
	if s.consumeErr != nil {
		return false, s.consumeErr
	}
	idx, ok := match(s.recoveryCodes)
	if !ok {
		return false, nil
	}
	s.recoveryCodes = append(s.recoveryCodes[:idx:idx], s.recoveryCodes[idx+1:]...)
	return true, nil
}

// testKey returns a deterministic 32-byte AES key suitable for tests only.
func testKey() []byte { return make([]byte, 32) }

// encryptSecret encrypts a TOTP secret with the given key and returns its hex encoding.
func encryptSecret(t *testing.T, key []byte, secret string) string {
	t.Helper()
	enc, err := appCrypto.Encrypt(key, []byte(secret))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	return hex.EncodeToString(enc)
}

// newTOTPKey generates a real TOTP key and returns its secret and a current valid code.
func newTOTPKey(t *testing.T) (secret, code string) {
	t.Helper()
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "test", AccountName: "test@example.com"})
	if err != nil {
		t.Fatalf("generate TOTP key: %v", err)
	}
	code, err = totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	return key.Secret(), code
}

// newMiniredis starts a throwaway in-memory Redis for replay-protection tests.
func newMiniredis(t *testing.T) *redis.Client {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return rdb
}

// --- Setup tests ---

// TestSetup_FirstTime verifies that Setup succeeds with an empty current_code
// when MFA is not yet enabled.
func TestSetup_FirstTime(t *testing.T) {
	stub := &stubStore{enabled: false}
	svc := &Service{repo: stub, encKey: testKey()}

	url, secret, recoveryCodes, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if url == "" || secret == "" {
		t.Error("expected non-empty setup result")
	}
	if len(recoveryCodes) != 8 {
		t.Errorf("expected 8 recovery codes, got %d", len(recoveryCodes))
	}
	if stub.pendingEnc == "" {
		t.Error("UpsertPending was not called")
	}
	if len(stub.pendingCodes) != 8 {
		t.Error("UpsertPending did not store pending recovery codes")
	}
}

func TestSetup_MFAEnabled_EmptyCode(t *testing.T) {
	key := testKey()
	totpSecret, _ := newTOTPKey(t)
	stub := &stubStore{enabled: true, secretEnc: encryptSecret(t, key, totpSecret)}
	svc := &Service{repo: stub, encKey: key}

	_, _, _, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", "")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "current_code_required" {
		t.Errorf("got %q, want %q", err.Error(), "current_code_required")
	}
}

// TestSetup_MFAEnabled_WrongCode rejects an incorrect current TOTP code.
func TestSetup_MFAEnabled_WrongCode(t *testing.T) {
	key := testKey()
	totpSecret, _ := newTOTPKey(t)
	stub := &stubStore{enabled: true, secretEnc: encryptSecret(t, key, totpSecret)}
	svc := &Service{repo: stub, encKey: key}

	_, _, _, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", "000000")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "invalid_code" {
		t.Errorf("got %q, want %q", err.Error(), "invalid_code")
	}
}

// TestSetup_MFAEnabled_CorrectCode accepts a valid current TOTP code and
// stores a new pending secret without touching the active secret.
func TestSetup_MFAEnabled_CorrectCode(t *testing.T) {
	key := testKey()
	totpSecret, currentCode := newTOTPKey(t)
	stub := &stubStore{enabled: true, secretEnc: encryptSecret(t, key, totpSecret)}
	svc := &Service{repo: stub, encKey: key, rdb: newMiniredis(t)}

	originalSecretEnc := stub.secretEnc

	url, secret, recoveryCodes, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", currentCode)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if url == "" || secret == "" {
		t.Error("expected non-empty setup result")
	}
	if len(recoveryCodes) != 8 {
		t.Error("expected 8 recovery codes")
	}
	if stub.pendingEnc == "" {
		t.Error("UpsertPending was not called")
	}
	// Active secret must be unchanged — Setup must not touch secretEnc.
	if stub.secretEnc != originalSecretEnc {
		t.Error("active secret was mutated by Setup")
	}
}

// --- VerifyAndEnable tests ---

// TestVerifyAndEnable_ValidCode promotes a pending secret to active.
func TestVerifyAndEnable_ValidCode(t *testing.T) {
	key := testKey()
	totpSecret, code := newTOTPKey(t)
	stub := &stubStore{pendingEnc: encryptSecret(t, key, totpSecret)}
	svc := &Service{repo: stub, encKey: key}

	if err := svc.VerifyAndEnable(context.Background(), "user1", 0, code, ""); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if !stub.enableCalled {
		t.Error("Enable was not called")
	}
}

// TestVerifyAndEnable_WrongCode rejects an incorrect code and does not call Enable.
func TestVerifyAndEnable_WrongCode(t *testing.T) {
	key := testKey()
	totpSecret, _ := newTOTPKey(t)
	stub := &stubStore{pendingEnc: encryptSecret(t, key, totpSecret)}
	svc := &Service{repo: stub, encKey: key}

	err := svc.VerifyAndEnable(context.Background(), "user1", 0, "000000", "")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if stub.enableCalled {
		t.Error("Enable must not be called on wrong code")
	}
}

// TestVerifyAndEnable_NoPending returns an error when there is no pending setup.
func TestVerifyAndEnable_NoPending(t *testing.T) {
	stub := &stubStore{} // pendingEnc is empty → PendingSecretEnc returns ErrNotFound
	svc := &Service{repo: stub, encKey: testKey()}

	if err := svc.VerifyAndEnable(context.Background(), "user1", 0, "123456", ""); err == nil {
		t.Fatal("expected error, got nil")
	}
}

// --- Recovery Codes validation tests ---

func TestRecoveryCodes_ValidationAndSingleUse(t *testing.T) {
	key := testKey()
	totpSecret, _ := newTOTPKey(t)
	stub := &stubStore{enabled: false}
	svc := &Service{repo: stub, encKey: key}

	// 1. Run Setup to generate pending secret and recovery codes
	_, _, rawCodes, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", "")
	if err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	// 2. Enable MFA (VerifyAndEnable will promote the pending codes to active recovery codes)
	stub.pendingEnc = encryptSecret(t, key, totpSecret)
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	if err := svc.VerifyAndEnable(context.Background(), "user1", 0, code, ""); err != nil {
		t.Fatalf("verify and enable failed: %v", err)
	}

	if len(stub.recoveryCodes) != 8 {
		t.Fatalf("expected 8 active recovery codes, got %d", len(stub.recoveryCodes))
	}

	// 3. Validate using a valid recovery code (should succeed)
	validCode := rawCodes[2]
	if !svc.Validate(context.Background(), "user1", validCode) {
		t.Error("expected valid recovery code to pass validation")
	}

	// 4. Recovery codes array should be updated to size 7 (single-use check)
	if len(stub.recoveryCodes) != 7 {
		t.Errorf("expected recovery codes size to decrease to 7, got %d", len(stub.recoveryCodes))
	}

	// 5. Trying to reuse the same recovery code must fail
	if svc.Validate(context.Background(), "user1", validCode) {
		t.Error("expected single-use recovery code reuse to fail")
	}

	// 6. Validating with an invalid code format/value must fail
	if svc.Validate(context.Background(), "user1", "invalid-code-here") {
		t.Error("expected invalid recovery code to fail validation")
	}
}

func TestDisable(t *testing.T) {
	t.Run("valid code deletes secret", func(t *testing.T) {
		key := testKey()
		secret, code := newTOTPKey(t)
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
		svc := &Service{repo: stub, encKey: key, rdb: newMiniredis(t)}

		if err := svc.Disable(context.Background(), "user1", code); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !stub.deleteCalled {
			t.Fatal("expected Delete to be called")
		}
	})

	t.Run("wrong code rejected", func(t *testing.T) {
		key := testKey()
		secret, _ := newTOTPKey(t)
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
		svc := &Service{repo: stub, encKey: key}

		err := svc.Disable(context.Background(), "user1", "000000")
		if err == nil || err.Error() != "invalid_code" {
			t.Fatalf("Disable error=%v want invalid_code", err)
		}
		if stub.deleteCalled {
			t.Fatal("Delete must not be called for invalid code")
		}
	})

	t.Run("delete error returned", func(t *testing.T) {
		key := testKey()
		secret, code := newTOTPKey(t)
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret), deleteErr: ErrNotFound}
		svc := &Service{repo: stub, encKey: key, rdb: newMiniredis(t)}

		err := svc.Disable(context.Background(), "user1", code)
		if err != ErrNotFound {
			t.Fatalf("Disable error=%v want=%v", err, ErrNotFound)
		}
	})

	t.Run("already used code rejected", func(t *testing.T) {
		key := testKey()
		secret, code := newTOTPKey(t)
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
		mr, err := miniredis.Run()
		if err != nil {
			t.Fatalf("start miniredis: %v", err)
		}
		defer mr.Close()

		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		defer rdb.Close()

		if err := rdb.Set(context.Background(), "mfa:used:user1:"+code, "1", time.Minute).Err(); err != nil {
			t.Fatalf("seed used-code key: %v", err)
		}

		svc := &Service{repo: stub, encKey: key, rdb: rdb}

		err = svc.Disable(context.Background(), "user1", code)
		if err == nil || err.Error() != "code_already_used" {
			t.Fatalf("Disable error=%v want code_already_used", err)
		}
		if stub.deleteCalled {
			t.Fatal("Delete must not be called when code is already used")
		}
	})
}

func TestIsEnabledDelegatesToStore(t *testing.T) {
	svc := &Service{repo: &stubStore{enabled: true}, encKey: testKey()}
	if enabled, err := svc.IsEnabled(context.Background(), "user1"); err != nil || !enabled {
		t.Fatalf("IsEnabled=(%v, %v) want the store value", enabled, err)
	}
}

// A failed read must not pass for "no factor": Setup would then skip the current
// code and hand out a new secret.
func TestUnknownFactorStateIsAnError(t *testing.T) {
	down := errors.New("database down")
	stub := &stubStore{enabledErr: down}
	svc := &Service{repo: stub, encKey: testKey()}
	if _, err := svc.IsEnabled(context.Background(), "user1"); !errors.Is(err, down) {
		t.Errorf("IsEnabled err=%v want the store error", err)
	}
	if _, _, _, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", ""); !errors.Is(err, down) {
		t.Errorf("Setup err=%v want the store error", err)
	}
	if stub.pendingEnc != "" {
		t.Error("a new secret was stored without knowing the factor state")
	}
	if _, err := svc.RegenerateRecoveryCodes(context.Background(), "user1"); !errors.Is(err, down) {
		t.Errorf("RegenerateRecoveryCodes err=%v want the store error", err)
	}
}

// Two setups of one user share the pending slot. The one that was replaced must
// not activate the other's secret.
func TestVerifyAndEnable_OnlyTheShownCandidate(t *testing.T) {
	ctx := context.Background()
	stub := &stubStore{}
	svc := &Service{repo: stub, encKey: testKey()}

	_, first, _, err := svc.Setup(ctx, "user1", 0, "user1@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	_, second, _, err := svc.Setup(ctx, "user1", 0, "user1@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(second, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.VerifyAndEnable(ctx, "user1", 0, code, auth.TOTPCandidate(first)); !errors.Is(err, ErrSetupReplaced) {
		t.Errorf("replaced setup: err=%v want ErrSetupReplaced", err)
	}
	if stub.enableCalled {
		t.Fatal("the replaced setup activated another secret")
	}
	if err := svc.VerifyAndEnable(ctx, "user1", 0, code, auth.TOTPCandidate(second)); err != nil {
		t.Errorf("current setup: %v", err)
	}
	if stub.enabledWith != stub.pendingEnc {
		t.Error("Enable was not told which secret was verified")
	}
}

// deadRedis returns a client pointing at a closed port so every command fails.
func deadRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:9999"})
	t.Cleanup(func() { rdb.Close() })
	return rdb
}

// TestDisable_FailsClosedWhenRedisDown: disabling MFA is high-risk, so a
// replay-check outage must block the operation instead of silently disabling
// single-use enforcement (#102).
func TestDisable_FailsClosedWhenRedisDown(t *testing.T) {
	key := testKey()
	secret, code := newTOTPKey(t)
	stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
	svc := &Service{repo: stub, encKey: key, rdb: deadRedis(t)}

	err := svc.Disable(context.Background(), "user1", code)
	if !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("Disable error=%v want ErrReplayUnavailable", err)
	}
	if stub.deleteCalled {
		t.Fatal("Delete must not be called when the replay check is unavailable")
	}
}

// TestValidate_FailOpenVsFailClosed: ordinary logins stay available on a
// replay-check outage (fail open), while step-up validation rejects
// (fail closed) (#102).
func TestValidate_FailOpenVsFailClosed(t *testing.T) {
	key := testKey()
	secret, code := newTOTPKey(t)

	t.Run("login fails open", func(t *testing.T) {
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
		svc := &Service{repo: stub, encKey: key, rdb: deadRedis(t)}
		if !svc.Validate(context.Background(), "user1", code) {
			t.Fatal("expected ordinary Validate to fail open on Redis error")
		}
	})

	t.Run("step-up fails closed", func(t *testing.T) {
		stub := &stubStore{secretEnc: encryptSecret(t, key, secret)}
		svc := &Service{repo: stub, encKey: key, rdb: deadRedis(t)}
		if svc.ValidateStepUp(context.Background(), "user1", code) {
			t.Fatal("expected ValidateStepUp to fail closed on Redis error")
		}
	})
}

// TestPreviousEncryptionKey: secrets encrypted under a rotated-out key must
// still decrypt via the previous key (#103).
func TestPreviousEncryptionKey(t *testing.T) {
	oldKey := testKey()
	newKey := make([]byte, 32)
	for i := range newKey {
		newKey[i] = 1
	}
	secret, code := newTOTPKey(t)
	stub := &stubStore{secretEnc: encryptSecret(t, oldKey, secret)}

	t.Run("decrypts with previous key", func(t *testing.T) {
		svc := NewService(stub, newKey, newMiniredis(t), oldKey)
		if !svc.Validate(context.Background(), "user1", code) {
			t.Fatal("expected Validate to succeed via the previous encryption key")
		}
	})

	t.Run("fails without previous key", func(t *testing.T) {
		svc := NewService(stub, newKey, newMiniredis(t))
		if svc.Validate(context.Background(), "user1", code) {
			t.Fatal("expected Validate to fail when the old key is not configured")
		}
	})
}

func TestValidateFailsWhenRecoveryCodeCannotBeConsumed(t *testing.T) {
	key := testKey()
	stub := &stubStore{consumeErr: ErrNotFound}
	svc := &Service{repo: stub, encKey: key}

	_, _, rawCodes, err := svc.Setup(context.Background(), "user1", 0, "user1@example.com", "")
	if err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	stub.recoveryCodes = append([]string(nil), stub.pendingCodes...)

	if svc.Validate(context.Background(), "user1", rawCodes[0]) {
		t.Fatal("expected Validate to fail when the recovery code cannot be consumed")
	}
}

func TestValidBase32(t *testing.T) {
	if !ValidBase32("JBSWY3DPEHPK3PXP") {
		t.Fatal("expected valid base32 secret to pass")
	}
	if ValidBase32("not-base32!") {
		t.Fatal("expected invalid base32 secret to fail")
	}
}

func TestRegenerateRecoveryCodes(t *testing.T) {
	t.Run("fails when mfa not enabled", func(t *testing.T) {
		stub := &stubStore{enabled: false}
		svc := &Service{repo: stub, encKey: testKey()}

		_, err := svc.RegenerateRecoveryCodes(context.Background(), "user1")
		if err == nil {
			t.Fatal("expected error when MFA is disabled, got nil")
		}
		if err.Error() != "mfa_disabled" {
			t.Errorf("got error %q, want %q", err.Error(), "mfa_disabled")
		}
	})

	t.Run("succeeds when mfa enabled", func(t *testing.T) {
		stub := &stubStore{enabled: true, recoveryCodes: []string{"old-code-hash"}}
		svc := &Service{repo: stub, encKey: testKey()}

		rawCodes, err := svc.RegenerateRecoveryCodes(context.Background(), "user1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(rawCodes) != 8 {
			t.Errorf("expected 8 recovery codes, got %d", len(rawCodes))
		}
		if len(stub.recoveryCodes) != 8 {
			t.Errorf("expected 8 stored recovery codes, got %d", len(stub.recoveryCodes))
		}
	})
}

