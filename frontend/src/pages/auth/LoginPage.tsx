import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "@/lib/api";
import { scheduleRefresh } from "@/lib/tokenManager";
import { performAssertion, isWebAuthnSupported } from "@/lib/webauthn";
import { AuthPage } from "@/components/AuthPage";
import { toast } from "sonner";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Divider from "@mui/material/Divider";
import MuiLink from "@mui/material/Link";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import Fingerprint from "@mui/icons-material/Fingerprint";
import { QRCodeSVG } from "qrcode.react";

type Stage = "credentials" | "enroll" | "mfa";

export default function LoginPage() {
  const { t } = useTranslation("auth");
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const redirectTo = searchParams.get("redirect_to") || "/dashboard";

  function completeLogin() {
    // Only same-origin absolute paths are honored; absolute URLs and
    // protocol-relative "//host" values fall back to the default route.
    const target = redirectTo.startsWith("/") && !redirectTo.startsWith("//") ? redirectTo : "/dashboard";
    if (target.startsWith("/oauth2/")) {
      // OIDC consent flow lives on the backend — full navigation required.
      window.location.href = target;
    } else {
      navigate(target);
    }
  }

  const [stage, setStage] = useState<Stage>("credentials");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [mfaSetupSecret, setMfaSetupSecret] = useState("");
  const [mfaSetupURL, setMfaSetupURL] = useState("");
  const [mfaRecoveryCodes, setMfaRecoveryCodes] = useState<string[]>([]);
  const [codesSaved, setCodesSaved] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [retryAfter, setRetryAfter] = useState(0);
  // Which second factors the account can use (set from the login response).
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [webauthnEnabled, setWebauthnEnabled] = useState(false);
  // One-time code from the email that starts a first-time MFA setup.
  const [emailCode, setEmailCode] = useState("");

  useEffect(() => {
    if (retryAfter <= 0) return;
    const timer = window.setInterval(() => setRetryAfter((seconds) => Math.max(0, seconds - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [retryAfter]);

  async function handleCredentials(e: React.FormEvent) {
    e.preventDefault();
    if (retryAfter > 0) return;
    setLoading(true);
    try {
      const result = await api.login(email, password);
      if (result.mfa_required && result.mfa_token) {
        setMfaToken(result.mfa_token);
        setTotpEnabled(!!result.totp_enabled);
        setWebauthnEnabled(!!result.webauthn_enabled);
        setStage(result.mfa_enrollment_required ? "enroll" : "mfa");
        return;
      }
      scheduleRefresh(() => navigate("/auth/login"));
      completeLogin();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.message === "account_locked" && err.retryAfter) {
          const minutes = Math.ceil(err.retryAfter / 60);
          toast.error(t("errors.account_locked", { minutes }));
        } else if (err.message === "rate_limit_exceeded" && err.retryAfter) {
          setRetryAfter(err.retryAfter);
          toast.error(t("errors.rate_limit_exceeded_countdown", { seconds: err.retryAfter }));
        } else {
          toast.error(t(`errors.${err.message}`, { defaultValue: t("errors.internal_error") }));
        }
      } else {
        toast.error(t("errors.internal_error"));
      }
    } finally {
      setLoading(false);
    }
  }

  // Passwordless sign-in: a discoverable passkey identifies the user, so no
  // email/password is needed. Available on the first screen when supported.
  async function handlePasswordlessLogin() {
    if (retryAfter > 0) return;
    setLoading(true);
    try {
      const options = await api.webauthnPasswordlessBegin();
      // Cap the ceremony timeout so a missing or declined passkey surfaces
      // quickly instead of sitting on the browser's multi-minute default.
      options.publicKey.timeout = Math.min(options.publicKey.timeout ?? 60000, 60000);
      const assertion = await performAssertion(options);
      await api.webauthnPasswordlessFinish(options.ceremony_id, assertion);
      scheduleRefresh(() => navigate("/auth/login"));
      completeLogin();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.message === "rate_limit_exceeded" && err.retryAfter) {
        setRetryAfter(err.retryAfter);
        toast.error(t("errors.rate_limit_exceeded_countdown", { seconds: err.retryAfter }));
      } else if (err && typeof err === "object" && (err as { name?: string }).name === "NotAllowedError") {
        // The browser rejects with NotAllowedError when no passkey is available
        // on the device or the user dismisses the prompt (incl. on timeout).
        toast.error(t("errors.passkey_unavailable"));
      } else {
        toast.error(t("errors.webauthn_failed"));
      }
    } finally {
      setLoading(false);
    }
  }

  function resetToCredentials() {
    setStage("credentials");
    setTotpCode("");
    setEmailCode("");
    setMfaSetupURL("");
    setMfaSetupSecret("");
    setMfaRecoveryCodes([]);
    setCodesSaved(false);
  }

  function showAccountLocked(err: ApiError) {
    toast.error(t("errors.account_locked", { minutes: Math.ceil((err.retryAfter ?? 60) / 60) }));
  }

  async function handleEnroll(e: React.FormEvent) {
    e.preventDefault();
    if (retryAfter > 0) return;
    setLoading(true);
    try {
      const setup = await api.mfaEnroll(mfaToken, emailCode.trim());
      setMfaSetupURL(setup.mfa_setup_url);
      setMfaSetupSecret(setup.mfa_setup_secret);
      setMfaRecoveryCodes(setup.mfa_recovery_codes ?? []);
      setCodesSaved(false);
      setStage("mfa");
    } catch (err: unknown) {
      if (err instanceof ApiError && err.message === "rate_limit_exceeded" && err.retryAfter) {
        setRetryAfter(err.retryAfter);
        toast.error(t("errors.rate_limit_exceeded_countdown", { seconds: err.retryAfter }));
        return;
      }
      if (err instanceof ApiError && err.message === "account_locked") {
        showAccountLocked(err);
      } else {
        toast.error(t("errors.mfa_enrollment_failed"));
      }
      // The code works for one attempt only; signing in again sends a new one.
      resetToCredentials();
    } finally {
      setLoading(false);
    }
  }

  async function handleMFA(e: React.FormEvent) {
    e.preventDefault();
    if (retryAfter > 0) return;
    setLoading(true);
    try {
      await api.mfaChallenge(mfaToken, totpCode);
      scheduleRefresh(() => navigate("/auth/login"));
      completeLogin();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.message === "rate_limit_exceeded" && err.retryAfter) {
        setRetryAfter(err.retryAfter);
        toast.error(t("errors.rate_limit_exceeded_countdown", { seconds: err.retryAfter }));
      } else if (err instanceof ApiError && err.message === "account_locked") {
        showAccountLocked(err);
      } else {
        toast.error(t("errors.invalid_credentials"));
      }
    } finally {
      setLoading(false);
    }
  }

  async function handlePasskeyLogin() {
    if (retryAfter > 0) return;
    setLoading(true);
    try {
      const options = await api.webauthnLoginBegin(mfaToken);
      const assertion = await performAssertion(options);
      await api.webauthnLoginFinish(mfaToken, assertion);
      scheduleRefresh(() => navigate("/auth/login"));
      completeLogin();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.message === "rate_limit_exceeded" && err.retryAfter) {
        setRetryAfter(err.retryAfter);
        toast.error(t("errors.rate_limit_exceeded_countdown", { seconds: err.retryAfter }));
      } else {
        toast.error(t("errors.webauthn_failed"));
      }
    } finally {
      setLoading(false);
    }
  }

  if (stage === "enroll") {
    return (
      <AuthPage title={t("mfaTitle")} subtitle={t("mfaEnrollSubtitle", { email })}>
        <Box component="form" onSubmit={handleEnroll} sx={{ display: "grid", gap: 2 }}>
          <TextField
            label={t("mfaEmailCode")}
            type="text"
            autoFocus
            required
            value={emailCode}
            onChange={(e) => setEmailCode(e.target.value)}
            slotProps={{ htmlInput: { maxLength: 6, inputMode: "numeric", autoComplete: "one-time-code", style: { textAlign: "center", fontFamily: "monospace" }, "data-testid": "mfa-email-code-input" } }}
          />
          <Button type="submit" variant="contained" disabled={loading || emailCode.trim().length !== 6 || retryAfter > 0}>
            {loading ? "..." : retryAfter > 0 ? t("retryButton", { seconds: retryAfter }) : t("mfaButton")}
          </Button>
          <Button type="button" onClick={resetToCredentials} color="inherit">
            {t("backToLogin")}
          </Button>
        </Box>
      </AuthPage>
    );
  }

  if (stage === "mfa") {
    const isSetup = !!mfaSetupURL;
    const showTotp = isSetup || totpEnabled;
    return (
      <AuthPage title={t("mfaTitle")} subtitle={t("mfaSubtitle")}>
        <Box component="form" onSubmit={handleMFA} sx={{ display: "grid", gap: 2 }}>
          {isSetup && (
            <Box sx={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 2, mb: 1 }}>
              <Typography variant="body2" color="warning.main" sx={{ fontWeight: 600, textAlign: "center" }}>
                {t("mfaSetupRequiredDesc")}
              </Typography>
              <Box sx={{ p: 1.5, bgcolor: "#ffffff", borderRadius: 2, border: 1, borderColor: "divider", display: "flex" }}>
                <QRCodeSVG value={mfaSetupURL} size={156} includeMargin={false} />
              </Box>
              <Box sx={{ bgcolor: "background.default", border: 1, borderColor: "divider", borderRadius: 1, p: 1.5, width: "100%" }}>
                <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                  {t("secretLabel")}
                </Typography>
                <Typography variant="body2" color="success.main" sx={{ fontFamily: "monospace", fontWeight: 700, overflowWrap: "anywhere" }}>
                  {mfaSetupSecret}
                </Typography>
              </Box>

              {/* Recovery Codes for Setup */}
              {mfaRecoveryCodes.length > 0 && (
                <Box sx={{ bgcolor: "background.default", border: 1, borderColor: "divider", borderRadius: 1, p: 1.5, width: "100%" }}>
                  <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 1, fontWeight: 700 }}>
                    Backup Recovery Codes
                  </Typography>
                  <Box sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1, fontFamily: "monospace", mb: 1.5 }}>
                    {mfaRecoveryCodes.map((c, idx) => (
                      <Box key={idx} sx={{ p: 0.5, border: 1, borderColor: "divider", borderRadius: 0.5, bgcolor: "background.paper", textAlign: "center", fontSize: "0.75rem", fontWeight: 600 }}>
                        {c}
                      </Box>
                    ))}
                  </Box>
                  <FormControlLabel
                    control={
                      <Checkbox
                        checked={codesSaved}
                        onChange={(e) => setCodesSaved(e.target.checked)}
                        color="primary"
                        size="small"
                      />
                    }
                    label={
                      <Typography variant="caption" sx={{ fontWeight: 600 }}>
                        I have safely stored my backup recovery codes
                      </Typography>
                    }
                  />
                </Box>
              )}
            </Box>
          )}
          {webauthnEnabled && isWebAuthnSupported() && (
            <>
              <Button
                type="button"
                variant="contained"
                startIcon={<Fingerprint />}
                onClick={handlePasskeyLogin}
                disabled={loading || retryAfter > 0}
              >
                {t("usePasskey")}
              </Button>
              {showTotp && <Divider sx={{ fontSize: "0.8rem" }}>{t("or")}</Divider>}
            </>
          )}
          {showTotp && (
            <TextField
              label={isSetup ? t("mfaCode") : "MFA Code / Recovery Code"}
              type="text"
              autoFocus
              required
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder={isSetup ? "000000" : "000000 or xxxx-xxxx-xxxx"}
              slotProps={{ htmlInput: { maxLength: 14, style: { textAlign: "center", fontFamily: "monospace" }, "data-testid": "mfa-code-input" } }}
            />
          )}
          {showTotp && (
            <Button
              type="submit"
              variant="contained"
              disabled={loading || (totpCode.length !== 6 && totpCode.length !== 14) || retryAfter > 0 || (isSetup && !codesSaved)}
            >
              {loading ? "..." : retryAfter > 0 ? t("retryButton", { seconds: retryAfter }) : t("mfaButton")}
            </Button>
          )}
          <Button
            type="button"
            onClick={resetToCredentials}
            color="inherit"
          >
            {t("backToLogin")}
          </Button>
        </Box>
      </AuthPage>
    );
  }

  return (
    <AuthPage title={t("loginTitle")}>
      <Box component="form" onSubmit={handleCredentials} sx={{ display: "grid", gap: 2 }}>
        <TextField
          label={t("email")}
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          fullWidth
          slotProps={{ htmlInput: { "data-testid": "login-email-input" } }}
        />
        <TextField
          label={t("password")}
          type="password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          fullWidth
          slotProps={{ htmlInput: { "data-testid": "login-password-input" } }}
          helperText={
            <MuiLink component={Link} to="/auth/forgot-password" underline="hover" variant="caption">
              {t("forgotLink")}
            </MuiLink>
          }
        />
        <Button type="submit" variant="contained" disabled={loading || retryAfter > 0}>
          {loading ? "..." : retryAfter > 0 ? t("retryButton", { seconds: retryAfter }) : t("loginButton")}
        </Button>
        {isWebAuthnSupported() && (
          <>
            <Divider sx={{ fontSize: "0.8rem" }}>{t("or")}</Divider>
            <Button
              type="button"
              variant="outlined"
              startIcon={<Fingerprint />}
              onClick={handlePasswordlessLogin}
              disabled={loading || retryAfter > 0}
            >
              {t("signInWithPasskey")}
            </Button>
          </>
        )}
      </Box>
    </AuthPage>
  );
}
