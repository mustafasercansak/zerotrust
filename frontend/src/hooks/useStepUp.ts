import { useRef, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { performAssertion } from "@/lib/webauthn";

interface PendingAction {
  action: () => Promise<unknown>;
  resolve: (v: unknown) => void;
  reject: (e: unknown) => void;
  reason?: string;
}

export function useStepUp() {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const pendingRef = useRef<PendingAction | null>(null);

  async function runWithStepUp<T>(action: () => Promise<T>, reason?: string): Promise<T> {
    try {
      return await action();
    } catch (err) {
      if (!(err instanceof ApiError) || err.message !== "mfa_required") throw err;
      return new Promise<T>((resolve, reject) => {
        pendingRef.current = {
          action: action as () => Promise<unknown>,
          resolve: resolve as (v: unknown) => void,
          reject,
          reason,
        };
        setOpen(true);
      });
    }
  }

  async function confirmAndRetry(confirm: (reason?: string) => Promise<unknown>) {
    const pending = pendingRef.current;
    if (!pending) return;
    setSubmitting(true);
    setError("");
    try {
      await confirm(pending.reason);
      const result = await pending.action();
      pending.resolve(result);
      pendingRef.current = null;
      setOpen(false);
    } catch (err) {
      if (err instanceof ApiError && (err.message === "mfa_required" || err.message === "too_many_attempts" || err.message === "invalid_code" || err.message === "no_passkey" || err.message === "passkey_failed")) {
        setError(err.message);
      } else {
        pending.reject(err);
        pendingRef.current = null;
        setOpen(false);
        setError("");
      }
    } finally {
      setSubmitting(false);
    }
  }

  function handleSubmit(code: string) {
    return confirmAndRetry((reason) => api.mfaStepUp(code, reason));
  }

  function handlePasskey() {
    return confirmAndRetry(async (reason) => {
      try {
        const options = await api.webauthnStepUpBegin();
        await api.webauthnStepUpFinish(await performAssertion(options), reason);
      } catch (err) {
        if (err instanceof ApiError && err.message === "no_passkey") throw err;
        // Dismissed prompt, expired ceremony or rejected passkey: let the user try again.
        throw new ApiError("passkey_failed");
      }
    });
  }

  function handleClose() {
    const pending = pendingRef.current;
    if (pending) {
      pending.reject(new ApiError("mfa_required", 403));
    }
    pendingRef.current = null;
    setOpen(false);
    setError("");
  }

  return { runWithStepUp, stepUpOpen: open, stepUpError: error, stepUpSubmitting: submitting, handleStepUpSubmit: handleSubmit, handleStepUpPasskey: handlePasskey, handleStepUpClose: handleClose };
}
