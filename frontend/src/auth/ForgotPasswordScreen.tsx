import { useState } from "react";
import type { FormEvent } from "react";
import AuthLayout from "./AuthLayout";
import { ErrorBanner, FormField, SubmitButton } from "./formFields";
import { AuthError, confirmPasswordReset, requestPasswordReset } from "../api/authClient";
import { Button } from "../components/ui";

interface ForgotPasswordScreenProps {
  onBackToLogin: () => void;
  /** Token from an emailed /reset-password?token=... link: skips straight to choosing a new password. */
  initialToken?: string;
}

const MIN_PASSWORD_LENGTH = 12;

function extractToken(resetLink: string): string | null {
  try {
    return new URL(resetLink, window.location.origin).searchParams.get("token");
  } catch {
    return null;
  }
}

export default function ForgotPasswordScreen({ onBackToLogin, initialToken }: ForgotPasswordScreenProps) {
  const [step, setStep] = useState<"request" | "confirm" | "done">(initialToken ? "confirm" : "request");
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [token, setToken] = useState(initialToken ?? "");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);

  const handleRequest = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setIsLoading(true);
    try {
      const response = await requestPasswordReset(email);
      setMessage(response.message);
      // The link is emailed. It is only echoed back here in local development
      // (EXPOSE_AUTH_LINKS=true, never in production). See backend/app/api/routes/auth.py.
      if (response.reset_link) {
        const extracted = extractToken(response.reset_link);
        if (extracted) setToken(extracted);
      }
      setStep("confirm");
    } catch (err) {
      setError(err instanceof AuthError ? err.message : "Something went wrong. Please try again.");
    } finally {
      setIsLoading(false);
    }
  };

  const handleConfirm = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setIsLoading(true);
    try {
      await confirmPasswordReset(token, newPassword);
      setStep("done");
    } catch (err) {
      setError(err instanceof AuthError ? err.message : "Something went wrong. Please try again.");
    } finally {
      setIsLoading(false);
    }
  };

  if (step === "done") {
    return (
      <AuthLayout title="Password updated" subtitle="You can now sign in with your new password.">
        <Button variant="primary" fullWidth onClick={onBackToLogin}>
          Back to sign in
        </Button>
      </AuthLayout>
    );
  }

  if (step === "confirm") {
    return (
      <AuthLayout
        title="Set a new password"
        subtitle={message ?? undefined}
        footer={
          <Button variant="link" onClick={onBackToLogin}>
            Back to sign in
          </Button>
        }
      >
        <form onSubmit={handleConfirm} className="flex flex-col gap-4">
          {error && <ErrorBanner message={error} />}

          <FormField
            label="Reset token"
            type="text"
            required
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste the token from your reset link"
          />

          <FormField
            label="New password"
            type="password"
            autoComplete="new-password"
            required
            minLength={MIN_PASSWORD_LENGTH}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
          />
          <p className="-mt-3 text-xs text-fg-secondary">At least {MIN_PASSWORD_LENGTH} characters.</p>

          <SubmitButton isLoading={isLoading}>Update password</SubmitButton>
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Enter your email and we'll send you a reset link."
      footer={
        <Button variant="link" onClick={onBackToLogin}>
          Back to sign in
        </Button>
      }
    >
      <form onSubmit={handleRequest} className="flex flex-col gap-4">
        {error && <ErrorBanner message={error} />}

        <FormField
          label="Email"
          type="email"
          autoComplete="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />

        <SubmitButton isLoading={isLoading}>Send reset link</SubmitButton>
      </form>
    </AuthLayout>
  );
}
