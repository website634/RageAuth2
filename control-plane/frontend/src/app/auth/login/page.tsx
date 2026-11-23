import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AuthErrorCode } from "@/lib/auth-errors";
import { BrandLogo } from "@/components/brand-logo";
import { LoginForm } from "./login-form";
export default async function Page(props: {
  searchParams: Promise<{
    [key: string]: string | string[] | undefined;
  }>;
}) {
  const {
    error,
    logout_reason
  } = await props.searchParams;
  let errorMessage = undefined;
  if (error) {
    errorMessage = {
      [AuthErrorCode.TECHNICAL_PROBLEM]: "A technical problem occurred. Please contact support.",
      [AuthErrorCode.INVALID_CREDENTIALS]: "Invalid credentials."
    }[error as AuthErrorCode] || "An unknown error occurred. Please try again.";
  }
  let logoutMessage = undefined;
  if (logout_reason) {
    logoutMessage = {
      token_expired: {
        title: "Your login token has expired",
        description: "Please log in again to access your account."
      },
      logged_out: {
        title: "You have been successfully logged out",
        description: "To continue using our service, please log in again."
      }
    }[logout_reason as string];
  }
  return <div className="w-full max-w-sm space-y-4">
      {errorMessage && <Alert variant="ghost">
          <AlertTitle>Login Error</AlertTitle>
          <AlertDescription>{errorMessage}</AlertDescription>
        </Alert>}
      {logoutMessage && <Alert variant="ghost">
          <AlertTitle>{logoutMessage.title}</AlertTitle>
          <AlertDescription>{logoutMessage.description}</AlertDescription>
        </Alert>}
      <div className="auth-card rounded-2xl border border-[rgb(var(--rage-border))]/70 bg-[rgb(var(--rage-surface))]/90 p-8 shadow-xl shadow-primary-color/10 backdrop-blur-sm">
        <div className="mb-8 space-y-3">
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-[rgb(var(--rage-muted))]">
            Admin console
          </p>
          <BrandLogo brandText="RageAuth V2" markClassName="h-10 w-10" textClassName="text-2xl" priority />
          <p className="text-sm text-[rgb(var(--rage-muted))]">
            Sign in to manage licenses, devices, and sessions.
          </p>
        </div>
        <LoginForm />
      </div>
    </div>;
}
