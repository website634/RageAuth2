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
  return <>
      {errorMessage && <Alert variant="ghost" className="mx-4 mt-12 w-auto min-[384px]:mx-auto min-[384px]:w-[32rem]">
          <AlertTitle>Login Error</AlertTitle>
          <AlertDescription>{errorMessage}</AlertDescription>
        </Alert>}
      {logoutMessage && <Alert variant="ghost" className="mx-4 mt-12 w-auto min-[384px]:mx-auto min-[384px]:w-[32rem]">
          <AlertTitle>{logoutMessage.title}</AlertTitle>
          <AlertDescription>{logoutMessage.description}</AlertDescription>
        </Alert>}
      <div className="mx-auto mt-12 w-auto min-[384px]:w-96">
        <div className="rounded-lg border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-8 shadow-sm shadow-primary-color/10 min-[384px]:border">
          <div className="mb-8">
            <BrandLogo markClassName="h-10 w-10" textClassName="text-2xl" priority />
          </div>
          <div>
            <LoginForm />
          </div>
        </div>
      </div>
    </>;
}
