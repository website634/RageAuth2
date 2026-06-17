import Image from "next/image";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AuthErrorCode } from "@/lib/auth";
import { LoginForm } from "./login-form";
export default async function Page(props: {
  searchParams: {
    [key: string]: string | string[] | undefined;
  };
}) {
  const {
    error,
    logout_reason
  } = props.searchParams;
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
        <div className="rounded-lg border-zinc-300 p-8 dark:border-zinc-800 min-[384px]:border">
          <div className="mb-8">
            <Image className="h-9 w-auto" src="/img/logos/Authgate_logo_letters_transparent.png" width={400} height={100} alt="Authgate Logo" />
          </div>
          <div>
            <LoginForm />
          </div>
        </div>
      </div>
    </>;
}