import Link from "next/link";
import { HiArrowLeft } from "react-icons/hi2";
import { CreateApplicationForm } from "./components/create-application-form";
export default function Page() {
  return <main className="mt-10">
      <div className="flex items-center gap-2">
        <Link href="/application-login/select">
          <HiArrowLeft className="h-5 w-5 cursor-pointer" />
        </Link>
        <h1 className="text-2xl font-bold">Create an application</h1>
      </div>
      <p className="mt-2 text-sm text-neutral-700 dark:text-neutral-200">
        This application will be connected to <span className="font-semibold">your account</span>.
      </p>
      <CreateApplicationForm className="mt-8" />
    </main>;
}