import Image from "next/image";
import Link from "next/link";
import { DOCS_URL } from "@/constants";
import { AvatarDropdownMenu } from "../app/components/avatar-dropdown-menu/avatar-dropdown-menu";
export default function ApplicationLoginLayout({
  children
}: {
  children: React.ReactNode;
}) {
  return <div className="mx-auto mt-12 flex max-w-lg flex-col rounded-md border-zinc-300 p-8 dark:border-zinc-800 lg:border">
      <header className="flex w-full justify-between">
        <Image className="mb-4 h-9 w-auto" src="/img/logos/Authgate_logo_letters_transparent.png" width="400" height="100" alt="Authgate Logo" />
        <AvatarDropdownMenu />
      </header>
      {children}
      <footer className="mt-10">
        <p className="text-center text-sm">
          Learn more about&nbsp;
          <Link href={`${DOCS_URL}/sdk`} className="text-primary-color underline-offset-1 hover:underline">
            integrating your application
          </Link>
          .
        </p>
      </footer>
    </div>;
}