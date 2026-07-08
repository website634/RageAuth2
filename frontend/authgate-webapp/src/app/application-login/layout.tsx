import Link from "next/link";
import { DOCS_URL } from "@/constants";
import { BrandLogo } from "@/components/brand-logo";
import { AvatarDropdownMenu } from "../app/components/avatar-dropdown-menu/avatar-dropdown-menu";
export default function ApplicationLoginLayout({
  children
}: {
  children: React.ReactNode;
}) {
  return <div className="mx-auto mt-12 flex max-w-lg flex-col rounded-md border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-8 shadow-sm shadow-primary-color/10 lg:border">
      <header className="flex w-full justify-between">
        <BrandLogo className="mb-4" />
        <AvatarDropdownMenu />
      </header>
      {children}
      <footer className="mt-10">
        <p className="text-center text-sm">
          Learn more about&nbsp;
          <Link href={`${DOCS_URL}#sdk-setup`} className="text-primary-color underline-offset-1 hover:underline">
            integrating your application
          </Link>
          .
        </p>
      </footer>
    </div>;
}
