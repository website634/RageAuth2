"use client";

import { useSession } from "next-auth/react";
import { usePathname, useRouter } from "next/navigation";
import { useEffect } from "react";

export function useDeveloperRole() {
  return useSession().data?.user.adminRole === "developer";
}

export function DeveloperAccess({ children }: { children: React.ReactNode }) {
  const developer = useDeveloperRole();
  const path = usePathname();
  const router = useRouter();
  const allowed = /^\/app\/admin\/(?:api|public-configuration|files(?:\/new|\/[0-9a-f-]{36})?|licenses(?:\/bulk|\/[0-9a-f-]{36})?)\/?$/i.test(path);
  useEffect(() => {
    if (developer && !allowed) router.replace("/app/admin/licenses");
  }, [developer, allowed, router]);
  if (developer && !allowed) return null;
  return children;
}
