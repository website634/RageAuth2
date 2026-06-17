"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { HiChevronRight, HiCube } from "react-icons/hi2";
import { selectApplication } from "@/app/app/providers/application-provider/provider";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
export type CompactApplication = components["schemas"]["CompactApplication"];
export default function Page() {
  const router = useRouter();
  const [loading, setLoading] = useState(true);
  const [applications, setApplications] = useState<CompactApplication[] | undefined>(undefined);
  const [message, setMessage] = useState<string | undefined>();
  useEffect(() => {
    client.GET("/applications/").then(res => {
      if (res.data) {
        setApplications(res.data);
      } else {
        setMessage("An unknown error occured.");
      }
    }).finally(() => {
      setLoading(false);
    });
  }, []);
  function handleSelectApplication(app: CompactApplication) {
    client.GET("/applications/{id}", {
      params: {
        path: {
          id: app.id
        }
      }
    }).then(res => {
      if (res.data) {
        selectApplication(res.data).then(() => {
          router.push("/app/admin/users");
        });
      } else {
        setMessage("An unknown error occured.");
      }
    });
  }
  return <main className="mt-10">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">Applications</h1>
        <Link href="/application-login/create">
          <Button variant="primary">Create application</Button>
        </Link>
      </div>
      <div className="mt-8">
        {loading ? <Spinner size="lg" /> : <>
            {applications && <ul>
                {applications?.map((app, index) => <li className="relative mt-2 flex cursor-pointer flex-row justify-between rounded-md border border-zinc-300 p-6 shadow-zinc-300 hover:bg-zinc-200 dark:border-zinc-800 dark:shadow-zinc-700 dark:hover:bg-zinc-800" key={index} onClick={() => handleSelectApplication(app)}>
                    <div className="flex select-none flex-row gap-4">
                      <HiCube className="h-5 w-5 text-neutral-600 dark:text-neutral-400" />
                      <h3 className="text-sm font-medium leading-5">{app.name}</h3>
                    </div>
                    <HiChevronRight className="h-5 w-5" />
                  </li>)}
              </ul>}
            {message && <p className="text-sm text-neutral-600 dark:text-neutral-400">{message}</p>}
          </>}
      </div>
    </main>;
}