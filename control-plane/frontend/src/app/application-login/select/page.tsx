"use client";

import { useRouter } from "next/navigation";
import { useSession } from "next-auth/react";
import { useCallback, useEffect, useState } from "react";
import { HiChevronRight, HiCube } from "react-icons/hi2";
import { selectApplication } from "@/app/app/providers/application-provider/provider";
import { Spinner } from "@/components/spinner";
import { client } from "@/lib/api";
import { components } from "@/lib/api/openapi";
export type CompactApplication = components["schemas"]["CompactApplication"];
export default function Page() {
  const router = useRouter();
  const developer = useSession().data?.user.adminRole === "developer";
  const [loading, setLoading] = useState(true);
  const [applications, setApplications] = useState<CompactApplication[] | undefined>(undefined);
  const [message, setMessage] = useState<string | undefined>();
  const handleSelectApplication = useCallback((app: CompactApplication) => {
    client.GET("/applications/{id}", {
      params: {
        path: {
          id: app.id
        }
      }
    }).then(res => {
      if (res.data) {
        selectApplication(res.data).then(() => {
          router.push(developer ? "/app/admin/licenses" : "/app/admin/v2/overview");
        });
      } else {
        setMessage("An unknown error occured.");
      }
    });
  }, [router, developer]);
  useEffect(() => {
    client.GET("/applications/").then(res => {
      if (res.data) {
        setApplications(res.data);
        if (res.data.length === 1) {
          handleSelectApplication(res.data[0]);
        } else if (res.data.length === 0) {
          setMessage("The V2 application has not been provisioned.");
        } else {
          setMessage(undefined);
        }
      } else {
        setMessage("The V2 application could not be loaded.");
      }
    }).finally(() => {
      setLoading(false);
    });
  }, [handleSelectApplication]);
  return <main className="mt-10">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-2xl font-bold">RageAuth V2 application</h1>
      </div>
      <div className="mt-8">
        {loading ? <Spinner size="lg" /> : <>
            {applications && applications.length > 1 && <ul>
                {applications?.map((app, index) => <li className="relative mt-2 flex cursor-pointer flex-row justify-between rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-6 shadow-sm shadow-primary-color/10 hover:bg-primary-color/10" key={index} onClick={() => handleSelectApplication(app)}>
                    <div className="flex select-none flex-row gap-4">
                      <HiCube className="h-5 w-5 text-[rgb(var(--rage-muted))]" />
                      <h3 className="text-sm font-medium leading-5">{app.name}</h3>
                    </div>
                    <HiChevronRight className="h-5 w-5" />
                  </li>)}
              </ul>}
            {applications?.length === 1 && <div className="flex items-center gap-3 text-sm text-[rgb(var(--rage-muted))]"><Spinner size="sm" />Opening the isolated V2 application...</div>}
            {message && <p role="alert" className="text-sm text-[rgb(var(--rage-muted))]">{message}</p>}
          </>}
      </div>
    </main>;
}
