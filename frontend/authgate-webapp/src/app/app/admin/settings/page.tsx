"use client";

import { useApplication } from "../../providers/application-provider/context";
import { selectApplication } from "../../providers/application-provider/provider";
import { PlainAdminPage } from "../components/plain-admin-page";
import { UpdateApplicationForm } from "./form";
import { Application } from "./types";
export default function Page() {
  const application = useApplication();
  function handleSuccess(obj: Application) {
    selectApplication(obj);
  }
  return <PlainAdminPage title="Settings">
      <div className="max-w-sm">
        <UpdateApplicationForm application={application} onSuccess={handleSuccess} />
      </div>
    </PlainAdminPage>;
}