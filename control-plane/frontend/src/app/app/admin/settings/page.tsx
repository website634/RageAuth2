"use client";

import { useApplication } from "../../providers/application-provider/context";
import { selectApplication } from "../../providers/application-provider/provider";
import { PlainAdminPage } from "../components/plain-admin-page";
import { UpdateApplicationForm } from "./form";
import { MonitoringWebhookSection } from "./monitoring-webhook-section";
import { Application } from "./types";
export default function Page() {
  const application = useApplication();
  function handleSuccess(obj: Application) {
    selectApplication(obj);
  }
  return (
    <PlainAdminPage title="Settings">
      <div className="max-w-3xl">
        <section className="pb-8">
          <h2 className="mb-5 text-base font-semibold">Application</h2>
          <div className="max-w-sm">
            <UpdateApplicationForm
              application={application}
              onSuccess={handleSuccess}
            />
          </div>
        </section>
        <MonitoringWebhookSection />
      </div>
    </PlainAdminPage>
  );
}
