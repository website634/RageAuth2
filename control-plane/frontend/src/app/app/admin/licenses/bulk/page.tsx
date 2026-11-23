"use client";

import { components } from "@/lib/api/openapi";
import { DataNewPage } from "../../components/data-new-page";
import { BulkLicenseGenerationForm } from "./form";
type Task = components["schemas"]["Task"];
export default function Page() {
  return <div className="px-4 sm:px-0"><DataNewPage<Task> title="Generate license keys" backUrl="/app/admin/licenses" formComponent={BulkLicenseGenerationForm} successToastMessage="Bulk license generation started" redirectAfterCreate={() => `/app/admin/licenses`} /></div>;
}
