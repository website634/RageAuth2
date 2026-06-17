"use client";

import { components } from "@/lib/api/openapi";
import { DataNewPage } from "../../components/data-new-page";
import { BulkLicenseGenerationForm } from "./form";
type Task = components["schemas"]["Task"];
export default function Page() {
  return <DataNewPage<Task> title="Generate licenses in bulk" backUrl="/app/admin/licenses" formComponent={BulkLicenseGenerationForm} successToastMessage="Bulk license generation started" redirectAfterCreate={() => `/app/admin/licenses`} alerts={[{
    title: "Background Process",
    description: "License generation will run in the background. You can view the progress and status on the licenses page. The process may take a certain amount of time depending on the number of licenses being generated."
  }]} />;
}