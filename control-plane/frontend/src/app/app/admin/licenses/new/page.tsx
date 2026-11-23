"use client";

import { DataNewPage } from "../../components/data-new-page";
import { License } from "../types";
import { CreateLicenseForm } from "./form";
export default function Page() {
  return <DataNewPage<License> title="Add license" backUrl="/app/admin/licenses" formComponent={CreateLicenseForm} successToastMessage="License created" redirectAfterCreate={license => `/app/admin/licenses/${license.id}`} />;
}