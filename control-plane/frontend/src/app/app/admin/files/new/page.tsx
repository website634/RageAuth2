"use client";

import type { components } from "@/lib/api/openapi";
import { DataNewPage } from "../../components/data-new-page";
import { CreateFileForm } from "./form";
type File = components["schemas"]["File"];
export default function Page() {
  return <DataNewPage<File> title="Add file" backUrl="/app/admin/files" formComponent={CreateFileForm} successToastMessage="File created" redirectAfterCreate={file => `/app/admin/files/${file.id}`} />;
}