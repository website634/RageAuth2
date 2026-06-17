"use client";

import { DataNewPage } from "../../components/data-new-page";
import { Variable } from "../types";
import { CreateVariableForm } from "./form";
export default function Page() {
  return <DataNewPage<Variable> title="Add variable" backUrl="/app/admin/variables" formComponent={CreateVariableForm} successToastMessage="Variable created" redirectAfterCreate={variable => `/app/admin/variables/${variable.name}`} />;
}