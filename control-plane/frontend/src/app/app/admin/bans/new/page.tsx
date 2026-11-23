"use client";

import { DataNewPage } from "../../components/data-new-page";
import { Ban } from "../types";
import { CreateBanForm } from "./form";
export default function Page() {
  return <DataNewPage<Ban> title="Add ban" backUrl="/app/admin/bans" formComponent={CreateBanForm} successToastMessage="Ban created" redirectAfterCreate={ban => `/app/admin/bans/${ban.id}`} />;
}