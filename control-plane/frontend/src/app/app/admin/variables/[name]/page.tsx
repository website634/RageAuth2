"use client";

import { useParams } from "next/navigation";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import { DataUpdatePage } from "../../components/data-update-page";
import { Variable } from "../types";
import { UpdateVariableForm } from "./form";
export default function Page() {
  const params = useParams<{
    name: string;
  }>();
  const application = useApplication();
  const fetchVariable = async (): Promise<Variable | null> => {
    const res = await client.GET("/applications/{application_id}/variables/{name}", {
      params: {
        path: {
          application_id: application.id,
          name: params.name
        }
      }
    });
    return res.data || null;
  };
  return <DataUpdatePage<Variable> title="Variable" backUrl="/app/admin/variables" fetchObject={fetchVariable} justCreatedAlert={{
    title: "Added variable",
    newItemLink: "/app/admin/variables/new",
    newItemText: "add another variable",
    viewAllLink: "/app/admin/variables",
    viewAllText: "view variables"
  }} formComponent={UpdateVariableForm} successToastMessage="Variable updated" alertCallback={() => null} disabledCallback={() => false} />;
}