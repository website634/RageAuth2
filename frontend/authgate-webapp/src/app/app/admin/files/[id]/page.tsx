"use client";

import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { useParams } from "next/navigation";
import { DataUpdatePage, PollingConfig } from "../../components/data-update-page";
import { DownloadAction } from "./actions/download-action";
import { UpdateFileForm } from "./form";
type ApiFile = components["schemas"]["File"];
const getFilePollingConfig = (file: ApiFile): PollingConfig | null => {
  const {
    processing_status
  } = file;
  if (processing_status === "PROCESSING" || processing_status === "PENDING") {
    return {
      intervalMs: 3000,
      timeoutMs: 30000
    };
  }
  return null;
};
const getFileAutoUpdateFields = (oldFile: ApiFile, newFile: ApiFile): Partial<ApiFile> => {
  const fieldsToUpdate: Partial<ApiFile> = {};
  const readonlyFields: (keyof ApiFile)[] = ["processing_status", "storage_status", "size_bytes", "created_at", "storage_path"];
  readonlyFields.forEach(field => {
    if (oldFile[field] !== newFile[field]) {
      (fieldsToUpdate as any)[field] = newFile[field];
    }
  });
  return fieldsToUpdate;
};
export default function FileUpdatePage() {
  const params = useParams<{ id: string }>();
  const application = useApplication();
  const fetchFile = async (): Promise<ApiFile | null> => {
    try {
      const result = await client.GET("/applications/{application_id}/files/{file_id}", {
        params: {
          path: {
            application_id: application.id,
            file_id: params.id
          }
        }
      });
      if (result.data) {
        return result.data;
      }
      return null;
    } catch (error) {
      console.error("Failed to fetch file:", error);
      return null;
    }
  };
  const actionsCallback = (file: ApiFile) => {
    let actions = [];
    if (file.storage_status === "STORED_PLAIN" || file.storage_status === "STORED_ENCRYPTED") {
      actions.push(<DownloadAction key="download" file={file} />);
    }
    return actions;
  };
  return <DataUpdatePage title="File" backUrl="/app/admin/files" fetchObject={fetchFile} justCreatedAlert={{
    title: "File uploaded successfully!",
    newItemLink: "/app/admin/files/new",
    newItemText: "upload another file",
    viewAllLink: "/app/admin/files",
    viewAllText: "view all files"
  }} formComponent={UpdateFileForm} successToastMessage="File updated successfully" pollingConfigCallback={getFilePollingConfig} autoUpdateFieldsCallback={getFileAutoUpdateFields} disabledCallback={file => {
    return file.processing_status === "PROCESSING" || file.processing_status === "PENDING";
  }} actionsCallback={actionsCallback} />;
}
