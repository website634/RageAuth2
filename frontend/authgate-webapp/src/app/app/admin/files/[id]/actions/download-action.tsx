import { toast } from "sonner";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { FormAction } from "../../../components/form-layout";
type ApiFile = components["schemas"]["File"];
export function DownloadAction({
  file
}: {
  file: ApiFile;
}) {
  const application = useApplication();
  async function download(): Promise<Blob | undefined> {
    const {
      data,
      error
    } = await client.GET("/applications/{application_id}/files/{file_id}/download", {
      params: {
        path: {
          file_id: file.id,
          application_id: application.id
        }
      },
      parseAs: "blob"
    });
    if (data) {
      const url = window.URL.createObjectURL(data);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${file.original_filename}${file.storage_status === "STORED_ENCRYPTED" ? ".enc" : ""}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      return data;
    } else {
      toast.error(`Failed to download file: ${error?.detail}`);
      console.error(error);
    }
  }
  return <FormAction button={{
    label: "Download"
  }} onConfirm={download} />;
}