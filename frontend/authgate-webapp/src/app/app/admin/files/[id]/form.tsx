"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { HiCheck, HiLockClosed, HiXMark } from "react-icons/hi2";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Dropzone } from "@/components/dropzone";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { formatFileSize, getFileTypeDisplay } from "@/lib/fileUtils";
import { DeleteDataButton } from "../../components/delete-data-button";
import { EncryptionFormField } from "../../components/encryption-form-field";
import { FormCard, FormCardSection, FormLayout, FormSaveButton, UpdateFormProps } from "../../components/form-layout";
import { PlatinumBadge } from "../../components/platinum-badge";
import { VisibilityFormField } from "../../components/visibility-form-field";
type ApiFile = components["schemas"]["File"];
type FileProcessingStatus = components["schemas"]["ProcessingStatus"];
type FileStorageStatus = components["schemas"]["StorageStatus"];
const formSchema = z.object({
  name: z.string({
    required_error: "Name is required"
  }).min(1, "Must be at least 1 character").max(255, "Must be a maximum of 255 characters"),
  is_public: z.boolean({
    required_error: "Visibility is required"
  }).default(false),
  store_encrypted: z.boolean({
    required_error: "Encryption is required"
  }).default(false),
  file: z.instanceof(File, {
    message: "Please select a file to upload"
  }).refine(file => file.size > 0, "File cannot be empty").refine(file => file.size <= 100 * 1024 * 1024, "File size must be less than 100MB").optional()
});
function FileStatusCard({
  processingStatus,
  storageStatus
}: {
  processingStatus: FileProcessingStatus | null;
  storageStatus: FileStorageStatus | null;
}) {
  const getProcessingStatusDisplay = (status: FileProcessingStatus) => {
    switch (status) {
      case "PENDING":
        return {
          icon: <Spinner size="xs" />,
          label: "Pending"
        };
      case "PROCESSING":
        return {
          icon: <Spinner size="xs" />,
          label: "Processing"
        };
      case "COMPLETED":
        return {
          icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
          label: "Completed",
          description: "File has been processed successfully and is ready for use."
        };
      case "FAILED":
        return {
          icon: <HiXMark className="h-4 w-4 text-red-600" />,
          label: "Failed"
        };
      default:
        return {
          icon: null,
          label: "Unknown",
          description: "Unknown processing status. Please contact support."
        };
    }
  };
  const getStorageStatusDisplay = (status: FileStorageStatus) => {
    switch (status) {
      case "NOT_STORED":
        return [{
          icon: <Spinner size="xs" />,
          label: "Not Stored"
        }];
      case "STORED_PLAIN":
        return [{
          icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
          label: "Stored"
        }];
      case "STORED_ENCRYPTED":
        return [{
          icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
          label: "Stored"
        }, {
          icon: <HiLockClosed className="h-4 w-4 text-emerald-600" />,
          label: <div className="flex items-center gap-2">
                <span className="text-sm font-medium">Encrypted</span>
                <PlatinumBadge>AES-GCM</PlatinumBadge>
              </div>
        }];
      default:
        return [{
          icon: null,
          label: "Unknown",
          description: "Unknown storage status. Please contact support."
        }];
    }
  };
  if (!processingStatus && !storageStatus) return null;
  const processingStatusConfig = processingStatus ? getProcessingStatusDisplay(processingStatus as FileProcessingStatus) : null;
  const storageStatusItems = storageStatus ? getStorageStatusDisplay(storageStatus as FileStorageStatus) : null;
  return <FormCard>
      {processingStatusConfig && <FormCardSection title="Processing Status">
          <div className="space-y-2">
            <div className="inline-flex flex-row items-center gap-2">
              {processingStatusConfig.icon}
              <span className="text-sm font-medium">{processingStatusConfig.label}</span>
            </div>
            {processingStatusConfig.description && <p className="text-sm text-zinc-600 dark:text-zinc-300">
                {processingStatusConfig.description}
              </p>}
          </div>
        </FormCardSection>}

      {storageStatusItems && <FormCardSection title="Storage">
          <div className="space-y-2">
            {storageStatusItems.map((item, index) => <div key={index} className="space-y-1">
                <div className="inline-flex flex-row items-center gap-2">
                  {item.icon}
                  <span className="text-sm font-medium">{item.label}</span>
                </div>
                {"description" in item && (item as any).description && <p className="text-sm text-zinc-600 dark:text-zinc-300">
                    {(item as any).description}
                  </p>}
              </div>)}
          </div>
        </FormCardSection>}
    </FormCard>;
}
function FileMetadataCard({
  sizeBytes,
  mimeType
}: {
  sizeBytes: number | null;
  mimeType: string | null;
}) {
  return <FormCard>
      <FormCardSection title="Size">
        <div className="text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-medium">{formatFileSize(sizeBytes, "Unknown")}</p>
          </div>
        </div>
      </FormCardSection>

      <FormCardSection title="Type">
        <div className="text-sm">
          <p className="font-medium">
            {getFileTypeDisplay(mimeType || "application/octet-stream")}
          </p>
        </div>
      </FormCardSection>
    </FormCard>;
}
function FileSourceCard({
  source
}: {
  source: components["schemas"]["FileSource"];
}) {
  const isAdminApi = source === "ADMIN_API";
  const label = isAdminApi ? "Admin API" : "Dashboard";
  const description = isAdminApi ? "This file was last written through the Admin API, for example from a CI/CD pipeline." : "This file was last written from the dashboard.";
  const badgeClass = isAdminApi ? "bg-violet-100 text-violet-700 dark:bg-violet-500/20 dark:text-violet-400" : "bg-zinc-200 text-zinc-600 dark:bg-zinc-600/50 dark:text-zinc-300";
  return <FormCard title="Source">
      <FormCardSection>
        <div className="space-y-2">
          <div className={`inline-flex flex-row items-center rounded-md px-2 py-0.5 ${badgeClass}`}>
            <span className="text-xs">{label}</span>
          </div>
          <p className="text-sm text-zinc-600 dark:text-zinc-300">{description}</p>
        </div>
      </FormCardSection>
    </FormCard>;
}
export const UpdateFileForm: React.FC<UpdateFormProps<ApiFile>> = ({
  object,
  onSuccess,
  disabled
}) => {
  const application = useApplication();
  const [isUpdating, setIsUpdating] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: object.name || "",
      is_public: object.is_public || false,
      store_encrypted: object.store_encrypted || false,
      file: undefined
    },
    mode: "onChange"
  });
  const onFileDrop = (acceptedFiles: File[]) => {
    if (acceptedFiles.length > 0) {
      const file = acceptedFiles[0];
      setSelectedFile(file);
      form.setValue("file", file, {
        shouldValidate: true,
        shouldDirty: true
      });
    }
  };
  const removeFile = () => {
    setSelectedFile(null);
    form.setValue("file", undefined, {
      shouldValidate: true,
      shouldDirty: true
    });
  };
  async function onSubmit(values: z.infer<typeof formSchema>) {
    setIsUpdating(true);
    try {
      if (values.file) {
        const result = await client.PUT("/applications/{application_id}/files/{file_id}", {
          params: {
            path: {
              application_id: application.id,
              file_id: object.id || ""
            }
          },
          body: {
            file: values.file,
            name: values.name,
            is_public: values.is_public,
            store_encrypted: values.store_encrypted
          } as any,
          bodySerializer: body => {
            const formData = new FormData();
            formData.set("name", body.name || "");
            formData.set("is_public", body.is_public.toString());
            formData.set("store_encrypted", body.store_encrypted.toString());
            if (body.file) formData.set("file", body.file);
            return formData;
          }
        });
        if (result.data) {
          form.reset(result.data);
          onSuccess();
        } else if (result.response?.status === 422) {
          setBackendValidationErrors(result, form);
        } else {
          form.setError("root", {
            type: "manual",
            message: "Update failed. Please try again."
          });
        }
      } else {
        const result = await client.PUT("/applications/{application_id}/files/{file_id}", {
          params: {
            path: {
              application_id: application.id,
              file_id: object.id || ""
            }
          },
          body: {
            name: values.name,
            is_public: values.is_public,
            store_encrypted: values.store_encrypted
          } as any,
          bodySerializer: body => {
            const formData = new FormData();
            formData.set("name", body.name || "");
            formData.set("is_public", body.is_public.toString());
            formData.set("store_encrypted", body.store_encrypted.toString());
            return formData;
          }
        });
        if (result.data) {
          form.reset(result.data);
          onSuccess();
        } else if (result.response?.status === 422) {
          setBackendValidationErrors(result, form);
        } else {
          form.setError("root", {
            type: "manual",
            message: "Update failed. Please try again."
          });
        }
      }
    } catch (error) {
      console.error("Update error:", error);
      form.setError("root", {
        type: "manual",
        message: "Update failed. Please check your connection and try again."
      });
    } finally {
      setIsUpdating(false);
    }
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <fieldset disabled={disabled}>
          <FormLayout primaryCards={<>
                <FormCard>
                  <FormCardSection>
                    <FormField name="name" render={({
                field
              }) => <FormItem>
                          <FormLabel>Name</FormLabel>
                          <FormControl>
                            <Input placeholder="config.txt" {...field} disabled={isUpdating || disabled} />
                          </FormControl>
                          <FormDescription>
                            This is how the file is identified in your application, additionally to
                            the ID.
                          </FormDescription>
                          <FormMessage />
                        </FormItem>} />
                  </FormCardSection>
                </FormCard>

                <FormCard title="File">
                  <FormCardSection>
                    <div className="mb-4">
                      <FormLabel>Original Filename</FormLabel>
                      <div className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
                        {object.original_filename}
                      </div>
                    </div>
                    <FormField name="file" render={() => <FormItem>
                          <FormLabel>Update</FormLabel>
                          <FormControl>
                            <div className="space-y-4">
                              {!selectedFile ? <Dropzone onDrop={onFileDrop} multiple={false} description="Upload a new version to update this file" /> : <div className="rounded-md border border-zinc-200 p-4 dark:border-zinc-700">
                                  <div className="flex items-center justify-between">
                                    <div className="flex items-center gap-3">
                                      <div className="rounded-md bg-zinc-100 p-2 dark:bg-zinc-800">
                                        <svg className="h-6 w-6 text-zinc-600 dark:text-zinc-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
                                        </svg>
                                      </div>
                                      <div>
                                        <p className="font-medium text-zinc-900 dark:text-zinc-100">
                                          {selectedFile.name}
                                        </p>
                                        <p className="text-sm text-zinc-500">
                                          {formatFileSize(selectedFile.size)}
                                        </p>
                                      </div>
                                    </div>
                                    <Button type="button" variant="ghost" size="default" onClick={removeFile} disabled={isUpdating || disabled}>
                                      Remove
                                    </Button>
                                  </div>
                                </div>}

                              {isUpdating && <div className="space-y-2">
                                  <div className="flex items-center justify-center text-sm">
                                    <span>Updating...</span>
                                  </div>
                                </div>}
                            </div>
                          </FormControl>
                          <FormMessage />
                        </FormItem>} />
                  </FormCardSection>
                </FormCard>
              </>} secondaryCards={<>
                <FormCard title="Visibility">
                  <FormCardSection>
                    <FormField name="is_public" render={({
                field
              }) => <VisibilityFormField field={field} disabled={isUpdating || disabled} description="Public files don't need login. Private files do." />} />
                  </FormCardSection>
                </FormCard>

                <FormCard title="Encryption">
                  <FormCardSection>
                    <FormField name="store_encrypted" render={({
                field
              }) => <EncryptionFormField field={field} disabled={isUpdating || disabled} description="Encrypted files are stored and served securely. Others are plain." />} />
                  </FormCardSection>
                </FormCard>

                <FileStatusCard processingStatus={object.processing_status as FileProcessingStatus | null} storageStatus={object.storage_status as FileStorageStatus | null} />

                <FileMetadataCard sizeBytes={object.size_bytes || null} mimeType={object.mime_type || null} />

                <FileSourceCard source={object.source} />
              </>} actions={<>
                <DeleteDataButton url={`/applications/${object.application_id}/files/${object.id}`} redirectUrl="/app/admin/files" successToastMessage="File deleted" dialog={{
            title: "Delete file",
            description: "Are you sure you want to delete this file? This action cannot be undone.",
            deleteButtonText: "Delete file"
          }} disabled={disabled || isUpdating} />
                <FormSaveButton form={form} loading={isUpdating} />
              </>} />
        </fieldset>
      </form>
    </Form>;
};