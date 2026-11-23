"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { HiCheck, HiLockClosed, HiXMark } from "react-icons/hi2";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { CopyToClipboardButton } from "@/components/copy-to-clipboard-button";
import { Spinner } from "@/components/spinner";
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { formatFileSize, getFileTypeDisplay } from "@/lib/fileUtils";
import { DeleteDataButton } from "../../components/delete-data-button";
import { EncryptionFormField } from "../../components/encryption-form-field";
import {
  FormCard,
  FormCardSection,
  FormLayout,
  FormSaveButton,
  UpdateFormProps,
} from "../../components/form-layout";
import { PlatinumBadge } from "../../components/platinum-badge";
import { VisibilityFormField } from "../../components/visibility-form-field";
import {
  DirectUrlInput,
  FileContentMode,
  FileContentModeSelector,
  FileIdModeSelector,
  UploadedFileInput,
} from "../components/file-content-controls";
type ApiFile = components["schemas"]["File"];
type FileProcessingStatus = components["schemas"]["ProcessingStatus"];
type FileStorageStatus = components["schemas"]["StorageStatus"];
const formSchema = z
  .object({
    name: z
      .string({
        required_error: "Name is required",
      })
      .min(1, "Must be at least 1 character")
      .max(255, "Must be a maximum of 255 characters"),
    is_public: z
      .boolean({
        required_error: "Visibility is required",
      })
      .default(false),
    store_encrypted: z
      .boolean({
        required_error: "Encryption is required",
      })
      .default(false),
    content_source: z.enum(["upload", "direct_url"]).default("upload"),
    file: z
      .instanceof(File, {
        message: "Please select a file to upload",
      })
      .refine((file) => file.size > 0, "File cannot be empty")
      .refine(
        (file) => file.size <= 100 * 1024 * 1024,
        "File size must be less than 100MB",
      )
      .optional(),
    direct_url: z
      .string()
      .trim()
      .max(4096, "Direct link is too long")
      .optional(),
    file_id_mode: z.enum(["preserve", "new"]).default("preserve"),
  })
  .superRefine((values, context) => {
    if (values.content_source === "direct_url") {
      try {
        const url = new URL(values.direct_url || "");
        if (url.protocol !== "https:") throw new Error("HTTPS required");
      } catch {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["direct_url"],
          message: "Enter a valid HTTPS direct link",
        });
      }
    }
  });
function FileStatusCard({
  processingStatus,
  storageStatus,
}: {
  processingStatus: FileProcessingStatus | null;
  storageStatus: FileStorageStatus | null;
}) {
  const getProcessingStatusDisplay = (status: FileProcessingStatus) => {
    switch (status) {
      case "PENDING":
        return {
          icon: <Spinner size="xs" />,
          label: "Pending",
        };
      case "PROCESSING":
        return {
          icon: <Spinner size="xs" />,
          label: "Processing",
        };
      case "COMPLETED":
        return {
          icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
          label: "Completed",
          description:
            "File has been processed successfully and is ready for use.",
        };
      case "FAILED":
        return {
          icon: <HiXMark className="h-4 w-4 text-red-600" />,
          label: "Failed",
        };
      default:
        return {
          icon: null,
          label: "Unknown",
          description: "Unknown processing status. Please contact support.",
        };
    }
  };
  const getStorageStatusDisplay = (status: FileStorageStatus) => {
    switch (status) {
      case "NOT_STORED":
        return [
          {
            icon: <Spinner size="xs" />,
            label: "Not Stored",
          },
        ];
      case "STORED_PLAIN":
        return [
          {
            icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
            label: "Stored",
          },
        ];
      case "STORED_ENCRYPTED":
        return [
          {
            icon: <HiCheck className="h-4 w-4 text-emerald-600" />,
            label: "Stored",
          },
          {
            icon: <HiLockClosed className="h-4 w-4 text-emerald-600" />,
            label: (
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">Encrypted</span>
                <PlatinumBadge>AES-GCM</PlatinumBadge>
              </div>
            ),
          },
        ];
      default:
        return [
          {
            icon: null,
            label: "Unknown",
            description: "Unknown storage status. Please contact support.",
          },
        ];
    }
  };
  if (!processingStatus && !storageStatus) return null;
  const processingStatusConfig = processingStatus
    ? getProcessingStatusDisplay(processingStatus as FileProcessingStatus)
    : null;
  const storageStatusItems = storageStatus
    ? getStorageStatusDisplay(storageStatus as FileStorageStatus)
    : null;
  return (
    <FormCard>
      {processingStatusConfig && (
        <FormCardSection title="Processing Status">
          <div className="space-y-2">
            <div className="inline-flex flex-row items-center gap-2">
              {processingStatusConfig.icon}
              <span className="text-sm font-medium">
                {processingStatusConfig.label}
              </span>
            </div>
            {processingStatusConfig.description && (
              <p className="text-sm text-zinc-600 dark:text-zinc-300">
                {processingStatusConfig.description}
              </p>
            )}
          </div>
        </FormCardSection>
      )}

      {storageStatusItems && (
        <FormCardSection title="Storage">
          <div className="space-y-2">
            {storageStatusItems.map((item, index) => (
              <div key={index} className="space-y-1">
                <div className="inline-flex flex-row items-center gap-2">
                  {item.icon}
                  <span className="text-sm font-medium">{item.label}</span>
                </div>
                {"description" in item && (item as any).description && (
                  <p className="text-sm text-zinc-600 dark:text-zinc-300">
                    {(item as any).description}
                  </p>
                )}
              </div>
            ))}
          </div>
        </FormCardSection>
      )}
    </FormCard>
  );
}
function FileMetadataCard({
  sizeBytes,
  mimeType,
}: {
  sizeBytes: number | null;
  mimeType: string | null;
}) {
  return (
    <FormCard>
      <FormCardSection title="Size">
        <div className="text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-medium">
              {formatFileSize(sizeBytes, "Unknown")}
            </p>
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
    </FormCard>
  );
}
function FileIdentifierCard({ id }: { id: string }) {
  return (
    <FormCard title="File ID">
      <FormCardSection>
        <div className="flex min-w-0 items-center gap-2">
          <code className="min-w-0 break-all text-xs font-medium">{id}</code>
          <CopyToClipboardButton text={id} label="Copy file ID" />
        </div>
        <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-300">
          Returned as ContextFile::id by the V2 SDK and used as file_id by the
          Client API. Replacements keep this ID by default.
        </p>
      </FormCardSection>
    </FormCard>
  );
}
function FileSourceCard({
  source,
}: {
  source: components["schemas"]["FileSource"];
}) {
  const isAdminApi = source === "ADMIN_API";
  const label = isAdminApi ? "Admin API" : "Dashboard";
  const description = isAdminApi
    ? "This file was last written through the Admin API, for example from a CI/CD pipeline."
    : "This file was last written from the dashboard.";
  const badgeClass = isAdminApi
    ? "bg-violet-100 text-violet-700 dark:bg-violet-500/20 dark:text-violet-400"
    : "bg-zinc-200 text-zinc-600 dark:bg-zinc-600/50 dark:text-zinc-300";
  return (
    <FormCard title="Source">
      <FormCardSection>
        <div className="space-y-2">
          <div
            className={`inline-flex flex-row items-center rounded-md px-2 py-0.5 ${badgeClass}`}
          >
            <span className="text-xs">{label}</span>
          </div>
          <p className="text-sm text-zinc-600 dark:text-zinc-300">
            {description}
          </p>
        </div>
      </FormCardSection>
    </FormCard>
  );
}
export const UpdateFileForm: React.FC<UpdateFormProps<ApiFile>> = ({
  object,
  onSuccess,
  disabled,
}) => {
  const application = useApplication();
  const router = useRouter();
  const [isUpdating, setIsUpdating] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: object.name || "",
      is_public: object.is_public || false,
      store_encrypted: object.store_encrypted || false,
      content_source: "upload",
      file: undefined,
      direct_url: "",
      file_id_mode: "preserve",
    },
    mode: "onChange",
  });
  const contentSource = form.watch("content_source");
  const directUrl = form.watch("direct_url");
  const hasReplacement = Boolean(
    selectedFile || (contentSource === "direct_url" && directUrl),
  );
  const onFileDrop = (acceptedFiles: File[]) => {
    if (acceptedFiles.length > 0) {
      const file = acceptedFiles[0];
      setSelectedFile(file);
      form.setValue("file", file, {
        shouldValidate: true,
        shouldDirty: true,
      });
    }
  };
  const removeFile = () => {
    setSelectedFile(null);
    form.setValue("file", undefined, {
      shouldValidate: true,
      shouldDirty: true,
    });
  };
  const changeContentSource = (mode: FileContentMode) => {
    form.setValue("content_source", mode, {
      shouldValidate: true,
      shouldDirty: true,
    });
    form.setValue("file_id_mode", "preserve", {
      shouldValidate: true,
      shouldDirty: true,
    });
    if (mode === "upload") {
      form.setValue("direct_url", "", {
        shouldValidate: true,
        shouldDirty: true,
      });
    } else {
      removeFile();
    }
  };
  async function onSubmit(values: z.infer<typeof formSchema>) {
    setIsUpdating(true);
    try {
      const result = await client.PUT(
        "/applications/{application_id}/files/{file_id}",
        {
          params: {
            path: {
              application_id: application.id,
              file_id: object.id || "",
            },
          },
          body: {
            file: values.content_source === "upload" ? values.file : undefined,
            direct_url:
              values.content_source === "direct_url"
                ? values.direct_url
                : undefined,
            file_id_mode: hasReplacement ? values.file_id_mode : "preserve",
            name: values.name,
            is_public: values.is_public,
            store_encrypted: values.store_encrypted,
          } as any,
          bodySerializer: (body: any) => {
            const formData = new FormData();
            formData.set("name", body.name || "");
            formData.set("is_public", body.is_public.toString());
            formData.set("store_encrypted", body.store_encrypted.toString());
            formData.set("file_id_mode", body.file_id_mode || "preserve");
            if (body.file) formData.set("file", body.file);
            if (body.direct_url) formData.set("direct_url", body.direct_url);
            return formData;
          },
        },
      );
      if (result.data) {
        const updatedId = result.data.id;
        setSelectedFile(null);
        form.reset({
          name: result.data.name,
          is_public: result.data.is_public,
          store_encrypted: result.data.store_encrypted,
          content_source: "upload",
          file: undefined,
          direct_url: "",
          file_id_mode: "preserve",
        });
        onSuccess();
        if (updatedId !== object.id) {
          router.replace(`/app/admin/files/${updatedId}`);
        }
      } else if (result.response?.status === 422) {
        setBackendValidationErrors(result, form);
      } else {
        form.setError("root", {
          type: "manual",
          message: "Update failed. Please try again.",
        });
      }
    } catch (error) {
      console.error("Update error:", error);
      form.setError("root", {
        type: "manual",
        message: "Update failed. Please check your connection and try again.",
      });
    } finally {
      setIsUpdating(false);
    }
  }
  return (
    <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <fieldset disabled={disabled}>
          <FormLayout
            primaryCards={
              <>
                <FormCard>
                  <FormCardSection>
                    <FormField
                      name="name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Name</FormLabel>
                          <FormControl>
                            <Input
                              placeholder="config.txt"
                              {...field}
                              disabled={isUpdating || disabled}
                            />
                          </FormControl>
                          <FormDescription>
                            This is how the file is identified in your
                            application, additionally to the ID.
                          </FormDescription>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </FormCardSection>
                </FormCard>

                <FormCard title="Replace content">
                  <FormCardSection>
                    <div className="mb-4">
                      <FormLabel>Current file</FormLabel>
                      <div className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
                        {object.original_filename}
                      </div>
                    </div>
                    <div className="space-y-4">
                      <FormField
                        name="content_source"
                        render={({ field }) => (
                          <FormItem>
                            <FormControl>
                              <FileContentModeSelector
                                value={field.value}
                                onChange={changeContentSource}
                                disabled={isUpdating || disabled}
                              />
                            </FormControl>
                          </FormItem>
                        )}
                      />

                      {contentSource === "upload" ? (
                        <FormField
                          name="file"
                          render={() => (
                            <FormItem>
                              <FormLabel>New file</FormLabel>
                              <FormControl>
                                <UploadedFileInput
                                  selectedFile={selectedFile}
                                  onDrop={onFileDrop}
                                  onRemove={removeFile}
                                  disabled={isUpdating || disabled}
                                  description="Any file type, up to 100MB"
                                />
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      ) : (
                        <FormField
                          name="direct_url"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>HTTPS direct link</FormLabel>
                              <FormControl>
                                <DirectUrlInput
                                  value={field.value || ""}
                                  onChange={field.onChange}
                                  onBlur={field.onBlur}
                                  name={field.name}
                                  disabled={isUpdating || disabled}
                                />
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      )}

                      {hasReplacement && (
                        <FormField
                          name="file_id_mode"
                          render={({ field }) => (
                            <FormItem>
                              <FormLabel>File ID after replacement</FormLabel>
                              <FormControl>
                                <FileIdModeSelector
                                  value={field.value}
                                  onChange={field.onChange}
                                  disabled={isUpdating || disabled}
                                />
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      )}

                      {isUpdating && (
                        <div className="flex items-center justify-center text-sm">
                          <span>Updating...</span>
                        </div>
                      )}
                    </div>
                  </FormCardSection>
                </FormCard>
              </>
            }
            secondaryCards={
              <>
                <FileIdentifierCard id={object.id} />

                <FormCard title="Visibility">
                  <FormCardSection>
                    <FormField
                      name="is_public"
                      render={({ field }) => (
                        <VisibilityFormField
                          field={field}
                          disabled={isUpdating || disabled}
                          description="Public files don't need login. Private files do."
                        />
                      )}
                    />
                  </FormCardSection>
                </FormCard>

                <FormCard title="Encryption">
                  <FormCardSection>
                    <FormField
                      name="store_encrypted"
                      render={({ field }) => (
                        <EncryptionFormField
                          field={field}
                          disabled={isUpdating || disabled}
                          description="Encrypted files are stored and served securely. Others are plain."
                        />
                      )}
                    />
                  </FormCardSection>
                </FormCard>

                <FileStatusCard
                  processingStatus={
                    object.processing_status as FileProcessingStatus | null
                  }
                  storageStatus={
                    object.storage_status as FileStorageStatus | null
                  }
                />

                <FileMetadataCard
                  sizeBytes={object.size_bytes || null}
                  mimeType={object.mime_type || null}
                />

                <FileSourceCard source={object.source} />
              </>
            }
            actions={
              <>
                <DeleteDataButton
                  url={`/applications/${object.application_id}/files/${object.id}`}
                  redirectUrl="/app/admin/files"
                  successToastMessage="File deleted"
                  dialog={{
                    title: "Delete file",
                    description:
                      "Are you sure you want to delete this file? This action cannot be undone.",
                    deleteButtonText: "Delete file",
                  }}
                  disabled={disabled || isUpdating}
                />
                <FormSaveButton form={form} loading={isUpdating} />
              </>
            }
          />
        </fieldset>
      </form>
    </Form>
  );
};
