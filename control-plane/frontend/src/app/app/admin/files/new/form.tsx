"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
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
import { EncryptionFormField } from "../../components/encryption-form-field";
import {
  CreateFormProps,
  FormCard,
  FormCardSection,
  FormLayout,
} from "../../components/form-layout";
import { VisibilityFormField } from "../../components/visibility-form-field";
import {
  DirectUrlInput,
  FileContentMode,
  FileContentModeSelector,
  UploadedFileInput,
} from "../components/file-content-controls";

type ApiFile = components["schemas"]["File"];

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
  })
  .superRefine((values, context) => {
    if (values.content_source === "upload" && !values.file) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["file"],
        message: "Please select a file to upload",
      });
    }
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

export const CreateFileForm: React.FC<CreateFormProps<ApiFile>> = ({
  onSuccess,
}) => {
  const application = useApplication();
  const [isUploading, setIsUploading] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      name: "",
      is_public: false,
      store_encrypted: false,
      content_source: "upload",
      file: undefined,
      direct_url: "",
    },
    mode: "onChange",
  });
  const contentSource = form.watch("content_source");

  const onFileDrop = (acceptedFiles: File[]) => {
    if (acceptedFiles.length > 0) {
      const file = acceptedFiles[0];
      setSelectedFile(file);
      form.setValue("file", file, {
        shouldValidate: true,
        shouldDirty: true,
      });
      if (!form.getValues("name")) {
        form.setValue("name", file.name, {
          shouldValidate: true,
          shouldDirty: true,
        });
      }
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
    if (values.content_source === "upload" && !values.file) return;
    setIsUploading(true);
    try {
      const result = await client.POST("/applications/{application_id}/files", {
        params: {
          path: {
            application_id: application.id,
          },
        },
        body: {
          file: values.content_source === "upload" ? values.file : undefined,
          direct_url:
            values.content_source === "direct_url"
              ? values.direct_url
              : undefined,
          name: values.name,
          is_public: values.is_public,
          store_encrypted: values.store_encrypted,
        } as any,
        bodySerializer: (body: any) => {
          const formData = new FormData();
          formData.set("name", body.name);
          formData.set("is_public", body.is_public.toString());
          formData.set("store_encrypted", body.store_encrypted.toString());
          if (body.file) formData.set("file", body.file);
          if (body.direct_url) formData.set("direct_url", body.direct_url);
          return formData;
        },
      });
      if (result.data) {
        onSuccess(result.data);
      } else if (result.response?.status === 422) {
        setBackendValidationErrors(result, form);
      } else {
        form.setError("root", {
          type: "manual",
          message: "File creation failed. Please try again.",
        });
      }
    } catch (error) {
      console.error("File creation error:", error);
      form.setError("root", {
        type: "manual",
        message:
          "File creation failed. Please check your connection and try again.",
      });
    } finally {
      setIsUploading(false);
    }
  }

  return (
    <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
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
                            disabled={isUploading}
                          />
                        </FormControl>
                        <FormDescription>
                          This is how the file will be identified in your
                          application, additionally to the ID.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>
                    )}
                  />
                </FormCardSection>
              </FormCard>

              <FormCard title="Source">
                <FormCardSection>
                  <div className="space-y-4">
                    <FormField
                      name="content_source"
                      render={({ field }) => (
                        <FormItem>
                          <FormControl>
                            <FileContentModeSelector
                              value={field.value}
                              onChange={changeContentSource}
                              disabled={isUploading}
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
                            <FormLabel>File</FormLabel>
                            <FormControl>
                              <UploadedFileInput
                                selectedFile={selectedFile}
                                onDrop={onFileDrop}
                                onRemove={removeFile}
                                disabled={isUploading}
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
                                disabled={isUploading}
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    )}
                  </div>
                </FormCardSection>
              </FormCard>
            </>
          }
          secondaryCards={
            <>
              <FormCard title="Visibility">
                <FormCardSection>
                  <FormField
                    name="is_public"
                    render={({ field }) => (
                      <VisibilityFormField
                        field={field}
                        disabled={isUploading}
                        description="Public files do not need login. Private files do."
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
                        disabled={isUploading}
                        description="Encrypted files are stored and served securely using AES-GCM. Others are plain."
                      />
                    )}
                  />
                </FormCardSection>
              </FormCard>
            </>
          }
          actions={
            <Button
              type="submit"
              variant="primary"
              disabled={
                !form.formState.isValid || isUploading || !form.watch("name")
              }
            >
              {isUploading ? "Creating..." : "Create File"}
            </Button>
          }
        />
      </form>
    </Form>
  );
};
