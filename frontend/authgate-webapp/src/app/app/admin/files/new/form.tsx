"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Dropzone } from "@/components/dropzone";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { client } from "@/lib/api";
import type { components } from "@/lib/api/openapi";
import { setBackendValidationErrors } from "@/lib/api/utils";
import { formatFileSize } from "@/lib/fileUtils";
import { EncryptionFormField } from "../../components/encryption-form-field";
import { CreateFormProps, FormCard, FormCardSection, FormLayout } from "../../components/form-layout";
import { VisibilityFormField } from "../../components/visibility-form-field";
type ApiFile = components["schemas"]["File"];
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
  }).refine(file => file.size > 0, "File cannot be empty").refine(file => file.size <= 100 * 1024 * 1024, "File size must be less than 100MB")
});
export const CreateFileForm: React.FC<CreateFormProps<ApiFile>> = ({
  onSuccess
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
      file: undefined
    },
    mode: "onChange"
  });
  const onFileDrop = (acceptedFiles: File[]) => {
    if (acceptedFiles.length > 0) {
      const file = acceptedFiles[0];
      setSelectedFile(file);
      form.setValue("file", file, {
        shouldValidate: true
      });
      if (!form.getValues("name")) {
        form.setValue("name", file.name, {
          shouldValidate: true
        });
      }
    }
  };
  const removeFile = () => {
    setSelectedFile(null);
    form.setValue("file", undefined as any, {
      shouldValidate: true
    });
  };
  async function onSubmit(values: z.infer<typeof formSchema>) {
    if (!values.file) return;
    setIsUploading(true);
    try {
      const result = await client.POST("/applications/{application_id}/files", {
        params: {
          path: {
            application_id: application.id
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
          formData.set("name", body.name);
          formData.set("is_public", body.is_public.toString());
          formData.set("store_encrypted", body.store_encrypted.toString());
          formData.set("file", body.file);
          return formData;
        }
      });
      if (result.data) {
        onSuccess(result.data);
      } else if (result.response?.status === 422) {
        setBackendValidationErrors(result, form);
      } else {
        form.setError("root", {
          type: "manual",
          message: "Upload failed. Please try again."
        });
      }
    } catch (error) {
      console.error("Upload error:", error);
      form.setError("root", {
        type: "manual",
        message: "Upload failed. Please check your connection and try again."
      });
    } finally {
      setIsUploading(false);
    }
  }
  return <Form {...form}>
      <form onSubmit={form.handleSubmit(onSubmit)}>
        <FormLayout primaryCards={<>
              <FormCard>
                <FormCardSection>
                  <FormField name="name" render={({
              field
            }) => <FormItem>
                        <FormLabel>Name</FormLabel>
                        <FormControl>
                          <Input placeholder="config.txt" {...field} disabled={isUploading} />
                        </FormControl>
                        <FormDescription>
                          This is how the file will be identified in your application, additionally
                          to the ID.
                        </FormDescription>
                        <FormMessage />
                      </FormItem>} />
                </FormCardSection>
              </FormCard>
              <FormCard>
                <FormCardSection>
                  <FormField name="file" render={() => <FormItem>
                        <FormLabel>File</FormLabel>
                        <FormControl>
                          <div className="space-y-4">
                            {!selectedFile ? <Dropzone onDrop={onFileDrop} multiple={false} description="Upload any file type (max 100MB)" /> : <div className="rounded-md border border-zinc-200 p-4 dark:border-zinc-700">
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
                                  <Button type="button" variant="ghost" size="default" onClick={removeFile} disabled={isUploading}>
                                    Remove
                                  </Button>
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
            }) => <VisibilityFormField field={field} disabled={isUploading} description="Public files don’t need login. Private files do." />} />
                </FormCardSection>
              </FormCard>
              <FormCard title="Encryption">
                <FormCardSection>
                  <FormField name="store_encrypted" render={({
              field
            }) => <EncryptionFormField field={field} disabled={isUploading} description="Encrypted files are stored and served securely using AES-GCM. Others are plain." />} />
                </FormCardSection>
              </FormCard>
            </>} actions={<Button type="submit" variant="primary" disabled={!form.formState.isValid || !selectedFile || isUploading || !form.watch("name")}>
              {isUploading ? "Uploading..." : "Upload File"}
            </Button>} />
      </form>
    </Form>;
};