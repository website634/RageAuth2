"use client";

import * as React from "react";
import { type DropzoneOptions, useDropzone } from "react-dropzone";
import { cn } from "@/lib/utils";
export interface DropzoneProps extends Omit<DropzoneOptions, "children"> {
  className?: string;
  children?: React.ReactNode;
  description?: string;
}
const Dropzone = React.forwardRef<HTMLDivElement, DropzoneProps>(({
  className,
  children,
  description,
  ...dropzoneOptions
}, ref) => {
  const {
    getRootProps,
    getInputProps,
    isDragActive,
    isDragReject,
    isDragAccept
  } = useDropzone({
    ...dropzoneOptions
  });
  return <div {...getRootProps()} ref={ref} className={cn("flex min-h-32 w-full cursor-pointer flex-col items-center justify-center rounded-md border-2 border-dashed border-zinc-200 bg-transparent p-6 text-center transition-colors hover:bg-zinc-50 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-zinc-950 dark:border-zinc-700 dark:hover:bg-zinc-800/50 dark:focus-visible:ring-zinc-300", isDragActive && "border-zinc-400 bg-zinc-50 dark:border-zinc-500 dark:bg-zinc-800/50", isDragAccept && "border-green-500 bg-green-50 dark:border-green-400 dark:bg-green-950/50", isDragReject && "border-red-500 bg-red-50 dark:border-red-400 dark:bg-red-950/50", className)}>
        <input {...getInputProps()} />
        {children ? children : <div className="space-y-2">
            <div className="text-zinc-600 dark:text-zinc-400">
              <svg className="mx-auto h-12 w-12 stroke-current" fill="none" viewBox="0 0 48 48" aria-hidden="true">
                <path d="M28 8H12a4 4 0 00-4 4v20m32-12v8m0 0v8a4 4 0 01-4 4H12a4 4 0 01-4-4v-4m32-4l-3.172-3.172a4 4 0 00-5.656 0L28 28M8 32l9.172-9.172a4 4 0 015.656 0L28 28m0 0l4 4m4-24h8m-4-4v8m-12 4h.02" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div className="text-sm text-zinc-600 dark:text-zinc-400">
              {isDragActive ? <p>Drop the files here...</p> : <div>
                  <p className="font-medium">Click to upload or drag and drop</p>
                  {description && <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-500">{description}</p>}
                </div>}
            </div>
          </div>}
      </div>;
});

// @ts-ignore
Dropzone.displayName = "Dropzone";
export { Dropzone };