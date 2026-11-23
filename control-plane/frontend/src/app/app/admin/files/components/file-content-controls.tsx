import * as React from "react";
import {
  HiArrowPath,
  HiArrowUpTray,
  HiDocument,
  HiLink,
  HiPlus,
} from "react-icons/hi2";
import { Dropzone } from "@/components/dropzone";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { formatFileSize } from "@/lib/fileUtils";
import { cn } from "@/lib/utils";

export type FileContentMode = "upload" | "direct_url";
export type FileIdMode = "preserve" | "new";

export function FileContentModeSelector({
  value,
  onChange,
  disabled,
}: {
  value: FileContentMode;
  onChange: (value: FileContentMode) => void;
  disabled?: boolean;
}) {
  const options: {
    value: FileContentMode;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    {
      value: "upload",
      label: "Upload",
      icon: HiArrowUpTray,
    },
    {
      value: "direct_url",
      label: "Direct link",
      icon: HiLink,
    },
  ];
  return (
    <div
      className="grid h-10 grid-cols-2 rounded-md border border-zinc-200 bg-zinc-100 p-1 dark:border-zinc-700 dark:bg-zinc-900"
      role="radiogroup"
      aria-label="File source"
    >
      {options.map((option) => {
        const Icon = option.icon;
        const selected = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={selected}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={cn(
              "inline-flex min-w-0 items-center justify-center gap-2 rounded-[4px] px-3 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/45 disabled:cursor-not-allowed disabled:opacity-50",
              selected
                ? "bg-white text-zinc-950 shadow-sm dark:bg-zinc-800 dark:text-zinc-50"
                : "text-zinc-600 hover:text-zinc-950 dark:text-zinc-400 dark:hover:text-zinc-50",
            )}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{option.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function UploadedFileInput({
  selectedFile,
  onDrop,
  onRemove,
  disabled,
  description,
}: {
  selectedFile: File | null;
  onDrop: (files: File[]) => void;
  onRemove: () => void;
  disabled?: boolean;
  description: string;
}) {
  if (!selectedFile) {
    return (
      <Dropzone
        onDrop={onDrop}
        multiple={false}
        description={description}
        disabled={disabled}
      />
    );
  }
  return (
    <div className="rounded-md border border-zinc-200 p-4 dark:border-zinc-700">
      <div className="flex min-w-0 items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="shrink-0 rounded-md bg-zinc-100 p-2 dark:bg-zinc-800">
            <HiDocument className="h-6 w-6 text-zinc-600 dark:text-zinc-400" />
          </div>
          <div className="min-w-0">
            <p
              className="truncate font-medium text-zinc-900 dark:text-zinc-100"
              title={selectedFile.name}
            >
              {selectedFile.name}
            </p>
            <p className="text-sm text-zinc-500">
              {formatFileSize(selectedFile.size)}
            </p>
          </div>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="default"
          onClick={onRemove}
          disabled={disabled}
        >
          Remove
        </Button>
      </div>
    </div>
  );
}

export const DirectUrlInput = React.forwardRef<
  HTMLInputElement,
  React.ComponentPropsWithoutRef<typeof Input>
>(function DirectUrlInput({ className, ...props }, ref) {
  return (
    <div className="relative">
      <HiLink className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
      <Input
        ref={ref}
        type="url"
        inputMode="url"
        autoComplete="off"
        placeholder="https://cdn.example.com/release.bin"
        className={cn("pl-9", className)}
        {...props}
      />
    </div>
  );
});

export function FileIdModeSelector({
  value,
  onChange,
  disabled,
}: {
  value: FileIdMode;
  onChange: (value: FileIdMode) => void;
  disabled?: boolean;
}) {
  const options: {
    value: FileIdMode;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    {
      value: "preserve",
      label: "Keep current ID",
      icon: HiArrowPath,
    },
    {
      value: "new",
      label: "Generate new ID",
      icon: HiPlus,
    },
  ];
  return (
    <div
      className="grid min-h-10 grid-cols-1 rounded-md border border-zinc-200 bg-zinc-100 p-1 sm:grid-cols-2 dark:border-zinc-700 dark:bg-zinc-900"
      role="radiogroup"
      aria-label="File ID after replacement"
    >
      {options.map((option) => {
        const Icon = option.icon;
        const selected = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={selected}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={cn(
              "inline-flex h-8 min-w-0 items-center justify-center gap-2 rounded-[4px] px-3 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/45 disabled:cursor-not-allowed disabled:opacity-50",
              selected
                ? "bg-white text-zinc-950 shadow-sm dark:bg-zinc-800 dark:text-zinc-50"
                : "text-zinc-600 hover:text-zinc-950 dark:text-zinc-400 dark:hover:text-zinc-50",
            )}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{option.label}</span>
          </button>
        );
      })}
    </div>
  );
}
