import { ColumnDef } from "@tanstack/react-table";
import { HiCheck, HiLockClosed, HiXMark } from "react-icons/hi2";
import { CopyToClipboardButton } from "@/components/copy-to-clipboard-button";
import type { components } from "@/lib/api/openapi";
import { formatFileSize, getFileTypeDisplay } from "@/lib/fileUtils";
import { createEnumFilterCompatibleColumn } from "../components/data-view-page";
import { createVisibilityColumn } from "../components/visibility-column";
import { FileVisibilityStatus } from "./components/file-visibility-status";
type File = components["schemas"]["File"];
function SourceBadge({
  source
}: {
  source: components["schemas"]["FileSource"];
}) {
  const isAdminApi = source === "ADMIN_API";
  const label = isAdminApi ? "Admin API" : "Dashboard";
  const badgeClass = isAdminApi ? "bg-violet-100 text-violet-700 dark:bg-violet-500/20 dark:text-violet-400" : "bg-zinc-200 text-zinc-600 dark:bg-zinc-600/50 dark:text-zinc-300";
  return <div className={`inline-flex flex-row items-center rounded-md px-2 py-0.5 ${badgeClass}`}>
      <span className="text-xs">{label}</span>
    </div>;
}
function StorageStatusIcon({
  status
}: {
  status: components["schemas"]["StorageStatus"];
}) {
  switch (status) {
    case "NOT_STORED":
      return <HiXMark className="h-4 w-4 text-red-500" />;
    case "STORED_PLAIN":
      return <HiCheck className="h-4 w-4 text-emerald-500" />;
    case "STORED_ENCRYPTED":
      return <div className="flex items-center gap-1">
          <HiCheck className="h-4 w-4 text-emerald-500" />
          <HiLockClosed className="h-4 w-4 text-emerald-500" />
        </div>;
    default:
      return null;
  }
}
export const columns: ColumnDef<File>[] = [{
  accessorKey: "name",
  header: "Name",
  meta: {
    className: "w-[20%]"
  },
  cell: ({
    row
  }) => {
    const name: string = row.getValue("name");
    return <span className="break-all">{name}</span>;
  }
}, {
  accessorKey: "id",
  header: "File ID",
  meta: {
    className: "w-[28%] min-w-[21rem]"
  },
  cell: ({
    row
  }) => {
    const id = row.original.id;
    return <div className="flex min-w-[20rem] items-center gap-1.5" onClick={event => event.stopPropagation()}>
        <code className="whitespace-nowrap font-mono text-xs" title={id}>{id}</code>
        <CopyToClipboardButton text={id} label="Copy file ID" />
      </div>;
  }
}, {
  accessorKey: "mime_type",
  header: "Type",
  meta: {
    className: "w-[12%]"
  },
  cell: ({
    row
  }) => {
    const mimeType: string = row.getValue("mime_type");
    const fileType = getFileTypeDisplay(mimeType);
    return <span className="text-sm">{fileType}</span>;
  }
}, {
  accessorKey: "size_bytes",
  header: "Size",
  meta: {
    className: "w-[10%]"
  },
  cell: ({
    row
  }) => {
    const sizeBytes: number | null = row.getValue("size_bytes");
    return <span className="text-sm">{formatFileSize(sizeBytes)}</span>;
  }
}, createVisibilityColumn<File>({
  className: "w-[12%]",
  popoverContent: file => <FileVisibilityStatus file={file} />
}), createEnumFilterCompatibleColumn<File>({
  accessorKey: "storage_status",
  header: "Storage",
  meta: {
    className: "w-[8%]"
  },
  cell: ({
    row
  }) => {
    const storageStatus: components["schemas"]["StorageStatus"] = row.getValue("storage_status");
    return <div className="flex">
          <StorageStatusIcon status={storageStatus} />
        </div>;
  }
}), createEnumFilterCompatibleColumn<File>({
  accessorKey: "source",
  header: "Source",
  meta: {
    className: "w-[14%]"
  },
  cell: ({
    row
  }) => {
    const source: components["schemas"]["FileSource"] = row.getValue("source");
    return <div className="flex">
          <SourceBadge source={source} />
        </div>;
  }
})];
