import { ColumnDef } from "@tanstack/react-table";
import { HiCheck, HiCheckCircle, HiChevronDown, HiInformationCircle } from "react-icons/hi2";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { formatDHM, minutesToDHM } from "@/lib/dhmUtils";
import { LicenseUsageStatus } from "./components/license-usage-status";
import type { License } from "./types";
export const columns: ColumnDef<License>[] = [{
  accessorKey: "code",
  header: "Code",
  meta: {
    className: "w-[35%]"
  },
  cell: ({
    row
  }) => {
    const code: string = row.getValue("code");
    return <span className="break-all font-semibold hover:underline">{code}</span>;
  }
}, {
  accessorKey: "limited_to_minutes",
  header: "Duration",
  meta: {
    className: "w-[20%]"
  },
  cell: ({
    row
  }) => {
    const limited_to_minutes: number | null = row.getValue("limited_to_minutes");
    if (limited_to_minutes) {
      return <span>{formatDHM(minutesToDHM(limited_to_minutes))}</span>;
    } else {
      return <span>Lifetime &infin;</span>;
    }
  }
}, {
  accessorKey: "license_type_name",
  header: "Type",
  meta: {
    className: "w-[15%]"
  },
  cell: ({
    row
  }) => {
    const licenseTypeName = row.original.license_type_name || "Custom";
    const resellerName = row.original.reseller_name;
    return <div>
        <div className="font-medium">{licenseTypeName}</div>
        <div className="text-xs text-neutral-500 dark:text-neutral-400">{resellerName ? `Reseller: ${resellerName}` : "Admin"}</div>
      </div>;
  }
}, {
  accessorKey: "is_banned",
  header: "Status",
  meta: {
    className: "w-[10%]"
  },
  cell: ({
    row
  }) => {
    return row.original.is_banned ? <span className="rounded-full bg-rose-200 px-2 py-0.5 text-xs font-medium text-rose-900">Banned</span> : <span className="rounded-full bg-emerald-200 px-2 py-0.5 text-xs font-medium text-emerald-900">Allowed</span>;
  }
}, {
  accessorKey: "note",
  header: "Note",
  meta: {
    className: "w-[15%]"
  },
  cell: ({
    row
  }) => {
    return <span className="line-clamp-2 text-xs text-neutral-600 dark:text-neutral-300">{row.original.note || "None"}</span>;
  }
}, {
  accessorKey: "is_credentials_license",
  header: "Credentials License",
  meta: {
    className: "w-[10%]"
  },
  cell: ({
    row
  }) => {
    const canCreateUser: boolean = row.getValue("is_credentials_license");
    if (canCreateUser) {
      return <div className="flex justify-start">
            <HiCheck className="h-5 w-5 text-emerald-600" />
          </div>;
    }
    return <span className="px-2 text-xs text-zinc-500">—</span>;
  }
}, {
  filterFn: (row, columnId, filterValue) => {
    const activated = row.getValue(columnId) ? true : false;
    return activated === filterValue;
  },
  meta: {
    className: "w-[40%]"
  },
  accessorKey: "activated_by_user_id",
  header: () => <div className="">Activation Status</div>,
  cell: ({
    row
  }) => {
    const activated = row.getValue("activated_by_user_id") ? true : false;
    return <Popover modal>
          <PopoverTrigger asChild>
            <button onClick={e => e.stopPropagation()} className="inline-flex items-center rounded-sm px-2 py-2 hover:bg-black/5 focus:outline-none data-[state=open]:bg-black/5 data-[state=open]:ring-2 data-[state=open]:ring-primary-color data-[state=open]:ring-opacity-75 dark:hover:bg-white/10 data-[state=open]:dark:bg-white/10">
              <div className={`inline-flex flex-row items-center gap-2 rounded-full px-2 py-0.5 ${activated ? "bg-emerald-200 text-emerald-900" : "bg-sky-200 text-sky-900"}`}>
                {activated ? <HiCheckCircle className="h-4 w-4" /> : <HiInformationCircle className="h-4 w-4" />}
                <span className="text-xs">{activated ? "Activated" : "Unactivated"}</span>
              </div>
              <HiChevronDown className="ml-1 h-4 w-4 transition duration-150 ease-in-out" aria-hidden="true" />
            </button>
          </PopoverTrigger>
          <PopoverContent onClick={e => e.stopPropagation()} className="w-80 divide-y divide-zinc-300 overflow-hidden rounded-lg bg-zinc-50 p-0 shadow-lg dark:divide-zinc-500 dark:bg-zinc-700">
            <LicenseUsageStatus license={row.original} />
          </PopoverContent>
        </Popover>;
  }
}];
