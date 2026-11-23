import { ColumnDef } from "@tanstack/react-table";
import { HiCheckCircle, HiChevronDown, HiKey, HiNoSymbol, HiSparkles, HiUser, HiXCircle } from "react-icons/hi2";
import { MinMaxFilter } from "@/app/app/admin/components/data-view-page";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { MembershipStatusPopover } from "./components/membership-status-popover";
import type { CompactUser } from "./types";
export const columns: ColumnDef<CompactUser>[] = [{
  accessorKey: "username",
  id: "credentials",
  header: "Credentials",
  meta: {
    className: "w-[45%]"
  },
  cell: ({
    row
  }) => {
    const credentialType: string = row.original.credential_type;
    const username: string = row.original.username;
    return <div>
          <div className="flex items-center gap-1">
            {credentialType === "username_password" ? <HiUser className="h-3 w-3 shrink-0 text-zinc-400" /> : <HiKey className="h-3 w-3 shrink-0 text-zinc-400" />}

            <span className="break-all font-semibold">{username}</span>
          </div>
          <div className="-mt-1">
            <span className="text-xs text-zinc-500">
              {credentialType === "username_password" ? "Username" : "License Code"}
            </span>
          </div>
        </div>;
  }
}, {
  accessorKey: "membership.is_active",
  id: "membership_is_active",
  header: "Membership Status",
  meta: {
    className: "w-[20%]"
  },
  cell: ({
    row
  }) => {
    const membership = row.original.membership;
    const isActive = membership.is_active;
    const isLifetime = membership.is_lifetime;
    const neverStarted = membership.adjustment_count === 0;
    let badgeClass = "";
    let Icon = HiXCircle;
    let label = "";
    if (neverStarted) {
      badgeClass = "bg-zinc-200 text-zinc-600 dark:bg-zinc-600/50 dark:text-zinc-300";
      Icon = HiXCircle;
      label = "Never started";
    } else if (isLifetime) {
      badgeClass = "bg-cyan-100 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-400";
      Icon = HiSparkles;
      label = "Lifetime";
    } else if (isActive) {
      badgeClass = "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-400";
      Icon = HiCheckCircle;
      label = "Active";
    } else {
      badgeClass = "bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-400";
      Icon = HiXCircle;
      label = "Expired";
    }
    return <Popover modal>
          <PopoverTrigger asChild>
            <button onClick={e => e.stopPropagation()} className="inline-flex items-center rounded-sm px-2 py-2 hover:bg-black/5 focus:outline-none data-[state=open]:bg-black/5 data-[state=open]:ring-2 data-[state=open]:ring-primary-color data-[state=open]:ring-opacity-75 dark:hover:bg-white/10 data-[state=open]:dark:bg-white/10">
              <div className={`inline-flex flex-row items-center gap-1.5 rounded-full px-2 py-0.5 ${badgeClass}`}>
                <Icon className="h-3.5 w-3.5" />
                <span className="text-xs">{label}</span>
              </div>
              <HiChevronDown className="ml-1 h-4 w-4 text-zinc-400 transition duration-150 ease-in-out" aria-hidden="true" />
            </button>
          </PopoverTrigger>
          <PopoverContent onClick={e => e.stopPropagation()} className="w-80 divide-y divide-zinc-300 overflow-hidden rounded-lg bg-zinc-50 p-0 shadow-lg dark:divide-zinc-500 dark:bg-zinc-700">
            <MembershipStatusPopover membership={membership} />
          </PopoverContent>
        </Popover>;
  }
}, {
  accessorKey: "is_banned",
  header: "Banned",
  meta: {
    className: "w-[20%]"
  },
  cell: ({
    row
  }) => {
    const isBanned: boolean = row.getValue("is_banned");
    if (isBanned) {
      return <div className="inline-flex items-center gap-1.5 rounded-full bg-red-100 px-2 py-0.5 text-red-700 dark:bg-red-500/20 dark:text-red-400">
            <HiNoSymbol className="h-3.5 w-3.5" />
            <span className="text-xs">Banned</span>
          </div>;
    }
    return <span className="px-2 text-xs text-zinc-500">—</span>;
  }
}, {
  accessorKey: "membership.adjustment_count",
  id: "membership_adjustment_count",
  header: "# Adjustments",
  meta: {
    className: "w-[15%]"
  },
  cell: ({
    row
  }) => {
    const adjustmentCount: number = row.getValue("membership_adjustment_count");
    return <span>{adjustmentCount}</span>;
  },
  filterFn: (row, columnId, filterValue: MinMaxFilter | undefined) => {
    const adjustmentCount = row.getValue<number>(columnId);
    let candidate = true;
    if (filterValue) {
      if (filterValue.min && adjustmentCount < filterValue.min) {
        candidate = false;
      }
      if (filterValue.max && adjustmentCount > filterValue.max) {
        candidate = false;
      }
    }
    return candidate;
  }
}];