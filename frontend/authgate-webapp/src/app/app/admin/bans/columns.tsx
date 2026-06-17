import { ColumnDef } from "@tanstack/react-table";
import { format } from "date-fns";
import { HiCheck, HiComputerDesktop, HiGlobeAlt, HiKey, HiUser, HiXMark } from "react-icons/hi2";
import type { AdminSettingsContextType } from "@/app/app/providers/customer-settings-provider/provider";
import { createEnumFilterCompatibleColumn } from "../components/data-view-page";
import type { CompactBan } from "./types";
export const createColumns = (settings: AdminSettingsContextType): ColumnDef<CompactBan>[] => {
  return [createEnumFilterCompatibleColumn<CompactBan>({
    accessorKey: "type",
    header: "Type",
    meta: {
      className: "w-[15%]"
    },
    cell: ({
      row
    }) => {
      const type: string = row.getValue("type");
      const typeConfig: Record<string, {
        label: string;
        icon: React.ReactNode;
      }> = {
        user: {
          label: "User",
          icon: <HiUser className="h-4 w-4 text-zinc-500 dark:text-zinc-400" />
        },
        ip_address: {
          label: "IP Address",
          icon: <HiGlobeAlt className="h-4 w-4 text-zinc-500 dark:text-zinc-400" />
        },
        hardware_id: {
          label: "Hardware ID",
          icon: <HiComputerDesktop className="h-4 w-4 text-zinc-500 dark:text-zinc-400" />
        },
        license: {
          label: "License",
          icon: <HiKey className="h-4 w-4 text-zinc-500 dark:text-zinc-400" />
        }
      };
      const config = typeConfig[type] || {
        label: type,
        icon: null
      };
      return <div className="flex items-center gap-2">
            {config.icon}
            <span className="font-medium">{config.label}</span>
          </div>;
    }
  }), {
    accessorKey: "identifier",
    header: "Identifier",
    meta: {
      className: "w-[45%]"
    },
    cell: ({
      row
    }) => {
      const type: string = row.getValue("type");
      const ban = row.original;
      let displayValue = ban.identifier;
      if (type === "user" && ban.username) {
        displayValue = ban.username;
      } else if (type === "license" && ban.license_code) {
        displayValue = ban.license_code;
      }
      const maxLength = 50;
      const truncatedValue = displayValue.length > maxLength ? `${displayValue.substring(0, maxLength)}...` : displayValue;
      return <span className="break-all font-semibold hover:underline" title={displayValue}>
            {truncatedValue}
          </span>;
    }
  }, createEnumFilterCompatibleColumn<CompactBan>({
    accessorKey: "is_active",
    header: "Status",
    meta: {
      className: "w-[15%]"
    },
    cell: ({
      row
    }) => {
      const isActive: boolean = row.getValue("is_active");
      return <div className="flex items-center gap-1">
            {isActive ? <HiXMark className="h-5 w-5 text-rose-400" /> : <HiCheck className="h-5 w-5 text-green-400" />}
            <span className={isActive ? "text-rose-400" : "text-green-400"}>
              {isActive ? "Banned" : "Unbanned"}
            </span>
          </div>;
    }
  }), {
    accessorKey: "decision_count",
    header: "# Decisions",
    meta: {
      className: "w-[12%]"
    },
    cell: ({
      row
    }) => {
      const decisionCount: number = row.getValue("decision_count");
      return <span>{decisionCount}</span>;
    }
  }, {
    accessorKey: "latest_decision_at",
    header: "Latest Decision",
    meta: {
      className: "w-[13%]"
    },
    cell: ({
      row
    }) => {
      const latestDecisionAt: string = row.getValue("latest_decision_at");
      const date = new Date(latestDecisionAt);
      return <span className="text-sm text-zinc-600 dark:text-zinc-400">
            {format(date, `${settings.dateFormat} ${settings.timeFormat}`)}
          </span>;
    }
  }];
};