"use client";

import { InfoCircledIcon } from "@radix-ui/react-icons";
import { parseISO } from "date-fns";
import { formatInTimeZone } from "date-fns-tz";
import { ReactNode } from "react";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { Alert, AlertCloseButton, AlertDescription } from "@/components/ui/alert";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { components } from "@/lib/api/openapi";
import { dismissTask } from "../actions";
import { useTableData } from "../contexts/table-data-context";
type Task = components["schemas"]["Task"];
interface TaskAlertProps {
  task: Task;
  description: string;
  actions: ReactNode;
}
const getVariantFromTaskStatus = (status: Task["status"]) => {
  switch (status) {
    case "RUNNING":
      return "ghost";
    case "COMPLETED":
      return "success";
    case "FAILED":
      return "destructive";
    case "PENDING":
      return "ghost";
    default:
      return "default";
  }
};
const formatDate = (dateString: string | null, dateFormat: string, timeFormat: string, timeZone: string) => {
  if (!dateString) return "N/A";
  try {
    const date = parseISO(dateString);
    const combinedFormat = `${dateFormat} ${timeFormat}`;
    return formatInTimeZone(date, timeZone, combinedFormat);
  } catch (error) {
    return "Invalid date";
  }
};
export function TaskAlert({
  task,
  description,
  actions
}: TaskAlertProps) {
  const {
    refreshTasks
  } = useTableData();
  const {
    dateFormat,
    timeFormat,
    timeZone
  } = useAdminSettings();
  const handleDismiss = async () => {
    try {
      await dismissTask(task.id);
      await refreshTasks();
    } catch (error) {
      console.error("Failed to dismiss task:", error);
    }
  };
  return <Alert variant={getVariantFromTaskStatus(task.status)} className="mb-4">
      <div className="flex items-center justify-between pr-8">
        <div className="flex items-center gap-2">
          <AlertDescription>{description}</AlertDescription>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <InfoCircledIcon className="h-4 w-4 cursor-help text-gray-500" />
              </TooltipTrigger>
              <TooltipContent>
                <div className="space-y-1 text-sm">
                  <div>
                    <strong>Status:</strong> {task.status}
                  </div>
                  <div>
                    <strong>Created:</strong>{" "}
                    {formatDate(task.created_at, dateFormat, timeFormat, timeZone)}
                  </div>
                  <div>
                    <strong>Started:</strong>{" "}
                    {formatDate(task.started_at, dateFormat, timeFormat, timeZone)}
                  </div>
                  <div>
                    <strong>Finished:</strong>{" "}
                    {formatDate(task.finished_at, dateFormat, timeFormat, timeZone)}
                  </div>
                </div>
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>
        <div className="flex items-center gap-2">{actions}</div>
      </div>
      <AlertCloseButton onClick={handleDismiss} />
    </Alert>;
}