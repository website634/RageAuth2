"use client";

import { ColumnDef } from "@tanstack/react-table";
import { useEffect, useState } from "react";
import { HiCheck } from "react-icons/hi2";
import { Spinner } from "@/components/spinner";
import { Label } from "@/components/ui/label";
import { useTableState } from "../../../contexts/table-state-context";
import { FilterPopover } from "./filter";
interface EnumFilterProps {
  column: string;
  label: string;
  placeholder?: string;
  fetchEnumValues: () => Promise<string[]>;
  multiSelect?: boolean;
}
function formatEnumValue(enumValue: string): string {
  return enumValue.toLowerCase().split("_").map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(" ");
}
function getTriggerButtonText(filterValue: string[] | string | undefined, label: string, placeholder?: string, multiSelect: boolean = false): string {
  if (multiSelect) {
    if (Array.isArray(filterValue) && filterValue.length > 0) {
      if (filterValue.length === 1) {
        return `${label}: ${formatEnumValue(filterValue[0])}`;
      }
      return `${label}: ${filterValue.length} selected`;
    }
  } else {
    if (typeof filterValue === "string") {
      return `${label}: ${formatEnumValue(filterValue)}`;
    }
  }
  return placeholder || label;
}
export function EnumFilter({
  column,
  label,
  placeholder,
  fetchEnumValues,
  multiSelect = false
}: EnumFilterProps) {
  const {
    columnFilters,
    setColumnFilter
  } = useTableState();
  const [enumValues, setEnumValues] = useState<string[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const filterValue = columnFilters.find(filter => filter.id === column)?.value as string[] | string | undefined;
  const triggerButtonText = getTriggerButtonText(filterValue, label, placeholder, multiSelect);
  useEffect(() => {
    setIsLoading(true);
    fetchEnumValues().then(setEnumValues).catch(setError).finally(() => setIsLoading(false));
  }, [fetchEnumValues]);
  const handleValueSelect = (value: string) => {
    if (multiSelect) {
      const currentValues = Array.isArray(filterValue) ? filterValue : [];
      const newValues = currentValues.includes(value) ? currentValues.filter(v => v !== value) : [...currentValues, value];
      setColumnFilter(column, newValues.length > 0 ? newValues : undefined);
    } else {
      setColumnFilter(column, value === filterValue ? undefined : value);
    }
  };
  const isValueSelected = (value: string): boolean => {
    if (multiSelect) {
      return Array.isArray(filterValue) && filterValue.includes(value);
    }
    return filterValue === value;
  };
  return <FilterPopover<string[] | string> filterValue={filterValue} setFilterValue={value => setColumnFilter(column, value)} triggerButtonText={triggerButtonText} content={<div className="w-48">
          <Label className="text-sm font-medium">{label}</Label>
          <div className="mt-2 max-h-48 overflow-y-auto">
            {isLoading ? <div className="flex items-center justify-center py-4">
                <Spinner size="sm" />
                <span className="ml-2 text-sm text-neutral-600 dark:text-neutral-400">
                  Loading options...
                </span>
              </div> : error ? <div className="py-4 text-center">
                <span className="text-sm text-red-600 dark:text-red-400">Error: {error}</span>
              </div> : enumValues.length === 0 ? <div className="py-4 text-center">
                <span className="text-sm text-neutral-600 dark:text-neutral-400">
                  No options available
                </span>
              </div> : <div className="space-y-1">
                {enumValues.map(value => <div key={value} className="flex cursor-pointer items-center justify-between rounded-md px-2 py-1.5 text-sm hover:bg-zinc-100 dark:hover:bg-zinc-600" onClick={() => handleValueSelect(value)}>
                    <span className="text-neutral-700 dark:text-neutral-300">
                      {formatEnumValue(value)}
                    </span>
                    {isValueSelected(value) && <HiCheck className="h-4 w-4 text-primary-color" />}
                  </div>)}
              </div>}
          </div>
        </div>} />;
}
export function createEnumFilterCompatibleColumn<T>(columnDef: ColumnDef<T>): ColumnDef<T> {
  return {
    ...columnDef,
    filterFn: (row, columnId, filterValue) => {
      if (Array.isArray(filterValue)) {
        return filterValue.includes(row.getValue(columnId));
      }
      return row.getValue(columnId) === filterValue;
    }
  };
}