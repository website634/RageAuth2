"use client";

import { ColumnDef, Table as TTable, flexRender } from "@tanstack/react-table";
import { HiAdjustmentsVertical, HiMagnifyingGlass } from "react-icons/hi2";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useTableState } from "../../contexts/table-state-context";
import { DataTablePagination } from "./data-table-pagination";
interface Tabs<TTabFilterValue> {
  filterColumn: string;
  tabs: {
    key: string;
    label: string;
    filterValue: TTabFilterValue | undefined;
  }[];
}
interface DataTableProps<TData, TTabFilterValue> {
  table: TTable<TData>;
  tabs: Tabs<TTabFilterValue>;
  searchFilter: {
    inputPlaceholder: string;
    column: string;
  };
  filters: React.ReactNode;
  onRowClick?: (id: string) => void;
  enableRowSelection?: boolean;
  bulkActions?: React.ReactNode;
}
function SelectionHeader<TData>({
  table
}: {
  table: TTable<TData>;
}) {
  const {
    setRowSelection
  } = useTableState();
  const filteredRows = table.getFilteredRowModel().rows;
  const selectedFilteredRows = filteredRows.filter(row => row.getIsSelected());
  const isAllFilteredSelected = filteredRows.length > 0 && selectedFilteredRows.length === filteredRows.length;
  const isSomeFilteredSelected = selectedFilteredRows.length > 0 && selectedFilteredRows.length < filteredRows.length;
  return <div className="flex h-full items-center">
      <Checkbox className="checkbox-header opacity-20 transition-opacity duration-150 group-hover/table:opacity-100 group-data-[selection-mode]/table:opacity-100" checked={isAllFilteredSelected || isSomeFilteredSelected && "indeterminate"} onCheckedChange={value => {
      if (!!value) {
        const newSelection = {
          ...table.getState().rowSelection
        };
        filteredRows.forEach(row => {
          newSelection[row.id] = true;
        });
        setRowSelection(newSelection);
      } else {
        const newSelection = {
          ...table.getState().rowSelection
        };
        filteredRows.forEach(row => {
          delete newSelection[row.id];
        });
        setRowSelection(newSelection);
      }
    }} aria-label="Select all filtered rows" />
    </div>;
}
export function getSelectionColumn<TData>(): ColumnDef<TData> {
  return {
    id: "select",
    header: ({
      table
    }) => <SelectionHeader table={table} />,
    cell: ({
      row
    }) => <Checkbox className="checkbox-cell opacity-20 transition-opacity duration-150 group-hover/row:opacity-100 group-data-[selection-mode]/table:opacity-100" checked={row.getIsSelected()} onCheckedChange={value => row.toggleSelected(!!value)} aria-label="Select row" />,
    enableSorting: false,
    enableHiding: false,
    meta: {
      className: "w-[40px]"
    }
  };
}
export function DataTable<TData, TTabFilterValue>({
  table,
  tabs,
  searchFilter,
  filters,
  onRowClick,
  enableRowSelection = false,
  bulkActions
}: DataTableProps<TData, TTabFilterValue>) {
  const {
    isFilterView,
    setIsFilterView,
    columnFilters,
    setColumnFilters,
    setColumnFilter,
    setRowSelection
  } = useTableState();
  function resetAllFiltersButTabs() {
    const filteredFilters = columnFilters.filter(filter => filter.id === tabs.filterColumn);
    setColumnFilters(filteredFilters);
  }
  const selectedRowsCount = Object.keys(table.getState().rowSelection).length;
  const totalRowsCount = table.getCoreRowModel().rows.length;
  const filteredRowsCount = table.getFilteredRowModel().rows.length;
  const selectedFilteredRows = table.getFilteredRowModel().rows.filter(row => row.getIsSelected());
  const selectedFilteredRowsCount = selectedFilteredRows.length;
  const isSelectionMode = selectedRowsCount > 0;
  const hasActiveFilters = columnFilters.length > 0;
  const shouldShowSelectAll = enableRowSelection && selectedFilteredRowsCount > 0 && (hasActiveFilters ? selectedFilteredRowsCount < filteredRowsCount : selectedRowsCount < totalRowsCount);
  return <div>
      <div className="w-full border-b border-t border-zinc-300 bg-zinc-50 shadow-lg dark:border-zinc-600 dark:bg-zinc-800 min-[490px]:rounded-t-md min-[490px]:border-x">
        <div className={`flex justify-between gap-2 ${!isFilterView && "divide-x divide-zinc-300 dark:divide-zinc-600"}`}>
          {isFilterView ? <div id="searchwrap" className="flex w-full overflow-auto p-2">
              <Input autoFocus type="text" className="h-7 w-full rounded-md border-none !bg-transparent px-3 py-1.5 text-sm leading-none shadow-none outline-none focus-visible:ring-2 focus-visible:ring-primary-color dark:focus-visible:ring-primary-color" placeholder={searchFilter.inputPlaceholder} value={columnFilters.find(filter => filter.id === searchFilter.column)?.value as string ?? ""} onChange={event => {
            const value = event.target.value;
            setColumnFilter(searchFilter.column, value === "" ? undefined : value);
          }} onKeyUp={e => {
            if (e.key === "Escape") {
              resetAllFiltersButTabs();
              setIsFilterView(false);
            }
          }} />
            </div> : <div id="tabswrap" className="flex w-full gap-2 overflow-auto px-2 py-2 min-[490px]:px-2">
              {tabs.tabs.map((t, index) => {
            return <div key={index} className={`flex cursor-pointer select-none items-center justify-center rounded-md px-3 py-1 text-xs font-bold ${columnFilters.find(filter => filter.id === tabs.filterColumn)?.value === t.filterValue ? "bg-primary-color/10 text-primary-color hover:text-primary-color-focus" : "text-neutral-600 hover:bg-black/10 hover:text-neutral-800 dark:text-neutral-400 dark:hover:bg-white/10 dark:hover:text-neutral-100"}`} onClick={() => setColumnFilter(tabs.filterColumn, t.filterValue)}>
                    {t.label}
                  </div>;
          })}
            </div>}
          <div id="actionwrap" className="flex px-4 py-2 min-[490px]:px-3">
            {isFilterView ? <div className="group flex cursor-pointer select-none items-center justify-center border border-transparent px-2" onClick={() => {
            resetAllFiltersButTabs();
            setIsFilterView(false);
          }}>
                <span className="h-5 text-xs font-bold text-primary-color group-hover:underline">
                  Cancel
                </span>
              </div> : <div className="flex h-7 cursor-pointer items-center gap-1 rounded-md border border-zinc-300 bg-black/5 px-2 py-1.5 shadow-lg hover:bg-black/10 dark:border-zinc-600 dark:hover:bg-white/10" onClick={() => setIsFilterView(true)}>
                <HiMagnifyingGlass className="h-5 w-5" />
                <HiAdjustmentsVertical className="h-5 w-5" />
              </div>}
          </div>
        </div>
      </div>
      {isFilterView && <div id="data-table-filters-container" className="w-full overflow-x-auto border-b border-zinc-300 bg-zinc-50 p-2 shadow-lg dark:border-zinc-600 dark:bg-zinc-800 min-[490px]:border-x">
          <div className="flex min-w-max flex-row flex-wrap gap-2">{filters}</div>
        </div>}

      {}
      {enableRowSelection && selectedRowsCount > 0 && <div className="flex items-center border-b border-zinc-300 bg-zinc-50 py-2 pl-2 pr-4 text-sm dark:border-zinc-600 dark:bg-zinc-800 min-[490px]:border-x">
          <div className="flex items-center gap-2">
            <span className="text-neutral-700 dark:text-neutral-300">
              {selectedRowsCount} of {totalRowsCount} record(s) selected
              {hasActiveFilters && filteredRowsCount !== totalRowsCount && <span className="text-neutral-500 dark:text-neutral-400">
                  {" "}
                  ({selectedFilteredRowsCount} filtered)
                </span>}
            </span>
            {shouldShowSelectAll && <>
                <span className="text-neutral-400 dark:text-neutral-500">•</span>
                <button onClick={() => {
            if (hasActiveFilters) {
              const newSelection = {
                ...table.getState().rowSelection
              };
              table.getFilteredRowModel().rows.forEach(row => {
                newSelection[row.id] = true;
              });
              setRowSelection(newSelection);
            } else {
              const allRowIds = table.getCoreRowModel().rows.reduce((acc, row) => {
                acc[row.id] = true;
                return acc;
              }, {} as Record<string, boolean>);
              setRowSelection(allRowIds);
            }
          }} className="cursor-pointer text-sm text-primary-color hover:underline">
                  Select all {hasActiveFilters ? filteredRowsCount : totalRowsCount}{" "}
                  {hasActiveFilters ? "filtered " : ""}records
                </button>
              </>}
            <span className="text-neutral-400 dark:text-neutral-500">•</span>
            <button onClick={() => setRowSelection({})} className="cursor-pointer text-sm text-primary-color hover:underline">
              Clear selection
            </button>
          </div>
        </div>}

      {}
      {enableRowSelection && selectedRowsCount > 0 && bulkActions && <div className="flex items-center gap-2 border-b border-zinc-300 bg-zinc-50 px-2 py-2 dark:border-zinc-600 dark:bg-zinc-800 min-[490px]:border-x">
          {bulkActions}
        </div>}

      <Table className={`group/table mb-4 w-max min-w-full table-fixed border-b border-zinc-300 bg-zinc-50 dark:border-zinc-600 dark:bg-zinc-800 min-[490px]:border-x ${isSelectionMode ? "data-[selection-mode]" : ""}`} {...isSelectionMode && {
      "data-selection-mode": "true"
    }}>
        <TableHeader>
          {table.getHeaderGroups().map(headerGroup => <TableRow key={headerGroup.id} className="border-zinc-300 bg-zinc-100 dark:border-zinc-600 dark:bg-zinc-700 hover:dark:bg-zinc-700">
              {headerGroup.headers.map(header => {
            return <TableHead key={header.id} className={`h-6 text-xs ${header.column.columnDef.meta?.className}`}>
                    {header.isPlaceholder ? null : flexRender(header.column.columnDef.header, header.getContext())}
                  </TableHead>;
          })}
            </TableRow>)}
        </TableHeader>
        <TableBody>
          {table.getRowModel().rows?.length ? table.getRowModel().rows.map(row => <>
                <TableRow key={row.id} data-state={row.getIsSelected() && "selected"} onClick={e => {
            if ((e.target as HTMLElement).closest('[role="checkbox"]')) {
              return;
            }
            onRowClick?.(row.id);
          }} className="group/row cursor-pointer border-zinc-300 hover:bg-zinc-100 dark:border-zinc-600 dark:hover:bg-zinc-600">
                  {row.getVisibleCells().map(cell => <TableCell key={cell.id} className="max-w-min">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </TableCell>)}
                </TableRow>
              </>) : <TableRow>
              <TableCell colSpan={table.getAllColumns().length} className="h-24 text-center">
                No results.
              </TableCell>
            </TableRow>}
        </TableBody>
      </Table>
      <DataTablePagination table={table} />
    </div>;
}