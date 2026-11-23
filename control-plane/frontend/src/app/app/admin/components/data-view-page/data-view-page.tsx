import { ChevronDownIcon } from "@radix-ui/react-icons";
import { ColumnDef, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, useReactTable } from "@tanstack/react-table";
import Link from "next/link";
import React, { useCallback, useEffect, useState } from "react";
import { Card, CardSection } from "@/app/app/admin/components/card";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { DOCS_URL } from "@/constants";
import { components } from "@/lib/api/openapi";
import { fetchTasks } from "./actions";
import { DataTable, getSelectionColumn } from "./components/data-table/data-table";
import { DataTableSkeleton } from "./components/data-table/data-table-skeleton";
import { ImageCTASection } from "./components/image-cta-section";
import { TableDataProvider } from "./contexts/table-data-context";
import { useTableState } from "./contexts/table-state-context";
type Task = components["schemas"]["Task"];
type NewItemAction = {
  type: "single";
  href: string;
  text: string;
} | {
  type: "dropdown";
  text: string;
  items: Array<{
    href: string;
    text: string;
  }>;
};
type DataTableConfig<T> = {
  columns: ColumnDef<T>[];
  tabs: {
    filterColumn: string;
    tabs: Array<{
      key: string;
      label: string;
      filterValue: any;
    }>;
  };
  searchFilter: {
    inputPlaceholder: string;
    column: string;
  };
  filters: React.ReactNode;
  onRowClick?: (item: T) => void;
  enableRowSelection?: boolean;
  bulkActions?: (table: any, selectedItems: T[]) => React.ReactNode;
};
type DataViewPageProps<T> = {
  title: string;
  fetchData: () => Promise<T[] | null>;
  tableConfig: DataTableConfig<T>;
  learnMoreLink: {
    href: string;
    text: string;
  };
  newItemButton?: NewItemAction;
  noDataSection: {
    imageSrc: string;
    imageAlt: string;
    title: string;
    description: string;
  };
  renderTasks?: (tasks: Task[]) => React.ReactNode[];
  taskTypes?: string[];
};
export function DataViewPage<T>({
  title,
  fetchData,
  tableConfig,
  learnMoreLink,
  newItemButton,
  noDataSection,
  renderTasks,
  taskTypes
}: DataViewPageProps<T>) {
  const application = useApplication();
  const {
    setTable,
    columnFilters,
    setColumnFilters,
    pagination,
    setPagination,
    rowSelection,
    setRowSelection
  } = useTableState<T>();
  const [data, setData] = useState<T[] | null>(null);
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [isLoadingTasks, setIsLoadingTasks] = useState(false);
  const refreshData = useCallback(async () => {
    const res = await fetchData();
    setData(res);
  }, [fetchData]);
  const refreshTasks = useCallback(async () => {
    if (!taskTypes || taskTypes.length === 0) {
      setTasks(null);
      return;
    }
    setIsLoadingTasks(true);
    try {
      const res = await fetchTasks(application.id, taskTypes);
      setTasks(res.data || null);
    } finally {
      setIsLoadingTasks(false);
    }
  }, [application.id, taskTypes]);
  useEffect(() => {
    refreshData();
  }, [refreshData]);
  useEffect(() => {
    refreshTasks();
  }, [refreshTasks]);
  useEffect(() => {
    if (!tasks || !renderTasks) return;
    const renderedTaskElements = renderTasks(tasks);
    if (!renderedTaskElements || renderedTaskElements.length === 0) return;
    const activeTasks = tasks.filter(task => task.status === "PENDING" || task.status === "RUNNING");
    const hasActiveRenderedTasks = activeTasks.length > 0 && renderTasks(activeTasks).length > 0;
    if (!hasActiveRenderedTasks) return;
    const pollingInterval = setInterval(() => {
      refreshTasks();
    }, 3000);
    return () => clearInterval(pollingInterval);
  }, [refreshTasks, renderTasks, tasks]);
  const columnsWithSelection = tableConfig.enableRowSelection ? [getSelectionColumn<T>(), ...tableConfig.columns] : tableConfig.columns;
  const table = useReactTable({
    data: data || [],
    columns: columnsWithSelection,
    state: {
      columnFilters,
      pagination,
      rowSelection
    },
    onColumnFiltersChange: updaterOrValue => {
      const newFilters = typeof updaterOrValue === "function" ? updaterOrValue(columnFilters) : updaterOrValue;
      setColumnFilters(newFilters);
    },
    onPaginationChange: updaterOrValue => {
      const newPagination = typeof updaterOrValue === "function" ? updaterOrValue(pagination) : updaterOrValue;
      setPagination(newPagination);
    },
    onRowSelectionChange: updaterOrValue => {
      const newSelection = typeof updaterOrValue === "function" ? updaterOrValue(rowSelection) : updaterOrValue;
      setRowSelection(newSelection);
    },
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    enableRowSelection: tableConfig.enableRowSelection
  });
  useEffect(() => {
    setTable(table);
  }, [table, setTable]);
  let content;
  if (data === null) {
    content = <DataTableSkeleton />;
  } else if (data.length === 0 && newItemButton) {
    const firstAction = newItemButton.type === "single" ? {
      href: newItemButton.href,
      text: newItemButton.text
    } : newItemButton.items[0];
    content = <Card>
        <CardSection>
          <ImageCTASection imageSrc={noDataSection.imageSrc} imageAlt={noDataSection.imageAlt} title={noDataSection.title} description={noDataSection.description} button={{
          href: firstAction.href,
          text: firstAction.text
        }} />
        </CardSection>
      </Card>;
  } else {
    content = <DataTable table={table} tabs={tableConfig.tabs} searchFilter={tableConfig.searchFilter} filters={tableConfig.filters} onRowClick={tableConfig.onRowClick ? rowId => {
      const item = table.getRow(rowId).original;
      tableConfig.onRowClick!(item);
    } : undefined} enableRowSelection={tableConfig.enableRowSelection} bulkActions={tableConfig.bulkActions ? (() => {
      const selectedItems = Object.keys(table.getState().rowSelection).map(rowId => table.getRow(rowId).original);
      return tableConfig.bulkActions!(table, selectedItems);
    })() : undefined} />;
  }
  const renderNewItemButton = () => {
    if (!newItemButton) {
      return null;
    }
    if (newItemButton.type === "single") {
      return <Link href={newItemButton.href}>
          <Button variant="primary">{newItemButton.text}</Button>
        </Link>;
    }
    const [firstItem, ...remainingItems] = newItemButton.items;
    return <div className="flex items-center">
        <Link href={firstItem.href}>
          <Button variant="primary" className="rounded-r-none">
            {firstItem.text}
          </Button>
        </Link>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="primary" className="rounded-l-none border-l-0 px-2 focus-visible:ring-0">
              <ChevronDownIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" side="bottom">
            {remainingItems.map(item => <DropdownMenuItem key={item.href} asChild className="h-6">
                <Link href={item.href}>{item.text}</Link>
              </DropdownMenuItem>)}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>;
  };
  return <TableDataProvider<T> data={data} refreshData={refreshData} isLoading={data === null} tasks={tasks} refreshTasks={refreshTasks} isLoadingTasks={isLoadingTasks}>
      <div className="mb-5">
        <div className="mx-4 my-6 flex items-center justify-between md:mx-6">
          <h1 className="text-xl font-bold">{title}</h1>
          {data !== null && data.length > 0 && renderNewItemButton()}
        </div>

        {}
        {renderTasks && tasks && tasks.length > 0 && <div className="mb-4 min-[490px]:mx-4 md:mx-6">{renderTasks(tasks)}</div>}

        <div className="min-[490px]:mx-4 md:mx-6">{content}</div>
        {learnMoreLink && <div className="my-8">
            <div className="flex justify-center">
              <p className="text-center text-sm">
                Learn more about&nbsp;
                <Link href={`${DOCS_URL}${learnMoreLink.href}`} className="cursor-pointer text-primary-color underline hover:no-underline">
                  {learnMoreLink.text}
                </Link>
              </p>
            </div>
          </div>}
      </div>
    </TableDataProvider>;
}
export { useTableState } from "./contexts/table-state-context";
export { useTableData, TableDataProvider } from "./contexts/table-data-context";
