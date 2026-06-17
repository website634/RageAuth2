"use client";

import { ReactNode, createContext, useContext } from "react";
import { components } from "@/lib/api/openapi";
type Task = components["schemas"]["Task"];
type TableDataContextType<T> = {
  data: T[] | null;
  refreshData: () => Promise<void>;
  isLoading: boolean;
  tasks: Task[] | null;
  refreshTasks: () => Promise<void>;
  isLoadingTasks: boolean;
};
const TableDataContext = createContext<TableDataContextType<any> | undefined>(undefined);
export function useTableData<T>(): TableDataContextType<T> {
  const context = useContext(TableDataContext);
  if (!context) {
    throw new Error("useTableData must be used within a TableDataProvider");
  }
  return context as TableDataContextType<T>;
}
type TableDataProviderProps<T> = {
  children: ReactNode;
  data: T[] | null;
  refreshData: () => Promise<void>;
  isLoading: boolean;
  tasks: Task[] | null;
  refreshTasks: () => Promise<void>;
  isLoadingTasks: boolean;
};
export function TableDataProvider<T>({
  children,
  data,
  refreshData,
  isLoading,
  tasks,
  refreshTasks,
  isLoadingTasks
}: TableDataProviderProps<T>) {
  const value = {
    data,
    refreshData,
    isLoading,
    tasks,
    refreshTasks,
    isLoadingTasks
  };
  return <TableDataContext.Provider value={value}>{children}</TableDataContext.Provider>;
}