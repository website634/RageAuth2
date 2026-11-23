"use client";

import { ColumnFiltersState, PaginationState, RowSelectionState, Table } from "@tanstack/react-table";
import { ReactNode, createContext, useContext, useState } from "react";
type TableStateContextType<T> = {
  table: Table<T> | null;
  setTable: (table: Table<T>) => void;
  isFilterView: boolean;
  setIsFilterView: (value: boolean) => void;
  columnFilters: ColumnFiltersState;
  setColumnFilters: (filters: ColumnFiltersState) => void;
  setColumnFilter: (columnId: string, value: any) => void;
  pagination: PaginationState;
  setPagination: (pagination: PaginationState) => void;
  rowSelection: RowSelectionState;
  setRowSelection: (selection: RowSelectionState) => void;
};
const TableStateContext = createContext<TableStateContextType<any> | undefined>(undefined);
export function useTableState<T>(): TableStateContextType<T> {
  const context = useContext(TableStateContext);
  if (!context) {
    throw new Error("useTableState must be used within a TableStateProvider");
  }
  return context as TableStateContextType<T>;
}
type TableStateProviderProps = {
  children: ReactNode;
};
export function TableStateProvider<T>({
  children
}: TableStateProviderProps) {
  const [table, setTable] = useState<Table<T> | null>(null);
  const [isFilterView, setIsFilterView] = useState(false);
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([]);
  const [pagination, setPagination] = useState<PaginationState>({
    pageIndex: 0,
    pageSize: 10
  });
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const setColumnFilter = (columnId: string, value: any) => {
    setColumnFilters(value === undefined ? columnFilters.filter(filter => filter.id !== columnId) : columnFilters.filter(filter => filter.id !== columnId).concat({
      id: columnId,
      value
    }));
  };
  const value: TableStateContextType<T> = {
    table,
    setTable,
    isFilterView,
    setIsFilterView,
    columnFilters,
    setColumnFilters,
    setColumnFilter,
    pagination,
    setPagination,
    rowSelection,
    setRowSelection
  };
  return <TableStateContext.Provider value={value}>{children}</TableStateContext.Provider>;
}