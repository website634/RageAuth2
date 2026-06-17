import { ChevronLeftIcon, ChevronRightIcon, DoubleArrowLeftIcon, DoubleArrowRightIcon } from "@radix-ui/react-icons";
import { Table } from "@tanstack/react-table";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
interface DataTablePaginationProps<TData> {
  table: Table<TData>;
}
export function DataTablePagination<TData>({
  table
}: DataTablePaginationProps<TData>) {
  return <div className="flex flex-col items-center justify-center space-x-4 space-y-2 min-[490px]:flex-row min-[490px]:justify-between">
      <div className="lg:w-[180px]"></div>
      <div className="flex items-center space-x-4">
        <div className="flex items-center justify-center text-sm font-medium">
          Page {table.getState().pagination.pageIndex + 1} of {table.getPageCount()}
        </div>
        <div className="flex items-center space-x-2">
          <Button variant="outline" className="hidden h-8 w-8 border-zinc-300 bg-black/5 p-0 hover:bg-black/10 dark:border-zinc-600 dark:bg-zinc-800 dark:hover:bg-white/10 lg:flex" onClick={() => table.setPageIndex(0)} disabled={!table.getCanPreviousPage()}>
            <span className="sr-only">Go to first page</span>
            <DoubleArrowLeftIcon className="h-4 w-4" />
          </Button>
          <Button variant="outline" className="h-8 w-8 border-zinc-300 bg-black/5 p-0 hover:bg-black/10 dark:border-zinc-600 dark:bg-zinc-800 dark:hover:bg-white/10" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
            <span className="sr-only">Go to previous page</span>
            <ChevronLeftIcon className="h-4 w-4" />
          </Button>
          <Button variant="outline" className="h-8 w-8 border-zinc-300 bg-black/5 p-0 hover:bg-black/10 dark:border-zinc-600 dark:bg-zinc-800 dark:hover:bg-white/10" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
            <span className="sr-only">Go to next page</span>
            <ChevronRightIcon className="h-4 w-4" />
          </Button>
          <Button variant="outline" className="hidden h-8 w-8 border-zinc-300 bg-black/5 p-0 hover:bg-black/10 dark:border-zinc-600 dark:bg-zinc-800 dark:hover:bg-white/10 lg:flex" onClick={() => table.setPageIndex(table.getPageCount() - 1)} disabled={!table.getCanNextPage()}>
            <span className="sr-only">Go to last page</span>
            <DoubleArrowRightIcon className="h-4 w-4" />
          </Button>
        </div>
      </div>
      <div className="flex w-[180px] items-center">
        <div className="flex items-center space-x-2">
          <p className="text-sm font-medium">Rows per page</p>
          <Select value={`${table.getState().pagination.pageSize}`} onValueChange={value => {
          table.setPageSize(Number(value));
        }}>
            <SelectTrigger className="h-8 w-[70px] border-zinc-300 bg-black/5 hover:bg-black/10 dark:border-zinc-600 dark:bg-zinc-800 dark:hover:bg-white/10">
              <SelectValue placeholder={table.getState().pagination.pageSize} />
            </SelectTrigger>
            <SelectContent side="top">
              {[10, 20, 30, 40, 50].map(pageSize => <SelectItem key={pageSize} value={`${pageSize}`}>
                  {pageSize}
                </SelectItem>)}
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>;
}