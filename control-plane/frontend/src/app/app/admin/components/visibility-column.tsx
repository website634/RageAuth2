import { ColumnDef } from "@tanstack/react-table";
import { HiChevronDown } from "react-icons/hi2";
import { MdVisibility, MdVisibilityOff } from "react-icons/md";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { VisibilityPopoverContent, VisibilityPopoverDescriptionSection } from "./visibility-popover-content";
interface VisibilityColumnProps<T> {
  accessorKey?: string;
  className?: string;
  popoverContent?: (item: T, isPublic: boolean) => React.ReactNode;
}
export function createVisibilityColumn<T>({
  accessorKey = "is_public",
  className = "w-[10rem]",
  popoverContent
}: VisibilityColumnProps<T> = {}): ColumnDef<T> {
  return {
    filterFn: (row, columnId, filterValue) => {
      const isPublic = row.getValue(columnId) ? true : false;
      return isPublic === filterValue;
    },
    meta: {
      className
    },
    accessorKey,
    header: () => <div>Visibility</div>,
    cell: ({
      row
    }) => {
      const isPublic = row.getValue(accessorKey) ? true : false;
      return <Popover modal>
          <PopoverTrigger asChild>
            <button onClick={e => e.stopPropagation()} className="inline-flex items-center rounded-sm px-2 py-2 hover:bg-black/5 focus:outline-none data-[state=open]:bg-black/5 data-[state=open]:ring-2 data-[state=open]:ring-primary-color data-[state=open]:ring-opacity-75 dark:hover:bg-white/10 data-[state=open]:dark:bg-white/10">
              <div className={`inline-flex flex-row items-center gap-2 rounded-md px-2 py-0.5 ${isPublic ? "bg-sky-200 text-sky-900" : "bg-emerald-200 text-emerald-900"}`}>
                {isPublic ? <MdVisibility className="h-4 w-4" /> : <MdVisibilityOff className="h-4 w-4" />}
                <span className="text-xs">{isPublic ? "Public" : "Private"}</span>
              </div>
              <HiChevronDown className="ml-1 h-4 w-4 transition duration-150 ease-in-out" aria-hidden="true" />
            </button>
          </PopoverTrigger>
          <PopoverContent onClick={e => e.stopPropagation()} className="w-80 divide-y divide-zinc-300 overflow-hidden rounded-lg bg-zinc-50 p-0 shadow-lg dark:divide-zinc-500 dark:bg-zinc-700">
            {popoverContent ? popoverContent(row.original, isPublic) : <VisibilityPopoverContent>
                <VisibilityPopoverDescriptionSection title="Visibility" description={isPublic ? "This item is publicly accessible and can be accessed by anyone." : "This item is private and requires authentication to access."} />
              </VisibilityPopoverContent>}
          </PopoverContent>
        </Popover>;
    }
  };
}