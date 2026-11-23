import { useState } from "react";
import { HiChevronDown, HiXMark } from "react-icons/hi2";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
type FilterPopoverProps<T> = {
  filterValue: T | undefined;
  setFilterValue: (filterValue: T | undefined) => void;
  triggerButtonText: string;
  content: React.ReactNode;
};
export function FilterPopover<T>({
  filterValue,
  setFilterValue,
  triggerButtonText,
  content
}: FilterPopoverProps<T>) {
  const [isPopoverOpen, setIsPopoverOpen] = useState<boolean>(false);
  function handleClear() {
    if (filterValue !== undefined) {
      setFilterValue(undefined);
      setIsPopoverOpen(false);
    }
  }
  return <Popover modal open={isPopoverOpen} onOpenChange={setIsPopoverOpen}>
      <PopoverTrigger className={`inline-flex flex-row items-center gap-1 rounded-full border border-zinc-400 bg-zinc-200 px-2 py-0.5 hover:bg-black/5 focus:outline-none dark:bg-zinc-600 dark:hover:bg-white/10 ${filterValue !== undefined ? "border-solid" : "border-dashed"}`}>
        <span className="text-xs">{triggerButtonText}</span>
        {filterValue !== undefined ? <HiXMark className="h-4 w-4" aria-hidden="true" onClick={e => {
        e.preventDefault();
        handleClear();
      }} /> : <HiChevronDown className="h-4 w-4" aria-hidden="true" />}
      </PopoverTrigger>
      <PopoverContent align="start" className="w-42 rounded-lg bg-zinc-50 p-4 shadow-lg dark:bg-zinc-700">
        <div className="flex flex-col items-center gap-2">
          {content}
          <div>
            <span className={`${filterValue !== undefined ? "cursor-pointer text-sm text-primary-color hover:underline" : "cursor-default text-sm text-neutral-400"}`} onClick={filterValue !== undefined ? handleClear : undefined}>
              Clear
            </span>
          </div>
        </div>
      </PopoverContent>
    </Popover>;
}