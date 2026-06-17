"use client";

import * as React from "react";
import { HiCheck, HiChevronUpDown } from "react-icons/hi2";
import { Button } from "@/components/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
export interface ComboboxItem {
  value: string;
  label: string;
  key: string;
}
export type ComboboxProps = {
  items: ComboboxItem[];
  onValueChanged: (v: ComboboxItem | undefined) => void;
  placeholder?: string;
  empty?: string;
};
export function Combobox({
  items,
  onValueChanged,
  placeholder,
  empty
}: ComboboxProps) {
  const [open, setOpen] = React.useState(false);
  const [value, setValue] = React.useState("");
  function getItemByValue(value: string) {
    return items.find(i => i.value === value);
  }
  function onSelect(currentValue: string) {
    let item;
    if (currentValue === value) {
      setValue("");
      item = undefined;
    } else {
      setValue(currentValue);
      item = getItemByValue(currentValue);
    }
    onValueChanged(item);
    setOpen(false);
  }
  return <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="outline" role="combobox" aria-expanded={open} className="w-[220px] justify-between dark:border-zinc-700 dark:bg-zinc-950 dark:hover:bg-zinc-900 ">
          {value ? items.find(i => i.value === value)?.label : "Select user..."}
          <HiChevronUpDown className="opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[220px] p-0">
        <Command filter={(value, search) => {
        if (value.toLowerCase().includes(search.toLowerCase())) return 1;
        return 0;
      }}>
          <CommandInput placeholder={placeholder ? placeholder : "Search item..."} className="h-9" />
          <CommandList>
            <CommandEmpty>{empty ? empty : "No item found."}</CommandEmpty>
            <CommandGroup>
              {items.map(i => <CommandItem key={i.key} value={i.value} onSelect={onSelect}>
                  {i.label}
                  <HiCheck className={cn("ml-auto", value === i.value ? "opacity-100" : "opacity-0")} />
                </CommandItem>)}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>;
}