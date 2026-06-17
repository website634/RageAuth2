import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useTableState } from "../../../contexts/table-state-context";
import { FilterPopover } from "./filter";
interface BooleanFilterProps {
  column: string;
  label: string;
  switchLabel: string;
  onLabel?: string;
  offLabel?: string;
}
function getTriggerButtonText(filterValue: boolean | undefined, label: string, switchLabel: string, onLabel?: string, offLabel?: string): string {
  if (filterValue === undefined) return label;
  if (filterValue === true) return onLabel || `${label} is ${switchLabel}`;
  if (filterValue === false) return offLabel || `${label} is not ${switchLabel}`;
  return label;
}
export function BooleanFilter({
  column,
  label,
  switchLabel,
  onLabel,
  offLabel
}: BooleanFilterProps) {
  const {
    columnFilters,
    setColumnFilter
  } = useTableState();
  const filterValue = columnFilters.find(filter => filter.id === column)?.value as boolean | undefined;
  const triggerButtonText = getTriggerButtonText(filterValue, label, switchLabel, onLabel, offLabel);
  return <FilterPopover<boolean> filterValue={filterValue} setFilterValue={value => setColumnFilter(column, value)} triggerButtonText={triggerButtonText} content={<>
          <div className="flex items-center space-x-2">
            <Label htmlFor="boolean-filter">{switchLabel}</Label>
            <Switch id="boolean-filter" checked={filterValue} onCheckedChange={v => setColumnFilter(column, v)} />
          </div>
        </>} />;
}