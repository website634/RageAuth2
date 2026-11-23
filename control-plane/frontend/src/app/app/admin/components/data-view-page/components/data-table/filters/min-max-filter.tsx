import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useTableState } from "../../../contexts/table-state-context";
import { FilterPopover } from "./filter";
interface MinMaxFilterProps {
  column: string;
  label: string;
}
export type MinMaxFilter = {
  min?: number;
  max?: number;
};
function getTriggerButtonText(filterValue: MinMaxFilter | undefined, label: string): string {
  if (!filterValue) return label;
  const {
    min,
    max
  } = filterValue;
  if (min !== undefined && max !== undefined) return `${label}: ${min}-${max}`;
  if (min !== undefined) return `${label}: >=${min}`;
  if (max !== undefined) return `${label}: <=${max}`;
  return label;
}
function MinMaxInput({
  id,
  label,
  value,
  onChange
}: {
  id: string;
  label: string;
  value?: number;
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
}) {
  return <div className="flex items-center space-x-2">
      <Label htmlFor={id}>{label}</Label>
      <Input id={id} type="number" min="0" className="w-24" value={value ?? ""} onChange={onChange} />
    </div>;
}
export function MinMaxFilter({
  column,
  label
}: MinMaxFilterProps) {
  const {
    columnFilters,
    setColumnFilter
  } = useTableState();
  const filterValue = columnFilters.find(filter => filter.id === column)?.value as MinMaxFilter | undefined;
  const triggerButtonText = getTriggerButtonText(filterValue, label);
  function handleMinChange(e: React.ChangeEvent<HTMLInputElement>) {
    const newMin = e.target.value === "" ? undefined : Number(e.target.value);
    setColumnFilter(column, {
      min: newMin,
      max: filterValue?.max
    });
  }
  function handleMaxChange(e: React.ChangeEvent<HTMLInputElement>) {
    const newMax = e.target.value === "" ? undefined : Number(e.target.value);
    setColumnFilter(column, {
      max: newMax,
      min: filterValue?.min
    });
  }
  return <FilterPopover<MinMaxFilter> filterValue={filterValue} setFilterValue={value => setColumnFilter(column, value)} triggerButtonText={triggerButtonText} content={<>
          <MinMaxInput id="min-max-min-filter" label="Min" value={filterValue?.min} onChange={handleMinChange} />
          <MinMaxInput id="min-max-max-filter" label="Max" value={filterValue?.max} onChange={handleMaxChange} />
        </>} />;
}