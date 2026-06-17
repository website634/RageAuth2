import { ColumnDef } from "@tanstack/react-table";
import { createVisibilityColumn } from "../components/visibility-column";
import { VariableVisibilityStatus } from "./components/variable-visibility-status";
import type { Variable } from "./types";
export const columns: ColumnDef<Variable>[] = [{
  accessorKey: "name",
  header: "Name",
  meta: {
    className: "w-[4.3rem]"
  },
  cell: ({
    row
  }) => {
    const name: string = row.getValue("name");
    return <span className="break-all font-mono font-semibold hover:underline">{name}</span>;
  }
}, {
  accessorKey: "value",
  header: "Value",
  meta: {
    className: "w-[10rem]"
  },
  cell: ({
    row
  }) => {
    const value: string = row.getValue("value");
    return <span className="break-all font-mono">{value}</span>;
  }
}, createVisibilityColumn<Variable>({
  className: "w-[10rem]",
  popoverContent: variable => <VariableVisibilityStatus variable={variable} />
})];