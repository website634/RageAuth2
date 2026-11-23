import { DialogDescription } from "@radix-ui/react-dialog";
import { useState } from "react";
import { FieldValues, UseFormReturn } from "react-hook-form";
import { toast } from "sonner";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useAltFormState } from "@/lib/use-alt-form-state";
import { useTableData } from "../contexts/table-data-context";
import { useTableState } from "../contexts/table-state-context";
export function BulkAction<T extends FieldValues>({
  button,
  dialog,
  content,
  onConfirm,
  form,
  loading = false
}: {
  button: {
    label: string;
    variant?: "secondary" | "destructive-outline";
  };
  dialog: {
    title: string;
    description?: string;
    confirmButtonLabel?: string;
    showCancel: boolean;
  };
  content: React.ReactNode;
  onConfirm?: () => Promise<boolean>;
  form?: UseFormReturn<T>;
  loading?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const {
    isDirtyAlt,
    isValidAlt
  } = useAltFormState(form);
  const {
    refreshData
  } = useTableData();
  const {
    setRowSelection
  } = useTableState();
  const handleConfirm = async () => {
    if (onConfirm) {
      const success = await onConfirm();
      if (success) {
        setOpen(false);
        setRowSelection({});
        toast("Changes will take effect soon", {
          action: <button onClick={() => refreshData()} className="h-auto cursor-pointer border-none bg-transparent p-0 font-normal text-primary-color underline shadow-none hover:no-underline">
              Refresh data
            </button>
        });
        setTimeout(async () => {
          await refreshData();
        }, 2000);
      }
    }
  };
  return <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant={button.variant ?? "secondary"} className="h-7 px-3">
          {button.label}
        </Button>
      </DialogTrigger>
      <DialogContent className="gap-0 p-0">
        <DialogHeader className="border-b border-zinc-300 bg-zinc-100 p-4 dark:border-zinc-700 dark:bg-zinc-800 sm:rounded-t-md">
          <DialogTitle className="text-sm font-semibold">{dialog.title}</DialogTitle>
          {dialog.description && <DialogDescription className="text-sm text-zinc-500 dark:text-zinc-400">
              {dialog.description}
            </DialogDescription>}
        </DialogHeader>

        <div className="divide-y divide-zinc-300 dark:divide-zinc-700 dark:bg-zinc-900">
          {content}
        </div>

        <DialogFooter className="border-t border-zinc-300 p-4 dark:border-zinc-700">
          {dialog.showCancel && <DialogClose asChild>
              <Button type="button" variant="secondary">
                Cancel
              </Button>
            </DialogClose>}
          <Button type="submit" variant="primary" onClick={handleConfirm} disabled={!isDirtyAlt || !isValidAlt || loading}>
            {loading && <Spinner size="xs" className="mr-2" />}
            {dialog.confirmButtonLabel || "Confirm"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>;
}