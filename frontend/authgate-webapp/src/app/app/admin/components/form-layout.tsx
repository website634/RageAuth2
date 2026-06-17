import { DialogDescription } from "@radix-ui/react-dialog";
import Link from "next/link";
import { useState } from "react";
import { FieldValues, UseFormReturn } from "react-hook-form";
import { HiArrowLeft, HiChevronLeft, HiChevronRight } from "react-icons/hi2";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { Card, CardSection } from "./card";
export type CreateFormProps<T> = React.PropsWithChildren<React.HTMLAttributes<HTMLFormElement> & {
  onSuccess: (createdObject: T) => void;
}>;
export type UpdateFormProps<T> = React.PropsWithChildren<React.HTMLAttributes<HTMLFormElement> & {
  object: T;
  onSuccess: () => void;
  disabled?: boolean;
}>;
export function FormPageLayout({
  title,
  backUrl,
  children,
  actions
}: {
  title: string;
  backUrl: string;
  children: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return <div className="mx-auto max-w-5xl px-0 min-[490px]:px-4 md:px-6">
      <div className="flex items-center justify-between px-4 min-[490px]:px-0">
        <div id="header" className="flex w-full items-center justify-between gap-2 py-5">
          <div className="flex items-center gap-2">
            <Link href={backUrl}>
              <HiArrowLeft className="h-5 w-5" />
            </Link>
            <h1 className="shrink-0 text-xl font-bold">{title}</h1>
          </div>
          <div className="flex gap-2">{actions}</div>
          {}
        </div>
      </div>
      {children}
    </div>;
}
export function FormLayout({
  primaryCards,
  secondaryCards,
  actions
}: {
  primaryCards: React.ReactNode;
  secondaryCards: React.ReactNode;
  actions: React.ReactNode;
}) {
  return <div className="-ml-5 -mt-4 flex flex-wrap items-start justify-center">
      <div className="ml-5 mt-4 min-w-[51%] max-w-[calc(100%-1.25rem)] flex-shrink-[2] flex-grow-[2] basis-[30rem]">
        {primaryCards}
      </div>
      <div className="ml-5 mt-4 min-w-0 max-w-[calc(100%-1.25rem)] flex-shrink-[1] flex-grow-[1] basis-[15rem]">
        {secondaryCards}
      </div>
      <div className="ml-5 mt-4 min-w-[51%] max-w-[calc(100%-1.25rem)] flex-shrink-[2] flex-grow-[2] basis-[30rem]">
        <div className="mx-auto border-t border-zinc-300 px-5 py-5 dark:border-zinc-700 min-[490px]:px-0">
          <div className="flex flex-wrap items-center justify-end gap-2">{actions}</div>
        </div>
      </div>
    </div>;
}
export function FormCard({
  title,
  children
}: {
  title?: string;
  children: React.ReactNode;
}) {
  return <Card className="mt-4 first:mt-0">
      {title && <h2 className="px-5 pt-5 text-base font-semibold">{title}</h2>}
      <div className="divide-y divide-zinc-300 dark:divide-zinc-700">{children}</div>
    </Card>;
}
export const FormCardSection: React.FC<React.HTMLAttributes<HTMLDivElement> & {
  title?: string;
}> = ({
  title,
  children,
  ...props
}) => {
  return <CardSection {...props}>
      {title && <h3 className="mb-4 text-sm font-medium leading-none peer-disabled:cursor-not-allowed peer-disabled:opacity-70">
          {title}
        </h3>}
      {children}
    </CardSection>;
};
export function FormAction({
  open,
  button,
  dialog,
  content,
  onConfirm,
  onOpenChange
}: {
  open?: boolean;
  button: {
    label: string;
  };
  dialog?: {
    title: string;
    description?: string;
    confirmButtonLabel: string;
    showCancel: boolean;
  };
  content?: React.ReactNode;
  onConfirm?: () => void;
  onOpenChange?: (open: boolean) => void;
}) {
  if (!dialog) {
    return <Button variant="secondary" className="h-7 px-3" onClick={onConfirm}>
        {button.label}
      </Button>;
  }
  return <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>
        <Button variant="secondary" className="h-7 px-3">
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
          <Button type="submit" variant="primary" onClick={onConfirm}>
            {dialog.confirmButtonLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>;
}
export const FormActionSection: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  ...props
}) => {
  return <CardSection className={cn("p-4", props.className)}>{props.children} </CardSection>;
};
export const FormTable: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  className,
  ...props
}) => {
  return <div className={cn("overflow-hidden rounded-md border border-zinc-300 dark:border-zinc-700", "[&_table]:bg-white [&_table]:dark:bg-zinc-900", "[&_thead]:bg-zinc-50 [&_thead]:dark:bg-zinc-800", "[&_th]:text-zinc-700 [&_th]:dark:text-zinc-300", "[&_td]:text-zinc-900 [&_td]:dark:text-zinc-100", "[&_tr]:border-zinc-200 [&_tr]:dark:border-zinc-700", "[&_tr:hover]:bg-zinc-50 [&_tr:hover]:dark:bg-zinc-800/50", className)} {...props} />;
};
export const FormTableButton: React.FC<React.ComponentPropsWithoutRef<typeof Button>> = ({
  className,
  variant = "outline",
  size = "default",
  ...props
}) => {
  return <Button variant={variant} size={size} className={cn("h-6 rounded-md px-2 text-xs font-medium", "border-none", "bg-zinc-200 text-zinc-700 hover:bg-zinc-300", "dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700", className)} {...props} />;
};
export const FormSaveButton = <T extends FieldValues,>({
  form,
  loading = false,
  text = "Save",
  additionalDirtyCheck = false,
  ...props
}: {
  form: UseFormReturn<T>;
  loading?: boolean;
  text?: string;
  additionalDirtyCheck?: boolean;
} & React.HTMLAttributes<HTMLButtonElement>) => {
  const isDirtyAlt = Object.keys(form.formState.dirtyFields).length > 0;
  const isValidAlt = Object.keys(form.formState.errors).length === 0;
  return <Button type="submit" variant="primary" disabled={!(isDirtyAlt || additionalDirtyCheck) || !isValidAlt || loading} {...props}>
      {loading && <Spinner size="xs" className="mr-2" />}
      {props.children}
      {text}
    </Button>;
};
export interface FormDataTableColumn<T> {
  header: string;
  width?: string;
  render: (item: T, index: number) => React.ReactNode;
}
export function FormDataTable<T>({
  data,
  columns,
  emptyMessage = "No data available",
  pageSize
}: {
  data: T[];
  columns: FormDataTableColumn<T>[];
  emptyMessage?: string;
  pageSize?: number;
}) {
  const [currentPage, setCurrentPage] = useState(1);
  const shouldPaginate = pageSize !== undefined && pageSize > 0;
  const totalPages = shouldPaginate ? Math.ceil(data.length / pageSize) : 1;
  const displayedData = shouldPaginate ? data.slice((currentPage - 1) * pageSize, currentPage * pageSize) : data;
  if (data.length === 0) {
    return <p className="text-sm text-zinc-600 dark:text-zinc-300">{emptyMessage}</p>;
  }
  return <div>
      <FormTable>
        <Table>
          <TableHeader>
            <TableRow>
              {columns.map((column, index) => <TableHead key={index} className={column.width}>
                  {column.header}
                </TableHead>)}
            </TableRow>
          </TableHeader>
          <TableBody>
            {displayedData.map((item, itemIndex) => <TableRow key={itemIndex}>
                {columns.map((column, colIndex) => <TableCell key={colIndex} className={column.width}>
                    {column.render(item, itemIndex)}
                  </TableCell>)}
              </TableRow>)}
          </TableBody>
        </Table>
      </FormTable>

      {shouldPaginate && totalPages > 1 && <div className="flex justify-center gap-1 pt-3">
          <Button variant="outline" size="icon" className="h-7 w-7" onClick={() => setCurrentPage(currentPage - 1)} disabled={currentPage === 1}>
            <HiChevronLeft className="h-4 w-4" />
          </Button>
          <Button variant="outline" size="icon" className="h-7 w-7" onClick={() => setCurrentPage(currentPage + 1)} disabled={currentPage === totalPages}>
            <HiChevronRight className="h-4 w-4" />
          </Button>
        </div>}
    </div>;
}