import * as React from "react";
import { cn } from "@/lib/utils";
export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {}
const Input = React.forwardRef<HTMLInputElement, InputProps>(({
  className,
  type,
  autoComplete = "off",
  ...props
}, ref) => {
  return <input type={type} className={cn("flex h-9 w-full rounded-md border border-zinc-200 bg-transparent px-3 py-1 text-base shadow-sm transition-colors file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-neutral-500 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-zinc-950 disabled:cursor-not-allowed disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-900 dark:placeholder:text-neutral-400 dark:focus-visible:ring-zinc-300 md:text-sm", className)} autoComplete={autoComplete} ref={ref} {...props} />;
});
// @ts-ignore
Input.displayName = "Input";
export { Input };