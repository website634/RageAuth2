import * as React from "react";
import { cn } from "@/lib/utils";
export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {}
const Input = React.forwardRef<HTMLInputElement, InputProps>(({
  className,
  type,
  autoComplete = "off",
  ...props
}, ref) => {
  return <input type={type} className={cn("flex h-9 w-full rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-1 text-base shadow-sm transition-colors file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-[rgb(var(--rage-muted))] hover:border-primary-color/50 focus-visible:border-primary-color focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/45 disabled:cursor-not-allowed disabled:opacity-50 md:text-sm", className)} autoComplete={autoComplete} ref={ref} {...props} />;
});
// @ts-ignore
Input.displayName = "Input";
export { Input };
