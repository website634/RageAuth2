import * as React from "react";
import { cn } from "@/lib/utils";
const Textarea = React.forwardRef<HTMLTextAreaElement, React.ComponentProps<"textarea">>(({
  className,
  ...props
}, ref) => {
  return <textarea className={cn("flex min-h-[60px] w-full rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-2 text-base shadow-sm placeholder:text-[rgb(var(--rage-muted))] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/40 disabled:cursor-not-allowed disabled:opacity-50 md:text-sm", className)} ref={ref} {...props} />;
});
// @ts-ignore
Textarea.displayName = "Textarea";
export { Textarea };
