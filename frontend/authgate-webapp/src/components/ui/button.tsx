import { Slot } from "@radix-ui/react-slot";
import { type VariantProps, cva } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";
const buttonVariants = cva("inline-flex items-center justify-center whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-zinc-950 disabled:pointer-events-none disabled:opacity-50 dark:focus-visible:ring-zinc-300", {
  variants: {
    variant: {
      default: "bg-zinc-900 text-neutral-50 shadow hover:bg-zinc-900/90 dark:bg-zinc-50 dark:text-neutral-900 dark:hover:bg-zinc-50/90",
      primary: "bg-primary-color hover:bg-primary-color-focus shadow text-neutral-100",
      destructive: "text-neutral-100 shadow-sm hover:bg-rose-800 bg-rose-700",
      "destructive-outline": "bg-transparent border-2 border-rose-700 text-rose-700 hover:border-rose-800 hover:text-rose-800 ",
      outline: "border border-zinc-200 bg-white shadow-sm hover:bg-zinc-100 hover:text-neutral-900 dark:border-zinc-800 dark:bg-zinc-950 dark:hover:bg-zinc-800 dark:hover:text-neutral-50",
      secondary: "bg-black/5 hover:bg-black/10 dark:bg-white/5 dark:hover:bg-white/10 text-neutral-900 shadow-sm dark:text-neutral-50",
      ghost: "hover:bg-zinc-100 hover:text-neutral-900 dark:hover:bg-zinc-800 dark:hover:text-neutral-50",
      link: "text-neutral-900 underline-offset-4 hover:underline dark:text-neutral-50"
    },
    size: {
      default: "h-7 px-3 py-2",
      lg: "h-8 rounded-md px-4 py-2",
      icon: "h-9 w-9"
    }
  },
  defaultVariants: {
    variant: "default",
    size: "default"
  }
});
export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}
const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(({
  className,
  variant,
  size,
  asChild = false,
  ...props
}, ref) => {
  const Comp = asChild ? Slot : "button";
  return <Comp className={cn(buttonVariants({
    variant,
    size,
    className
  }))} ref={ref} {...props} />;
});
// @ts-ignore
Button.displayName = "Button";
export { Button, buttonVariants };