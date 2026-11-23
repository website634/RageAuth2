import { Slot } from "@radix-ui/react-slot";
import { type VariantProps, cva } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";
const buttonVariants = cva("inline-flex items-center justify-center whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/45 disabled:pointer-events-none disabled:opacity-50", {
  variants: {
    variant: {
      default: "bg-[rgb(var(--rage-foreground))] text-[rgb(var(--rage-bg))] shadow hover:opacity-90",
      primary: "bg-primary-color text-white shadow hover:bg-primary-color-focus",
      destructive: "text-neutral-100 shadow-sm hover:bg-rose-800 bg-rose-700",
      "destructive-outline": "bg-transparent border-2 border-rose-700 text-rose-700 hover:border-rose-800 hover:text-rose-800 ",
      outline: "border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] text-[rgb(var(--rage-foreground))] shadow-sm hover:bg-primary-color/10",
      secondary: "bg-primary-color/10 text-[rgb(var(--rage-foreground))] shadow-sm hover:bg-primary-color/15",
      ghost: "text-[rgb(var(--rage-foreground))] hover:bg-primary-color/10",
      link: "text-primary-color underline-offset-4 hover:underline"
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
