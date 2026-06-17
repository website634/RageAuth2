import { type VariantProps, cva } from "class-variance-authority";
import * as React from "react";
import { HiXMark } from "react-icons/hi2";
import { cn } from "@/lib/utils";
const alertVariants = cva("relative w-full rounded-lg border border-zinc-200 px-5 py-6 text-sm [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-6 [&>svg]:text-neutral-950 [&>svg~*]:pl-7 dark:border-zinc-800 dark:[&>svg]:text-neutral-50", {
  variants: {
    variant: {
      default: "bg-white text-neutral-950 dark:bg-zinc-950 dark:text-neutral-50",
      ghost: "bg-black/5 dark:bg-white/5 border-black dark:border-white/50",
      success: "bg-emerald-500/10 border-emerald-500 dark:border-emerald-500",
      destructive: "border-red-500/50 text-red-500 dark:border-red-500 [&>svg]:text-red-500 dark:text-red-500 dark:[&>svg]:text-red-500"
    }
  },
  defaultVariants: {
    variant: "default"
  }
});
const Alert = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>>(({
  className,
  variant,
  ...props
}, ref) => <div ref={ref} role="alert" className={cn(alertVariants({
  variant
}), className)} {...props} />);
// @ts-ignore
Alert.displayName = "Alert";
const AlertTitle = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLHeadingElement>>(({
  className,
  ...props
}, ref) => <h5 ref={ref} className={cn("mb-1 font-medium leading-none tracking-tight", className)} {...props} />);
// @ts-ignore
AlertTitle.displayName = "AlertTitle";
const AlertDescription = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLParagraphElement>>(({
  className,
  ...props
}, ref) => <div ref={ref} className={cn("text-sm [&_p]:leading-relaxed", className)} {...props} />);
// @ts-ignore
AlertDescription.displayName = "AlertDescription";
const AlertCloseButton = ({
  onClick
}: {
  onClick: () => void;
}) => <button type="button" className="absolute right-5 top-6 text-neutral-950 dark:text-neutral-50" onClick={onClick}>
    <HiXMark className="h-5 w-5" />
  </button>;
export { Alert, AlertTitle, AlertDescription, AlertCloseButton };