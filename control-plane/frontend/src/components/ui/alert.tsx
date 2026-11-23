import { type VariantProps, cva } from "class-variance-authority";
import * as React from "react";
import { HiXMark } from "react-icons/hi2";
import { cn } from "@/lib/utils";
const alertVariants = cva("relative w-full rounded-lg border border-[rgb(var(--rage-border))] px-5 py-6 text-sm [&>svg+div]:translate-y-[-3px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-6 [&>svg]:text-[rgb(var(--rage-foreground))] [&>svg~*]:pl-7", {
  variants: {
    variant: {
      default: "bg-[rgb(var(--rage-surface))] text-[rgb(var(--rage-foreground))]",
      ghost: "border-primary-color/40 bg-primary-color/10",
      success: "bg-emerald-500/10 border-emerald-500",
      destructive: "border-red-500/50 text-red-500 [&>svg]:text-red-500"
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
}) => <button type="button" className="absolute right-5 top-6 text-[rgb(var(--rage-foreground))]" onClick={onClick}>
    <HiXMark className="h-5 w-5" />
  </button>;
export { Alert, AlertTitle, AlertDescription, AlertCloseButton };
