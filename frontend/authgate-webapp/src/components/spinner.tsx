import { cn } from "@/lib/utils";
export interface SpinnerProps extends React.SVGProps<SVGSVGElement> {
  size: "lg" | "sm" | "xs";
}
export const Spinner: React.FC<SpinnerProps> = ({
  size,
  className,
  ...props
}) => {
  const sizeClasses = {
    lg: "h-8 w-8",
    sm: "h-5 w-5",
    xs: "h-4 w-4"
  };
  return <svg className={cn("mx-auto animate-spin-fast text-neutral-800 dark:text-neutral-100", sizeClasses[size], className)} xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" {...props}>
      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
    </svg>;
};