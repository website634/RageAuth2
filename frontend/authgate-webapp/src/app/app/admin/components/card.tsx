import { cn } from "@/lib/utils";
export const Card: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  ...props
}) => {
  return <div className={cn("border-b border-t border-zinc-300 bg-zinc-50 shadow-md dark:border-zinc-700 dark:bg-zinc-800 min-[490px]:rounded-lg min-[490px]:border", props.className)}>
      {props.children}
    </div>;
};
export const CardSection: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  ...props
}) => {
  return <div className={cn("p-5", props.className)}>{props.children} </div>;
};