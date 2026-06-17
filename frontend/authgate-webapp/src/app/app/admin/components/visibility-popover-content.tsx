import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
export const VisibilityPopoverContent: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  children,
  className,
  ...props
}) => {
  return <div className={cn("p-4", className)} {...props}>
      {children}
    </div>;
};
export const VisibilityPopoverHeader: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({
  children,
  className
}) => {
  return <Label className={cn("font-medium", className)}>{children}</Label>;
};
export const VisibilityPopoverDescription: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({
  children,
  className
}) => {
  return <p className={cn("text-sm text-zinc-600 dark:text-zinc-300", className)}>{children}</p>;
};
export const VisibilityPopoverAudience: React.FC<{
  isPublic: boolean;
  publicText?: string;
  privateText?: string;
  className?: string;
}> = ({
  isPublic,
  publicText = "Non-logged in users",
  privateText = "Logged-in users",
  className
}) => {
  return <div className={cn("mt-2 flex items-center gap-4", className)}>
      <span className={`inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 ${isPublic ? "border-sky-700 bg-sky-700" : "border-emerald-700 bg-emerald-700"}`} />
      <span>{isPublic ? publicText : privateText}</span>
    </div>;
};
export const VisibilityPopoverAudienceSection: React.FC<{
  isPublic: boolean;
  publicText?: string;
  privateText?: string;
  className?: string;
}> = ({
  isPublic,
  publicText,
  privateText,
  className
}) => {
  return <div className={cn("space-y-2", className)}>
      <VisibilityPopoverHeader>Audience</VisibilityPopoverHeader>
      <VisibilityPopoverAudience isPublic={isPublic} publicText={publicText} privateText={privateText} />
    </div>;
};
export const VisibilityPopoverDescriptionSection: React.FC<{
  title: string;
  description: string;
  className?: string;
}> = ({
  title,
  description,
  className
}) => {
  return <div className={cn("space-y-2", className)}>
      <VisibilityPopoverHeader>{title}</VisibilityPopoverHeader>
      <VisibilityPopoverDescription>{description}</VisibilityPopoverDescription>
    </div>;
};