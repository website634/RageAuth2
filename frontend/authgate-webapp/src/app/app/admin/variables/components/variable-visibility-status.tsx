import { cn } from "@/lib/utils";
import { VisibilityPopoverAudienceSection, VisibilityPopoverContent } from "../../components/visibility-popover-content";
import { Variable } from "../types";
export const VariableVisibilityStatus: React.FC<React.HTMLAttributes<HTMLDivElement> & {
  variable: Variable;
}> = ({
  variable,
  ...props
}) => {
  return <VisibilityPopoverContent className={cn("text-sm", props.className)}>
      <VisibilityPopoverAudienceSection isPublic={variable.is_public} />
    </VisibilityPopoverContent>;
};