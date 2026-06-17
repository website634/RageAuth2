import type { components } from "@/lib/api/openapi";
import { cn } from "@/lib/utils";
import { VisibilityPopoverAudienceSection, VisibilityPopoverContent } from "../../components/visibility-popover-content";
type File = components["schemas"]["File"];
export const FileVisibilityStatus: React.FC<React.HTMLAttributes<HTMLDivElement> & {
  file: File;
}> = ({
  file,
  ...props
}) => {
  return <VisibilityPopoverContent className={cn("text-sm", props.className)}>
      <VisibilityPopoverAudienceSection isPublic={file.is_public} />
    </VisibilityPopoverContent>;
};