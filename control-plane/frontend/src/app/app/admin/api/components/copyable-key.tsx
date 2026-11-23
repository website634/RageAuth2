import { CopyToClipboardButton } from "@/components/copy-to-clipboard-button";
import { Label } from "@/components/ui/label";
interface CopyableKeyProps {
  label: string;
  value: string;
  visible: boolean;
}
export function CopyableKey({
  label,
  value,
  visible
}: CopyableKeyProps) {
  return <div className="space-y-1">
      <Label>{label}</Label>
      {visible && <div className="flex min-w-0 items-start gap-2">
          <p className="min-w-0 break-all font-mono text-sm">{value}</p>
          <CopyToClipboardButton text={value} />
        </div>}
    </div>;
}
