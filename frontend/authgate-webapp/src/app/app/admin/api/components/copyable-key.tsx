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
      {visible && <div className="flex items-center gap-2">
          <p className="font-mono text-sm">{value}</p>
          <CopyToClipboardButton text={value} />
        </div>}
    </div>;
}