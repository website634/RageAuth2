import { formatDistanceToNow } from "date-fns";
import { format } from "date-fns-tz";
import { AdminSettingsContextType, useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { components } from "@/lib/api/openapi";
type Membership = components["schemas"]["Membership"];
type CompactMembership = components["schemas"]["CompactMembership"];
interface MembershipValidityDisplayProps {
  membership: Membership | CompactMembership;
}
function getMembershipValidityText(membership: Membership | CompactMembership, settings: AdminSettingsContextType): string {
  const adjustmentCount = "adjustment_count" in membership ? membership.adjustment_count : membership.adjustments.length;
  if (adjustmentCount === 0) {
    return "Membership never started";
  }
  if (membership.is_lifetime) {
    return "Lifetime";
  }
  if (!membership.active_until) {
    return "No active period";
  }
  const activeUntil = new Date(membership.active_until);
  const activeUntilReadable = format(activeUntil, `${settings.dateFormat} ${settings.timeFormat}`, {
    timeZone: settings.timeZone
  });
  const distanceToNow = formatDistanceToNow(activeUntil);
  if (membership.is_active) {
    return `Active until ${activeUntilReadable} (in ${distanceToNow})`;
  } else {
    return `Expired on ${activeUntilReadable} (${distanceToNow} ago)`;
  }
}
export const MembershipValidityDisplay: React.FC<MembershipValidityDisplayProps> = ({
  membership
}) => {
  const settings = useAdminSettings();
  const validityText = getMembershipValidityText(membership, settings);
  return <div>
      {membership.is_active ? <p className="font-bold text-green-400">Active</p> : <p className="font-bold text-rose-400">Inactive</p>}
      <p className="text-sm">{validityText}</p>
    </div>;
};