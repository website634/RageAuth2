"use client";

import { formatDistanceToNow } from "date-fns";
import { format } from "date-fns-tz";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { Label } from "@/components/ui/label";
import { components } from "@/lib/api/openapi";
type CompactMembership = components["schemas"]["CompactMembership"];
interface MembershipStatusPopoverProps {
  membership: CompactMembership;
}
export const MembershipStatusPopover: React.FC<MembershipStatusPopoverProps> = ({
  membership
}) => {
  const settings = useAdminSettings();
  if (membership.adjustment_count === 0) {
    return <div className="p-4 text-sm">
        <Label>Status</Label>
        <div className="mt-2 flex items-center gap-4">
          <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-zinc-500 bg-zinc-500"></span>
          <span>Membership never started</span>
        </div>
      </div>;
  }
  if (membership.is_lifetime) {
    return <div className="p-4 text-sm">
        <Label>Status</Label>
        <div className="mt-2 flex items-center gap-4">
          <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-cyan-500 bg-cyan-500"></span>
          <span>Lifetime access</span>
        </div>
      </div>;
  }
  if (!membership.active_until) {
    return <div className="p-4 text-sm">
        <Label>Status</Label>
        <div className="mt-2 flex items-center gap-4">
          <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-zinc-500 bg-zinc-500"></span>
          <span>No active period</span>
        </div>
      </div>;
  }
  const activeUntil = new Date(membership.active_until);
  const formattedDate = format(activeUntil, `${settings.dateFormat} ${settings.timeFormat}`, {
    timeZone: settings.timeZone
  });
  const distanceToNow = formatDistanceToNow(activeUntil);
  if (membership.is_active) {
    return <>
        <div className="p-4 text-sm">
          <Label>Status</Label>
          <div className="mt-2 flex items-center gap-4">
            <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-emerald-500 bg-emerald-500"></span>
            <span>Active</span>
          </div>
        </div>
        <div className="p-4 text-sm">
          <Label>Expires</Label>
          <div className="mt-2">
            <span>{formattedDate}</span>
            <span className="ml-2 text-zinc-400">(in {distanceToNow})</span>
          </div>
        </div>
      </>;
  }
  return <>
      <div className="p-4 text-sm">
        <Label>Status</Label>
        <div className="mt-2 flex items-center gap-4">
          <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-rose-500 bg-rose-500"></span>
          <span>Expired</span>
        </div>
      </div>
      <div className="p-4 text-sm">
        <Label>Expired on</Label>
        <div className="mt-2">
          <span>{formattedDate}</span>
          <span className="ml-2 text-zinc-400">({distanceToNow} ago)</span>
        </div>
      </div>
    </>;
};