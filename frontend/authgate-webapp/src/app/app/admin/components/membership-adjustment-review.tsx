import { useEffect, useState } from "react";
import { HiArrowRight, HiInformationCircle } from "react-icons/hi2";
import { components } from "@/lib/api/openapi";
import { MembershipValidityDisplay } from "../users/components/membership-validity-display";
export type User = components["schemas"]["User"];
type MembershipLicenseAdjustment = components["schemas"]["MembershipLicenseAdjustment"];
export interface AdjustmentCalculationParams {
  minutes: number;
  grants_lifetime_access: boolean;
}
const calculateAdjustmentPreview = (user: User, params: AdjustmentCalculationParams): components["schemas"]["Membership"] | null => {
  if (user.membership.is_lifetime) {
    return null;
  }
  let newActiveUntil: string | null = null;
  let isLifetime = false;
  if (params.grants_lifetime_access) {
    isLifetime = true;
    newActiveUntil = null;
  } else {
    let baseDate = new Date();
    if (user.membership.active_until) {
      const currentActiveUntil = new Date(user.membership.active_until);
      baseDate = currentActiveUntil > new Date() ? currentActiveUntil : new Date();
    }
    baseDate.setMinutes(baseDate.getMinutes() + params.minutes);
    newActiveUntil = baseDate.toISOString();
  }
  const previewAdjustment: MembershipLicenseAdjustment = {
    id: "preview",
    type: "license",
    license_id: "preview",
    minutes: params.grants_lifetime_access ? null : params.minutes,
    grants_lifetime_access: params.grants_lifetime_access,
    revokes_lifetime_access: false,
    occurred_at: new Date().toISOString()
  };
  return {
    is_active: true,
    active_until: newActiveUntil,
    is_lifetime: isLifetime,
    adjustments: [...user.membership.adjustments, previewAdjustment]
  };
};
export default function MembershipAdjustmentReview({
  user,
  adjustmentCalculationParams
}: {
  user: User | undefined;
  adjustmentCalculationParams: AdjustmentCalculationParams;
}) {
  const [calculatedMembership, setCalculatedMembership] = useState<components["schemas"]["Membership"] | null | undefined>(undefined);
  useEffect(() => {
    if (user) {
      setCalculatedMembership(calculateAdjustmentPreview(user, adjustmentCalculationParams));
    } else {
      setCalculatedMembership(undefined);
    }
  }, [user, adjustmentCalculationParams]);
  let calculatedMembershipFlexItem;
  if (calculatedMembership === null) {
    calculatedMembershipFlexItem = <div className="flex items-center gap-4">
        <HiInformationCircle className="h-6 w-6 shrink-0 text-sky-800" />
        <p className="text-sm">Can&apos;t upgrade a lifetime membership.</p>
      </div>;
  } else if (calculatedMembership) {
    calculatedMembershipFlexItem = <MembershipValidityDisplay membership={calculatedMembership} />;
  }
  return <div className="w-full">
      <p className="text-sm">Review membership adjustment.</p>
      <div className="mt-4 flex min-h-16 w-full items-center justify-between gap-8">
        {user ? <>
            <div className="flex flex-1 justify-center">
              <MembershipValidityDisplay membership={user.membership} />
            </div>

            <div className="flex flex-none justify-center">
              <HiArrowRight className="h-4 w-4 shrink-0" />
            </div>

            <div className="flex flex-1 justify-center">{calculatedMembershipFlexItem}</div>
          </> : <div className="mx-auto">
            <p className="text-center text-sm">No user selected.</p>
          </div>}
      </div>
    </div>;
}