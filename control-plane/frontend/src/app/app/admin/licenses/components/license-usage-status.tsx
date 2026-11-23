import Link from "next/link";
import { HiUser } from "react-icons/hi2";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { License } from "../types";
export const LicenseUsageStatus: React.FC<React.HTMLAttributes<HTMLDivElement> & {
  license: License;
}> = ({
  license,
  ...props
}) => {
  return <>
      <div className={cn("p-4 text-sm", props.className)}>
        <Label>Status</Label>
        {license.activated_by_user_id ? <div className="mt-2 flex items-center gap-4">
            <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-emerald-700 bg-emerald-700"></span>
            <span>Activated</span>
          </div> : <div className="mt-2 flex items-center gap-4">
            <span className="inline-block h-2 w-2 flex-shrink-0 rounded-full border-2 border-sky-700 bg-sky-700"></span>
            <span>Available for activation</span>
          </div>}
      </div>
      {license.activated_by_user_id && <div className={cn("p-4 text-sm", props.className)}>
          <Label>User</Label>
          <div>
            <Link href={`/app/admin/users/${license.activated_by_user_id}`} className="mt-2 inline-flex items-center gap-2 text-primary-color hover:underline">
              <HiUser className="h-6 w-6 shrink-0" />
              Go to user
            </Link>
          </div>
        </div>}
    </>;
};