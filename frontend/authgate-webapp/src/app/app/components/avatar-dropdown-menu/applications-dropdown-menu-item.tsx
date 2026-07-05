import { useRouter } from "next/navigation";
import { HiSquare3Stack3D } from "react-icons/hi2";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
export function ApplicationsDropdownMenuItem() {
  const router = useRouter();
  function handleGoToApplications() {
    router.push("/application-login/select");
  }
  return <DropdownMenuItem className="cursor-pointer" onClick={handleGoToApplications}>
      <div className="flex">
        <HiSquare3Stack3D className="mr-2 h-5 w-5 text-[rgb(var(--rage-muted))]" />
        <span>Applications</span>
      </div>
    </DropdownMenuItem>;
}
