import { useRouter } from "next/navigation";
import { HiSquare3Stack3D } from "react-icons/hi2";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
export function ApplicationsDropdownMenuItem() {
  const router = useRouter();
  function handleGoToApplications() {
    router.push("/application-login/select");
  }
  return <DropdownMenuItem className="cursor-pointer data-[highlighted]:bg-black/10 dark:data-[highlighted]:bg-white/10" onClick={handleGoToApplications}>
      <div className="flex">
        <HiSquare3Stack3D className="mr-2 h-5 w-5 text-neutral-600 dark:text-neutral-400" />
        <span>Applications</span>
      </div>
    </DropdownMenuItem>;
}