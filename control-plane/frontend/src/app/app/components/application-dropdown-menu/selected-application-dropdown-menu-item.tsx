import { HiCheck } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { generateColorFromString, getInitials } from "./utils";
export function SelectedApplicationsDropdownMenuItem() {
  const application = useApplication();
  if (!application) {
    return null;
  }
  const appName = application.name;
  const initials = getInitials(appName);
  const bgColor = generateColorFromString(appName);
  return <DropdownMenuItem className="cursor-pointer bg-primary-color/10 data-[highlighted]:bg-primary-color/10">
      <div className="flex">
        <div className="
                  mr-2
                  flex
                  h-5
                  w-5
                  items-center
                  justify-center
                  rounded-[0.357rem]
                  text-[0.536rem]
                  font-light
                  text-white
                " style={{
        backgroundColor: bgColor
      }}>
          {initials}
        </div>
        <span className="max-w-[100px] overflow-hidden text-ellipsis whitespace-nowrap">
          {appName}
        </span>
      </div>
      <HiCheck className="ml-auto h-5 w-5" />
    </DropdownMenuItem>;
}
