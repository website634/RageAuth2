import { HiCheckCircle } from "react-icons/hi2";
import { Alert, AlertCloseButton, AlertDescription, AlertTitle } from "@/components/ui/alert";
export function JustCreatedAlert({
  title,
  description,
  onClose
}: {
  title: string;
  description: React.ReactNode;
  onClose: () => void;
}) {
  return <Alert className="mb-4 rounded-none border-x-0 min-[490px]:rounded-lg min-[490px]:border-x" variant={"success"}>
      <HiCheckCircle className="h-5 w-5" />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>{description}</AlertDescription>
      <AlertCloseButton onClick={onClose} />
    </Alert>;
}