"use client";

import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useJustCreated } from "../providers/just-created-provider";
import { CreateFormProps, FormPageLayout } from "./form-layout";
type DataNewPageProps<T> = {
  title: string;
  backUrl: string;
  formComponent: React.FC<CreateFormProps<T>>;
  successToastMessage: string;
  redirectAfterCreate: (createdObject: T) => string;
  alerts?: {
    title: string;
    description: string;
  }[];
};
export function DataNewPage<T>({
  title,
  backUrl,
  formComponent: FormComponent,
  successToastMessage,
  redirectAfterCreate,
  alerts
}: DataNewPageProps<T>) {
  const router = useRouter();
  const justCreated = useJustCreated();
  return <FormPageLayout title={title} backUrl={backUrl}>
      {alerts && alerts.length > 0 && <div className="mb-4 space-y-4">
          {alerts.map((alert, index) => <Alert key={index} variant="ghost">
              <AlertTitle>{alert.title}</AlertTitle>
              <AlertDescription>{alert.description}</AlertDescription>
            </Alert>)}
        </div>}
      <FormComponent onSuccess={(createdObject: T) => {
      justCreated.set();
      toast(successToastMessage);
      router.push(redirectAfterCreate(createdObject));
    }} />
    </FormPageLayout>;
}