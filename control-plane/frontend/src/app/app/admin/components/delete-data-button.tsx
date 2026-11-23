import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { client } from "@/lib/api";
type DeleteDataButtonProps = {
  redirectUrl: string;
  successToastMessage: string;
  dialog: {
    title: React.ReactNode;
    description: React.ReactNode;
    deleteButtonText: string;
  };
  disabled?: boolean;
  children?: React.ReactNode;
} & ({
  url: string;
  onConfirm?: never;
} | {
  url?: never;
  onConfirm: () => void | Promise<unknown>;
});
export function DeleteDataButton({
  url,
  redirectUrl,
  successToastMessage,
  dialog,
  disabled,
  children,
  onConfirm
}: DeleteDataButtonProps) {
  const router = useRouter();
  function handleConfirm() {
    const doAfter = () => {
      router.push(redirectUrl);
      toast(successToastMessage);
    };
    if (onConfirm) {
      const result = onConfirm();
      if (result instanceof Promise) {
        result.then(doAfter);
      } else {
        doAfter();
      }
    } else if (url) {
      // @ts-ignore
      client.DELETE(url).then(doAfter);
    }
  }
  return <Dialog>
      <DialogTrigger asChild>
        <Button variant={"destructive-outline"} disabled={disabled}>
          {dialog.deleteButtonText}
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{dialog.title}</DialogTitle>
          <DialogDescription>{dialog.description}</DialogDescription>
        </DialogHeader>
        {children}
        <DialogFooter>
          <DialogClose asChild>
            <Button type="button" variant="secondary">
              Cancel
            </Button>
          </DialogClose>
          <Button variant={"destructive"} onClick={handleConfirm}>
            {dialog.deleteButtonText}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>;
}