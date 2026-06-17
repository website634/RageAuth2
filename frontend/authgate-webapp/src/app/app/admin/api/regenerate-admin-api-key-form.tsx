"use client";

import { useState } from "react";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { client } from "@/lib/api";
import { CopyableKey } from "./components/copyable-key";
import { Application } from "./types";
export const RegenerateAdminApiKeyForm: React.FC<React.HTMLAttributes<HTMLFormElement> & {
  application: Application;
  onSuccess: (obj: Application) => void;
}> = ({
  application,
  onSuccess
}) => {
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const [showAdminApiKey, setShowAdminApiKey] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  function toggleShowAdminApiKey() {
    setShowAdminApiKey(!showAdminApiKey);
  }
  function getToggleButtonText() {
    return showAdminApiKey ? "Hide" : "Show";
  }
  function handleConfirm() {
    setDialogOpen(false);
    setLoading(true);
    client.POST("/applications/{application_id}/regenerate_admin_api_key", {
      params: {
        path: {
          application_id: application.id
        }
      }
    }).then(res => {
      if (res.data) {
        onSuccess(res.data);
      } else {
        setMessage("An unknown error occured.");
      }
    }).finally(() => {
      setLoading(false);
    });
  }
  return <form>
      <CopyableKey label="Admin API key" value={application.admin_api_key} visible={showAdminApiKey} />
      <div className="mt-1 flex gap-2">
        <Button type="button" variant="secondary" onClick={toggleShowAdminApiKey}>
          {getToggleButtonText()}
        </Button>
        <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
          <DialogTrigger asChild>
            <Button type="button" disabled={loading} variant="secondary">
              {loading && <Spinner size="xs" className="mr-2" />}Regenerate
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Confirm admin API key generation</DialogTitle>
              <DialogDescription>
                By generating a new admin API key, your old admin API key will no longer be valid.
                This will require updating any admin tools or scripts that use this key. Make sure
                to update them accordingly.
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <DialogClose asChild>
                <Button type="button" variant="secondary">
                  Cancel
                </Button>
              </DialogClose>
              <Button type="button" variant="destructive-outline" onClick={handleConfirm}>
                Generate
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
      {message && <p className="mt-8 text-sm">{message}</p>}
    </form>;
};