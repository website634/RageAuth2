"use client";

import { useState } from "react";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { client } from "@/lib/api";
import { CopyableKey } from "./components/copyable-key";
import { Application } from "./types";
export const RegenerateResponseSigningKeyForm: React.FC<React.HTMLAttributes<HTMLFormElement> & {
  application: Application;
  onSuccess: (obj: Application) => void;
}> = ({
  application,
  onSuccess
}) => {
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const [showResponseSigningKey, setShowResponseSigningKey] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  function toggleShowResponseSigningKey() {
    setShowResponseSigningKey(!showResponseSigningKey);
  }
  function getToggleButtonText() {
    return showResponseSigningKey ? "Hide" : "Show";
  }
  function handleConfirm() {
    setDialogOpen(false);
    setLoading(true);
    client.POST("/applications/{application_id}/regenerate_response_signing_key", {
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
      <CopyableKey label="Response signing key" value={application.response_signing_key} visible={showResponseSigningKey} />
      <div className="mt-1 flex gap-2">
        <Button type="button" variant="secondary" onClick={toggleShowResponseSigningKey}>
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
              <DialogTitle>Confirm response signing key generation</DialogTitle>
              <DialogDescription>
                By generating a new response signing key, your old response signing key will no
                longer be valid. This will require updating your application to use the new key for
                response verification. Make sure to update your application accordingly.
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