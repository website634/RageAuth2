"use client";

import { useState } from "react";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { client } from "@/lib/api";
import { CopyableKey } from "./components/copyable-key";
import { Application } from "./types";
export const RegenerateRequestSigningKeyForm: React.FC<React.HTMLAttributes<HTMLFormElement> & {
  application: Application;
  onSuccess: (obj: Application) => void;
}> = ({
  application,
  onSuccess
}) => {
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const [showRequestSigningKey, setShowRequestSigningKey] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  function toggleShowRequestSigningKey() {
    setShowRequestSigningKey(!showRequestSigningKey);
  }
  function getToggleButtonText() {
    return showRequestSigningKey ? "Hide" : "Show";
  }
  function handleConfirm() {
    setDialogOpen(false);
    setLoading(true);
    client.POST("/applications/{application_id}/regenerate_request_signing_key", {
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
      <CopyableKey label="Request signing key" value={application.request_signing_key} visible={showRequestSigningKey} />
      <div className="mt-1 flex gap-2">
        <Button type="button" variant="secondary" onClick={toggleShowRequestSigningKey}>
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
              <DialogTitle>Confirm request signing key generation</DialogTitle>
              <DialogDescription>
                By generating a new request signing key, your old request signing key will no longer
                be valid. This will invalidate all previously signed requests. Make sure to update
                your application accordingly.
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