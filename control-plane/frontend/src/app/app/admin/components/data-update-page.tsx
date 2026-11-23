"use client";

import Link from "next/link";
import { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from "react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { JustCreatedAlert } from "../components/just-created-alert";
import { useJustCreated } from "../providers/just-created-provider";
import { FormPageLayout, UpdateFormProps } from "./form-layout";
declare module "react" {
  function forwardRef<T, P = {}>(render: (props: P, ref: React.Ref<T>) => React.ReactNode | null): (props: P & React.RefAttributes<T>) => React.ReactNode | null;
}
export type PollingConfig = {
  intervalMs: number;
  timeoutMs?: number;
};
type DataUpdatePageProps<T> = {
  title: string;
  backUrl: string;
  fetchObject: () => Promise<T | null>;
  justCreatedAlert?: {
    title: string;
    newItemLink: string;
    newItemText: string;
    viewAllLink: string;
    viewAllText: string;
  };
  formComponent: React.FC<UpdateFormProps<T>>;
  successToastMessage: string;
  alertCallback?: (object: T) => {
    title: string;
    description: string;
  } | null;
  disabledCallback?: (object: T) => boolean;
  actionsCallback?: (object: T) => React.ReactElement[];
  pollingConfigCallback?: (object: T) => PollingConfig | null;
  autoUpdateFieldsCallback?: (oldObject: T, newObject: T) => Partial<T>;
};
export type DataUpdatePageHandle<T> = {
  refetch: () => void;
  setObject: (obj: T) => void;
  updateFields: (partialUpdate: Partial<T>) => void;
};
function DataUpdatePageInner<T>({
  title,
  backUrl,
  fetchObject,
  justCreatedAlert,
  formComponent: FormComponent,
  successToastMessage,
  alertCallback,
  disabledCallback,
  actionsCallback,
  pollingConfigCallback,
  autoUpdateFieldsCallback
}: DataUpdatePageProps<T>, ref: React.ForwardedRef<DataUpdatePageHandle<T>>) {
  const justCreated = useJustCreated();
  const initialJustCreated = useRef(justCreated.value);
  const unsetJustCreated = justCreated.unset;
  const [showJustCreatedAlert, setShowJustCreatedAlert] = useState(false);
  const [object, setObject] = useState<T | undefined>(undefined);
  const intervalRef = useRef<NodeJS.Timeout | null>(null);
  const timeoutRef = useRef<NodeJS.Timeout | null>(null);
  const [isPolling, setIsPolling] = useState(false);
  const updateFields = useCallback((partialUpdate: Partial<T>) => {
    setObject(prevObject => {
      if (!prevObject) return prevObject;
      const updatedObject = {
        ...prevObject,
        ...partialUpdate
      };
      return updatedObject;
    });
  }, []);
  const fetchAndSetObject = useCallback(async () => {
    const res = await fetchObject();
    if (res) {
      setObject(res);
    }
    return res;
  }, [fetchObject]);
  const fetchAndUpdateFields = useCallback(async () => {
    const res = await fetchObject();
    if (res && object && autoUpdateFieldsCallback) {
      const fieldsToUpdate = autoUpdateFieldsCallback(object, res);
      if (Object.keys(fieldsToUpdate).length > 0) {
        updateFields(fieldsToUpdate);
      }
    } else if (res) {
      setObject(res);
    }
    return res;
  }, [fetchObject, object, autoUpdateFieldsCallback, updateFields]);
  const stopPolling = useCallback(() => {
    if (intervalRef.current) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    if (timeoutRef.current) {
      clearTimeout(timeoutRef.current);
      timeoutRef.current = null;
    }
    setIsPolling(false);
  }, []);
  const startPolling = useCallback((config: PollingConfig) => {
    stopPolling();
    setIsPolling(true);
    const pollFunction = autoUpdateFieldsCallback ? fetchAndUpdateFields : fetchAndSetObject;
    intervalRef.current = setInterval(pollFunction, config.intervalMs);
    if (config.timeoutMs) {
      timeoutRef.current = setTimeout(() => {
        stopPolling();
      }, config.timeoutMs);
    }
  }, [fetchAndSetObject, fetchAndUpdateFields, autoUpdateFieldsCallback, stopPolling]);
  useEffect(() => {
    setShowJustCreatedAlert(initialJustCreated.current);
    unsetJustCreated();
  }, [unsetJustCreated]);
  useEffect(() => {
    fetchAndSetObject();
  }, [fetchAndSetObject]);
  useEffect(() => {
    if (!object || !pollingConfigCallback) {
      stopPolling();
      return;
    }
    const pollingConfig = pollingConfigCallback(object);
    if (pollingConfig && !isPolling) {
      startPolling(pollingConfig);
    } else if (!pollingConfig && isPolling) {
      stopPolling();
    }
  }, [object, pollingConfigCallback, isPolling, startPolling, stopPolling]);
  useEffect(() => {
    return () => {
      stopPolling();
    };
  }, [stopPolling]);
  useImperativeHandle(ref, () => ({
    refetch: fetchAndSetObject,
    setObject: setObject,
    updateFields: updateFields
  }));
  if (!object) return null;
  let alert = null;
  if (alertCallback) {
    alert = alertCallback(object);
  }
  let disabled = false;
  if (disabledCallback) {
    disabled = disabledCallback(object);
  }
  let actions = null;
  if (actionsCallback) {
    actions = actionsCallback(object);
  }
  return <FormPageLayout title={title} backUrl={backUrl} actions={actions}>
      {showJustCreatedAlert && justCreatedAlert && <JustCreatedAlert onClose={() => setShowJustCreatedAlert(false)} title={justCreatedAlert.title} description={<>
              Revise your {title.toLowerCase()},&nbsp;
              <Link href={justCreatedAlert.newItemLink} className="underline">
                {justCreatedAlert.newItemText}
              </Link>
              , or&nbsp;
              <Link href={justCreatedAlert.viewAllLink} className="underline">
                {justCreatedAlert.viewAllText}
              </Link>
              .
            </>} />}
      {alert && <Alert variant="ghost" className="mb-4">
          <AlertTitle>{alert.title}</AlertTitle>
          <AlertDescription>{alert.description}</AlertDescription>
        </Alert>}
      <FormComponent object={object} onSuccess={() => {
      setShowJustCreatedAlert(false);
      toast(successToastMessage);
      fetchAndSetObject();
    }} disabled={disabled} />
    </FormPageLayout>;
}
export const DataUpdatePage = forwardRef(DataUpdatePageInner);
