"use client";

import { format } from "date-fns";
import { useEffect, useState } from "react";
import { HiOutlineCheck, HiOutlineClipboard } from "react-icons/hi2";
import { useAdminSettings } from "@/app/app/providers/customer-settings-provider/provider";
import { Button } from "@/components/ui/button";
import { FormCard, FormCardSection, FormDataTable, FormTableButton } from "../../components/form-layout";
import type { User } from "../types";
interface DevicesFormCardProps {
  user: User;
  disabled?: boolean;
  devicesToUnregister: string[];
  onDevicesToUnregisterChange: (deviceIds: string[]) => void;
}
export const DevicesFormCard: React.FC<DevicesFormCardProps> = ({
  user,
  disabled,
  devicesToUnregister,
  onDevicesToUnregisterChange
}) => {
  const settings = useAdminSettings();
  const [copiedHardwareId, setCopiedHardwareId] = useState<string | null>(null);
  useEffect(() => {
    onDevicesToUnregisterChange(devicesToUnregister.filter(deviceId => user.registered_devices.some(device => device.id === deviceId)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user.registered_devices]);
  const activeDevices = user.registered_devices.filter(device => !devicesToUnregister.includes(device.id));
  const toggleDeviceUnregistration = (deviceId: string) => {
    onDevicesToUnregisterChange(devicesToUnregister.includes(deviceId) ? devicesToUnregister.filter(id => id !== deviceId) : [...devicesToUnregister, deviceId]);
  };
  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedHardwareId(id);
    setTimeout(() => setCopiedHardwareId(null), 2000);
  };
  const truncateHardwareId = (hardwareId: string) => {
    if (hardwareId.length <= 16) return hardwareId;
    return `${hardwareId.slice(0, 8)}...${hardwareId.slice(-8)}`;
  };
  return <FormCard title="Devices">
      <FormCardSection>
        <FormDataTable data={activeDevices} emptyMessage="No devices registered yet" pageSize={5} columns={[{
        header: "Hardware IDs",
        width: "w-[50%]",
        render: device => <div className="space-y-1">
                  {device.machine_hwid_reset_pending && <div className="mb-1 text-xs font-medium text-amber-700 dark:text-amber-300">
                      Machine HWID reset pending
                    </div>}
                  {[{
          label: "HWID",
          value: device.hardware_id,
          copyKey: `${device.id}:hwid`
        }, {
          label: "GPU",
          value: device.gpu_hardware_id,
          copyKey: `${device.id}:gpu`
        }].map(item => {
          if (!item.value) {
            return null;
          }
          const value = item.value;
          return <div key={item.copyKey} className="flex items-center gap-2">
                        <span className="w-9 shrink-0 text-xs font-medium text-neutral-500 dark:text-neutral-400">{item.label}</span>
                        <span className="font-mono text-sm">{truncateHardwareId(value)}</span>
                        <Button type="button" variant="ghost" size="default" className="h-6 w-6 shrink-0 p-0" onClick={() => copyToClipboard(value, item.copyKey)} disabled={disabled}>
                          {copiedHardwareId === item.copyKey ? <HiOutlineCheck className="h-3 w-3 text-green-600 dark:text-green-400" /> : <HiOutlineClipboard className="h-3 w-3" />}
                        </Button>
                      </div>;
        })}
                </div>
      }, {
        header: "Registered At",
        width: "w-[35%]",
        render: device => format(new Date(device.registered_at), `${settings.dateFormat} ${settings.timeFormat}`)
      }, {
        header: "",
        width: "w-[15%]",
        render: device => <FormTableButton type="button" onClick={() => toggleDeviceUnregistration(device.id)} disabled={disabled}>
                  Unregister
                </FormTableButton>
      }]} />
        {devicesToUnregister.length > 0 && <div className="mt-4 rounded-md bg-yellow-50 p-3 dark:bg-yellow-950">
            <p className="text-sm text-yellow-800 dark:text-yellow-200">
              {devicesToUnregister.length} device(s) will be unregistered when you save
            </p>
          </div>}
      </FormCardSection>
    </FormCard>;
};
