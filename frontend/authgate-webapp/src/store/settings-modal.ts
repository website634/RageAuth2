import { create } from "zustand";
interface SettingsModalState {
  closePath: string;
  setClosePath: (path: string) => void;
}
export const useSettingsModalStore = create<SettingsModalState>()(set => ({
  closePath: "/app/admin/users",
  setClosePath: (path: string) => set(() => ({
    closePath: path
  }))
}));