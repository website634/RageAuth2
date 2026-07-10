export type LoaderOperationalStatus = "online" | "update";

export type LoaderStatusRecord = {
  status: LoaderOperationalStatus;
  title: string;
  message: string;
  revision: string;
  updatedAt: Date;
};
