"use client";

import { ReactNode } from "react";
import { TableStateProvider } from "../components/data-view-page";
import { License } from "./types";
type LayoutProps = {
  children: ReactNode;
};
export default function LicensesLayout({
  children
}: LayoutProps) {
  return <TableStateProvider<License>>{children}</TableStateProvider>;
}