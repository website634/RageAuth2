"use client";

import { ReactNode } from "react";
import { TableStateProvider } from "../components/data-view-page";
import { CompactUser } from "./types";
type LayoutProps = {
  children: ReactNode;
};
export default function UsersLayout({
  children
}: LayoutProps) {
  return <TableStateProvider<CompactUser>>{children}</TableStateProvider>;
}