"use client";

import { ReactNode } from "react";
import { TableStateProvider } from "../components/data-view-page";
import { CompactBan } from "./types";
type LayoutProps = {
  children: ReactNode;
};
export default function BansLayout({
  children
}: LayoutProps) {
  return <TableStateProvider<CompactBan>>{children}</TableStateProvider>;
}