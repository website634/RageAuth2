"use client";

import { ReactNode } from "react";
import type { components } from "@/lib/api/openapi";
import { TableStateProvider } from "../components/data-view-page";
type File = components["schemas"]["File"];
type LayoutProps = {
  children: ReactNode;
};
export default function FilesLayout({
  children
}: LayoutProps) {
  return <TableStateProvider<File>>{children}</TableStateProvider>;
}