"use client";

import { ReactNode } from "react";
import { TableStateProvider } from "../components/data-view-page";
import { Variable } from "./types";
type LayoutProps = {
  children: ReactNode;
};
export default function VariablesLayout({
  children
}: LayoutProps) {
  return <TableStateProvider<Variable>>{children}</TableStateProvider>;
}