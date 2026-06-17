"use client";

import { DataNewPage } from "../../components/data-new-page";
import { User } from "../types";
import { CreateUserForm } from "./form";
export default function Page() {
  return <DataNewPage<User> title="Add user" backUrl="/app/admin/users" formComponent={CreateUserForm} successToastMessage="User created" redirectAfterCreate={user => `/app/admin/users/${user.id}`} />;
}