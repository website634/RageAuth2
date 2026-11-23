import { redirect } from "next/navigation";
export default function Home() {
  redirect("/app/admin/v2/overview");
}
