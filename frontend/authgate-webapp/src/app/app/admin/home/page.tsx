import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";
export default async function Page() {
  const session = await getServerSession(authOptions);
  const user = session?.user;
  if (!user) {
    return;
  }
  return <div className="mx-4 my-5 md:mx-6">
      <h1 className="text-xl">Welcome back, {user.username}!</h1>
    </div>;
}