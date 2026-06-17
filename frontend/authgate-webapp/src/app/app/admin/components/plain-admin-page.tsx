export function PlainAdminPage({
  title,
  children
}: {
  title: string;
  children: React.ReactNode;
}) {
  return <div className="my-5">
      <div className="mx-4 my-5 flex items-center justify-between md:mx-6">
        <h1 className="text-xl font-bold">{title}</h1>
      </div>
      <div className="mx-4 md:mx-6">{children}</div>
    </div>;
}