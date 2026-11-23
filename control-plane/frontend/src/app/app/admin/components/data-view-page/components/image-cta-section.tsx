import Image from "next/image";
import Link from "next/link";
import { Button } from "@/components/ui/button";
export function ImageCTASection({
  imageSrc,
  imageAlt,
  title,
  description,
  button
}: {
  imageSrc: string;
  imageAlt: string;
  title: string;
  description: string;
  button: {
    href: string;
    text: string;
  };
}) {
  return <div className="flex flex-col items-center justify-center py-16">
      <div>
        <Image src={imageSrc} alt={imageAlt} className="h-40" />
      </div>
      <div className="max-w-sm text-center">
        <h3 className="mt-8 text-base font-bold">{title}</h3>
        <p className="mt-3 text-sm text-neutral-600 dark:text-neutral-400">{description}</p>
      </div>
      <div className="mt-6">
        <Link href={button.href}>
          <Button variant="primary">{button.text}</Button>
        </Link>
      </div>
    </div>;
}