import type { Metadata } from "next";
import { Live } from "@/components/Live";

export const metadata: Metadata = { title: "Live view, Wiretell" };

export default function Page() {
  return <Live />;
}
