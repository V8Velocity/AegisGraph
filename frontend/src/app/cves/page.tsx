import { redirect } from "next/navigation";

export default function CvesRedirectPage() {
  redirect("/vulnerabilities");
}
